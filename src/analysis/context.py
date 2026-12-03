"""上下文层的证据筛选器，控制第一次交给模型的信息量。
输入：源码树、日志、诊断报告、项目画像。
输出：ContextSelection，其中 files 保存文件片段，notes 保存能力和截断说明。
步骤：扫描文本→按错误路径/符号/架构相关性评分→补充引用文件→裁剪。
源码包成员仅作为只读资料；新 Agent 仍可通过工具继续读取未入选文件。
MAX_* 常量用于控制文件大小、文件数量和上下文字符量。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from src.analysis.archive_context import inspect_tar_archives
from src.analysis.build_evidence import evidence_logs
from src.analysis.diagnostics import DiagnosticReport
from src.analysis.diagnostics import compact_build_log_file
from src.analysis.project_profile import LANGUAGE_SUFFIXES
from src.analysis.project_profile import ProjectProfile
from src.analysis.source_adapter import walk_files
from src.analysis.relative_modules import ordinary_local_path, relative_module_paths


MAX_LOG_CHARS = 60_000
# 与工具读写共用文件上限；上下文数量和字符裁剪上限独立保留。
from src.runtime.text_limits import MAX_FILE_BYTES
MAX_CONTEXT_CHARS = 120_000
MAX_CONTEXT_FILES = 16
MAX_CONTEXT_FILE_CHARS = 28_000

from src.build.build_entry import BUILD_MARKERS

BUILD_FILE_NAMES = set(BUILD_MARKERS)

TEXT_SUFFIXES = {
    ".ac", ".am", ".asm", ".c", ".cc", ".cfg", ".cmake", ".conf", ".cpp",
    ".cxx", ".dsc", ".ha", ".go", ".h", ".hh", ".hpp", ".hs", ".lhs", ".in", ".java",
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".json", ".kt", ".mk", ".patch", ".pl", ".pm", ".properties",
    ".py", ".rb", ".rs", ".s", ".scala", ".sh", ".spec", ".toml", ".xml", ".cpu",
    ".yaml", ".yml", ".cabal", ".xs", ".s",
}
SKIP_PARTS = {".git", ".hg", ".svn", "node_modules", "__pycache__"}
GENERIC_BASENAMES = {
    "makefile", "gnumakefile", "package.json", "cmakelists.txt", "setup.py",
    "setup.cfg", "cargo.toml", "debian/rules", "build.pl", "makefile.pl",
}
ARCH_PATH_HINTS = {
    "aarch64": ("aarch64", "arm64", "neon"),
    "arm": ("/arm/", "armv", "neon"),
    "x86_64": ("x86_64", "amd64", "avx", "sse"),
    "x86": ("/x86/", "i386", "i686", "sse"),
    "riscv64": ("riscv", "rvv"),
    "ppc64": ("ppc", "powerpc", "vsx"),
    "s390x": ("s390",),
}
REFERENCED_REPO_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.+\-])"
    r"(?P<path>(?:debian|src|lib|include|test|tests|Tests|scripts|tools|cmake)"
    r"/[A-Za-z0-9_.+@/\-]+)"
)
INCOMPATIBLE_ARCH_PATH_HINTS = {
    "aarch64": ("x86", "amd64", "avx", "sse", "riscv", "rvv", "ppc", "s390", "wasm"),
    "arm": ("x86", "amd64", "avx", "sse", "riscv", "rvv", "ppc", "s390", "wasm"),
    "x86_64": ("aarch64", "arm64", "neon", "riscv", "rvv", "ppc", "s390", "wasm"),
    "x86": ("aarch64", "arm64", "neon", "riscv", "rvv", "ppc", "s390", "wasm"),
    "riscv64": ("x86", "amd64", "avx", "sse", "aarch64", "arm64", "neon", "ppc", "s390", "wasm"),
}


@dataclass(frozen=True)
class ContextFile:
    path: str
    content: str
    score: int
    editable: bool = True


@dataclass(frozen=True)
class ContextSelection:
    files: list[ContextFile]
    notes: list[str]


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        # 程序可以处理完整大文件，之后仍按 MAX_CONTEXT_* 摘取有限上下文。
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            return None
    except (OSError, ValueError):
        return None
    if b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")


def load_input_metadata(input_dir: Path) -> dict[str, object]:
    metadata: dict[str, object] = {}
    for path in sorted(input_dir.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.stat().st_size > 128_000:
            continue
        try:
            metadata[path.name] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            metadata[path.name] = {"read_error": str(exc)}
    return metadata


def read_initial_log(input_dir: Path) -> str:
    # 摘要、模型提示和 search_log 必须与符号/LTO 扫描使用同一份原始日志。
    log_paths = evidence_logs(input_dir)
    if not log_paths:
        return "No initial build log was provided."
    return compact_build_log_file(log_paths[0], MAX_LOG_CHARS)


def _log_tokens(log: str) -> set[str]:
    tokens = set(re.findall(r"[A-Za-z0-9_.+/-]{3,}", log.lower()))
    return {token.rsplit("/", 1)[-1] for token in tokens}


def _score(
    relative: str,
    content: str,
    log_tokens: set[str],
    report: DiagnosticReport | None,
    profile: ProjectProfile | None,
    architecture_evidence: bool = False,
) -> int:
    normalized = relative.replace("\\", "/").lower()
    name = normalized.rsplit("/", 1)[-1]
    score = 0
    symbol_score = 0
    reported_path = False
    if normalized in BUILD_FILE_NAMES or name in BUILD_FILE_NAMES:
        score += 100
    if name in log_tokens or normalized in log_tokens:
        score += 80
    if report is not None:
        mentioned_paths = [path.lower().lstrip("./") for path in report.mentioned_paths]
        if any(
            normalized == path
            or normalized.endswith("/" + path)
            or path.endswith("/" + normalized)
            for path in mentioned_paths
        ):
            score += 320
            reported_path = True
        mentioned_names = {
            path.rsplit("/", 1)[-1]
            for path in mentioned_paths
            if path.rsplit("/", 1)[-1] not in GENERIC_BASENAMES
        }
        if name in mentioned_names:
            score += 180
        lowered_content = content.lower()
        for symbol in report.symbols:
            lowered_symbol = symbol.lower()
            if not lowered_symbol or lowered_symbol not in lowered_content:
                continue
            if re.search(rf"\b{re.escape(lowered_symbol)}\s*\(", lowered_content):
                symbol_score += 120
            else:
                symbol_score += 35
        score += min(symbol_score, 360)
        if symbol_score and (
            "/arch/" in normalized
            or "/src/" in normalized
            or normalized.startswith("src/")
        ):
            score += 70
    if profile is not None:
        language = LANGUAGE_SUFFIXES.get(Path(name).suffix.lower())
        if language and language in profile.languages:
            score += 20
        target_hints = ARCH_PATH_HINTS.get(profile.target_arch or "", ())
        if any(hint in normalized for hint in target_hints):
            score += 90
        incompatible_hints = INCOMPATIBLE_ARCH_PATH_HINTS.get(
            profile.target_arch or "", ()
        )
        if any(hint in normalized for hint in incompatible_hints) and not reported_path and not architecture_evidence:
            score -= 160
    if name.endswith((".spec", ".patch", ".mk", ".cmake")):
        score += 45
    if "debian/" in normalized:
        score += 35
    if name in {"readme", "readme.md", "readme.txt"}:
        score += 5
    if architecture_evidence:
        # 源码中的架构线索值得阅读，但权重低于直接报错，不能宣称它参与构建。
        score += 120
    return score


def _is_candidate_name(relative: str) -> bool:
    normalized = relative.replace("\\", "/").lower()
    name = normalized.rsplit("/", 1)[-1]
    suffix = Path(name).suffix.lower()
    return (
        suffix in TEXT_SUFFIXES
        or normalized in BUILD_FILE_NAMES
        or name in BUILD_FILE_NAMES
        or normalized.endswith("/debian/rules")
        # .symbols.amd64 / .symbols.arm64 / .symbols.riscv64 的最后扩展名不是语言名。
        or (len(PurePosixPath(normalized).parts) == 2 and normalized.startswith("debian/")
            and re.fullmatch(r"(?:[^/]+\.)?symbols(?:\.[a-z0-9_-]+)?", name) is not None)
    )


def _paths_match(relative: str, mentioned: str) -> bool:
    normalized = relative.replace("\\", "/").lower().lstrip("./")
    other = mentioned.replace("\\", "/").lower().lstrip("./")
    return (
        normalized == other
        or normalized.endswith("/" + other)
        or other.endswith("/" + normalized)
    )


def _is_report_mentioned(
    relative: str, report: DiagnosticReport | None
) -> bool:
    return report is not None and any(
        _paths_match(relative, mentioned) for mentioned in report.mentioned_paths
    )


def _referenced_context_files(
    repo_dir: Path, seeds: list[ContextFile], known_paths: set[str]
) -> list[ContextFile]:
    """Load bounded text files explicitly referenced by high-ranked context."""
    discovered: dict[str, ContextFile] = {}
    for parent in seeds:
        if not parent.editable:
            continue
        explicit = [match.group('path').rstrip('.,:;)') for match in
                    REFERENCED_REPO_PATH_RE.finditer(parent.content[:MAX_CONTEXT_FILE_CHARS])][:32]
        local_modules = relative_module_paths(repo_dir, parent.path, parent.content)
        for raw in dict.fromkeys(explicit + local_modules):
            posix = PurePosixPath(raw)
            if posix.is_absolute() or ".." in posix.parts:
                continue
            normalized = posix.as_posix()
            if normalized in known_paths and normalized not in local_modules:
                continue
            destination = ordinary_local_path(repo_dir, normalized)
            if destination is None:
                continue
            content = _read_text(destination)
            if content is None:
                continue
            previous = discovered.get(normalized)
            if previous is not None and previous.score >= max(1, parent.score - 25):
                continue
            discovered[normalized] = ContextFile(
                normalized,
                content,
                max(1, parent.score - 25),
            )
            if len(discovered) >= 64:
                return list(discovered.values())
    return list(discovered.values())


def _context_excerpt(
    relative: str,
    content: str,
    report: DiagnosticReport | None,
    limit: int,
) -> str:
    """Keep diagnostic line/symbol neighborhoods from a large selected file."""
    if len(content) <= limit:
        return content
    lines = content.splitlines(keepends=True)
    centers: list[int] = []
    if report is not None:
        centers.extend(
            issue.source_line - 1
            for issue in report.root_causes
            if issue.path
            and issue.source_line
            and _paths_match(relative, issue.path)
        )
        if not centers and report.symbols:
            patterns = [
                re.compile(rf"\b{re.escape(symbol)}\s*\(", re.IGNORECASE)
                for symbol in report.symbols
                if symbol
            ]
            for index, line in enumerate(lines):
                if any(pattern.search(line) for pattern in patterns):
                    centers.append(index)
                    if len(centers) >= 8:
                        break
    if not centers:
        return content[:limit]

    ranges = [(0, min(40, len(lines)))]
    ranges.extend(
        (max(0, center - 45), min(len(lines), center + 46))
        for center in sorted(set(centers))
    )
    ranges.sort()
    merged: list[list[int]] = []
    for start, end in ranges:
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])

    sections = []
    for start, end in merged:
        marker = f"<<< excerpt from {relative} lines {start + 1}-{end} >>>\n"
        sections.append(marker + "".join(lines[start:end]))
    return "\n".join(sections)[:limit]


def collect_context(
    repo_dir: Path,
    initial_log: str,
    *,
    report: DiagnosticReport | None = None,
    profile: ProjectProfile | None = None,
    preferred_entries: list[str] | None = None,
    architecture_paths: list[str] | None = None,
) -> ContextSelection:
    log_tokens = _log_tokens(initial_log)
    ranked: list[ContextFile] = []
    notes: list[str] = []
    for path in walk_files(repo_dir):
        if not path.is_file() or path.is_symlink():
            continue
        relative_path = path.relative_to(repo_dir)
        if any(part in SKIP_PARTS for part in relative_path.parts):
            continue
        normalized = relative_path.as_posix()
        if not _is_candidate_name(normalized) and not _is_report_mentioned(
            normalized, report
        ):
            continue
        content = _read_text(path)
        if content is None:
            continue
        ranked.append(
            ContextFile(
                normalized,
                content,
                _score(normalized, content, log_tokens, report, profile,
                       architecture_evidence=normalized in (architecture_paths or []))
                + (240 if normalized in (preferred_entries or []) else 0),
            )
        )

    archived, archive_notes = inspect_tar_archives(
        repo_dir,
        accepts_member=lambda member: (
            _is_candidate_name(member) or _is_report_mentioned(member, report)
        ),
    )
    notes.extend(archive_notes)
    for item in archived:
        ranked.append(
            ContextFile(
                path=item.virtual_path,
                content=item.content,
                score=_score(item.member, item.content, log_tokens, report, profile),
                editable=False,
            )
        )

    ranked.sort(key=lambda item: (-item.score, item.path))
    known_paths = {item.path for item in ranked}
    # One hop from the original seeds; do not recursively walk the import graph.
    referenced = _referenced_context_files(repo_dir, ranked[:MAX_CONTEXT_FILES], known_paths)
    by_path = {item.path: item for item in ranked}
    for item in referenced:
        if item.path not in by_path or item.score > by_path[item.path].score:
            by_path[item.path] = item
    ranked = list(by_path.values())
    ranked.sort(key=lambda item: (-item.score, item.path))
    selected: list[ContextFile] = []
    used_chars = 0
    for item in ranked:
        if len(selected) >= MAX_CONTEXT_FILES:
            break
        remaining = MAX_CONTEXT_CHARS - used_chars
        if remaining <= 0:
            break
        content = _context_excerpt(
            item.path,
            item.content,
            report,
            min(remaining, MAX_CONTEXT_FILE_CHARS),
        )
        selected.append(ContextFile(item.path, content, item.score, item.editable))
        used_chars += len(content)
    if selected and not any(item.editable for item in selected):
        notes.append(
            "Selected source context exists only inside read-only archives; "
            "a materialized text worktree is required before edits can be applied."
        )
    return ContextSelection(files=selected, notes=notes)
