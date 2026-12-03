"""上下文层的项目画像探测器。
输入：可编辑源码树及案例元数据；输出：ProjectProfile。
步骤：有界扫描文件→统计语言后缀→识别构建标记→读取迁移架构信息。
不执行项目脚本，检测结果只是供上下文排序和模型推理使用的证据。
例如 Cargo.toml 提示 Rust/Cargo，CMakeLists.txt 提示 CMake。
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


MAX_SCANNED_FILES = 25_000
SKIP_PARTS = {".git", "__pycache__", "node_modules", "target", ".venv", "venv"}

LANGUAGE_SUFFIXES = {
    ".s": "Assembly",
    ".asm": "Assembly",
    ".c": "C",
    ".h": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".cxx": "C++",
    ".hpp": "C++",
    ".hs": "Haskell",
    ".lhs": "Haskell",
    ".rs": "Rust",
    ".go": "Go",
    ".py": "Python",
    ".java": "Java",
    ".kt": "Kotlin",
    ".scala": "Scala",
    ".sh": "Shell",
    ".pl": "Perl",
    ".pm": "Perl",
    ".xs": "Perl XS",
    ".rb": "Ruby",
}

from src.build.build_entry import BUILD_MARKERS



@dataclass(frozen=True)
class ProjectProfile:
    languages: list[str]
    language_file_counts: dict[str, int]
    build_systems: list[str]
    build_markers: list[str]
    package_format: str | None
    source_arch: str | None
    target_arch: str | None
    migration_direction: str | None
    scanned_file_count: int
    scan_truncated: bool

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _case_metadata(metadata: dict[str, object]) -> dict[str, Any]:
    for value in metadata.values():
        if isinstance(value, dict) and (
            "platform" in value or "package" in value or "task" in value
        ):
            return value
    return {}


def detect_project_profile(repo_dir: Path, metadata: dict[str, object]) -> ProjectProfile:
    # 统一使用不跟随符号链接的有界遍历，避免扫描到仓库之外。
    from src.analysis.source_adapter import walk_files
    language_counts: Counter[str] = Counter()
    build_systems: set[str] = set()
    build_markers: list[str] = []
    scanned = 0
    truncated = False

    for path in walk_files(repo_dir):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(repo_dir)
        if any(part in SKIP_PARTS for part in relative.parts):
            continue
        scanned += 1
        if scanned > MAX_SCANNED_FILES:
            truncated = True
            break
        language = LANGUAGE_SUFFIXES.get(path.suffix.lower())
        if language:
            language_counts[language] += 1
        normalized = relative.as_posix().lower()
        name = path.name.lower()
        marker = BUILD_MARKERS.get(normalized) or BUILD_MARKERS.get(name)
        if path.suffix.lower() == ".cmake":
            marker = "CMake"
        if path.suffix.lower() == ".cabal":
            marker = "Cabal"
        if normalized == "debian/rules":
            marker = "Debian packaging"
        if marker:
            build_systems.add(marker)
            build_markers.append(relative.as_posix())

    case = _case_metadata(metadata)
    platform = case.get("platform") if isinstance(case.get("platform"), dict) else {}
    package = case.get("package") if isinstance(case.get("package"), dict) else {}
    ordered_languages = [name for name, _ in language_counts.most_common()]
    return ProjectProfile(
        languages=ordered_languages,
        language_file_counts=dict(language_counts.most_common()),
        build_systems=sorted(build_systems),
        build_markers=sorted(set(build_markers)),
        package_format=str(package.get("source_format")) if package.get("source_format") else None,
        source_arch=str(platform.get("source_arch")) if platform.get("source_arch") else None,
        target_arch=str(platform.get("target_arch")) if platform.get("target_arch") else None,
        migration_direction=str(platform.get("direction")) if platform.get("direction") else None,
        scanned_file_count=min(scanned, MAX_SCANNED_FILES),
        scan_truncated=truncated,
    )
