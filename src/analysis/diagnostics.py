"""上下文层的构建日志分析器，不调用模型、不修改源码。
输入：初始构建日志文本，或交给 compact_build_log_file 的日志文件。
输出：DiagnosticReport，包含错误位置、根因候选和聚焦日志。
步骤：限制读取规模→识别错误行→判断错误类别→排序→保留相关上下文。
make 等包装层退出信息可能只是后果，评分优先保留更直接的编译或测试错误。
这些规则是启发式线索，不能单凭诊断报告宣称根因已确认。
"""
from __future__ import annotations

from src.domains.portability.architecture import failure_hint

import heapq
import re
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


MAX_ROOT_CAUSES = 6
MAX_ROOT_CAUSES_PER_PATH = 3
MAX_FOCUSED_LOG_CHARS = 18_000
MAX_COMPACT_SIGNAL_RANGES = 20
LARGE_LOG_THRESHOLD_BYTES = 96 * 1024 * 1024
LARGE_LOG_SAMPLE_BYTES = 512 * 1024
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
RUST_LOCATION_RE = re.compile(
    r"^\s*-->\s+(?P<path>[^:\s][^:]*):(?P<line>\d+)(?::(?P<column>\d+))?"
)
PYTHON_LOCATION_RE = re.compile(
    r'^\s*File\s+["\'](?P<path>[^"\']+)["\'],\s+line\s+(?P<line>\d+)'
)
FILE_LOCATION_RE = re.compile(
    r"(?P<path>(?:[A-Za-z0-9_.+\-]+/)*[A-Za-z0-9_.+\-]+\."
    r"(?:c|cc|cpp|cxx|h|hh|hpp|s|S|asm|rs|go|py|js|jsx|mjs|cjs|ts|tsx|java|kt|scala|sh|pl|pm|rb|"
    r"toml|yaml|yml|json|xml|spec|cmake|mk|in|ac|am))"
    r":(?P<line>\d+)(?::(?P<column>\d+))?"
)
BUILD_FILE_LOCATION_RE = re.compile(
    r"(?P<path>(?:[A-Za-z0-9_.+\-]+/)*(?:Makefile|GNUmakefile|debian/rules))"
    r":(?P<line>\d+)(?::(?P<column>\d+))?"
)
REPOSITORY_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.+\-])"
    r"(?P<path>(?:\./)?(?:debian|src|lib|include|test|tests|Tests|scripts|tools|cmake)"
    r"/[A-Za-z0-9_.+@/\-]+)"
)
SHELL_LOCATION_RE = re.compile(r'(?P<path>(?:\./)?(?:[A-Za-z0-9_.+\-]+/)+[A-Za-z0-9_.+\-]+):\s*(?P<line>\d+):\s*(?:Bad substitution|Syntax error)', re.I)
ERROR_CODE_RE = re.compile(r"\berror\[(?P<code>[A-Z]\d{3,5})\]", re.IGNORECASE)
QUOTED_SYMBOL_RE = re.compile(r"[`'](?P<symbol>[A-Za-z_][A-Za-z0-9_:!.<>-]{2,})[`']")
CALL_SYMBOL_RE = re.compile(r"\b(?P<symbol>[A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
BRACKETED_TEST_SYMBOL_RE = re.compile(r"\[(?P<symbol>[A-Za-z_][A-Za-z0-9_]{2,})\]")
IGNORED_CALL_SYMBOLS = {
    "assert", "assert_eq", "assert_throws", "check", "check_eq", "check_unary",
    "error", "expected", "function", "make", "require", "return", "test_case",
}

ARCHITECTURE_PATTERNS = {
    "x86_64": re.compile(r"\b(?:x86_64|amd64)\b", re.IGNORECASE),
    "x86": re.compile(r"\b(?:i[3-6]86|x86)\b", re.IGNORECASE),
    "aarch64": re.compile(r"\b(?:aarch64|arm64)\b", re.IGNORECASE),
    "arm": re.compile(r"\barm(?:v[5-8][a-z]*)?\b", re.IGNORECASE),
    "riscv64": re.compile(r"\b(?:riscv64|risc-v)\b", re.IGNORECASE),
    "ppc64": re.compile(r"\b(?:ppc64|powerpc64)\b", re.IGNORECASE),
    "s390x": re.compile(r"\bs390x\b", re.IGNORECASE),
}

SIGNAL_HINTS = (
    "error", "fail", "fatal", "undefined", "illegal", "sigill", "panic",
    "segmentation", "sigsegv", "sigabrt", "sigbus", "segfault", "core dumped", "cannot find", "no such file",
    "can't get", "timed out", "timeout", "killed with signal", "build stopped",
    "unknown instruction", "no such instruction", "unknown opcode", "unknown register",
    "unrecognized command-line option", "unsupported architecture", "unknown mnemonic", "bad substitution",
    "file format not recognized", "unrecognized file format", "unsupported file format",
    "invalid dos header", "invalid pe header", "invalid pe/coff header",
    "unexpected sframe format version",
    "cannot assign", "cannot convert", "not declared", "no member named",
    "not a type identifier", "undeclared name", "incompatible",
    "relocation", "recompile with",
)


def normalize_log_line(line: str) -> str:
    """Remove presentation prefixes without changing diagnostic option text."""
    line = ANSI_RE.sub("", line)
    line = re.sub(r"^\s*\d+:\s*", "", line)
    line = re.sub(r"^\s*\[\s*\d+(?:\.\d+)?s\]\s*", "", line)
    return re.sub(r"^\s*\d+:\s*", "", line).strip()


def is_command_echo(line: str) -> bool:
    """Recognize clear command invocations, not `gcc: error:` diagnostics.

    Unrecognized text remains available to normal analysis and log-reading tools.
    This is a conservative syntax check, not shell execution or shell parsing.
    """
    text = normalize_log_line(line)
    text = re.sub(r"^(?:\+|\$)\s+", "", text)
    for _ in range(8):
        prefix = re.match(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S+|env|ccache|sccache|distcc)\s+", text)
        if not prefix:
            break
        text = text[prefix.end():]
    match = re.match(r'''^(?:"([^"]+)"|'([^']+)'|(\S+))(?:\s+|$)(.*)$''', text)
    if not match:
        return False
    program = next(value for value in match.groups()[:3] if value is not None)
    name = program.replace("\\", "/").rsplit("/", 1)[-1]
    if re.match(r"^(?:error|warning|fatal)\b", match[4], re.I):
        return False
    return bool(re.fullmatch(
        r"(?:(?:[A-Za-z0-9_+.]+-)*(?:gcc|g\+\+|cc|c\+\+|clang(?:\+\+)?|ld(?:\.(?:bfd|gold|lld))?|"
        r"objcopy|objdump|ar|ranlib|as)(?:-\d+(?:\.\d+)*)?|"
        r"make|gmake|ninja|cmake|meson|libtool|(?:python|perl|ruby)(?:\d+(?:\.\d+)*)?|"
        r"echo|printf|sed|grep|awk|cat)", name, re.I))


@dataclass(frozen=True)
class LogIssue:
    line_number: int
    text: str
    category: str
    severity: str
    score: int
    path: str | None = None
    source_line: int | None = None
    error_code: str | None = None


@dataclass(frozen=True)
class DiagnosticReport:
    root_causes: list[LogIssue]
    mentioned_paths: list[str]
    error_codes: list[str]
    symbols: list[str]
    architectures: list[str]
    focused_log: str
    original_line_count: int
    focused_line_count: int

    def as_dict(self, *, include_focused_log: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {
            "root_causes": [asdict(issue) for issue in self.root_causes],
            "mentioned_paths": self.mentioned_paths,
            "error_codes": self.error_codes,
            "symbols": self.symbols,
            "architectures": self.architectures,
            "original_line_count": self.original_line_count,
            "focused_line_count": self.focused_line_count,
        }
        if include_focused_log:
            result["focused_log"] = self.focused_log
        return result


def _normalize_path(path: str) -> str:
    normalized = path.replace("\\", "/")
    for marker in ("/<<PKGBUILDDIR>>/", "<<PKGBUILDDIR>>/"):
        if marker in normalized:
            normalized = normalized.split(marker, 1)[1]
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _location_near(lines: list[str], index: int) -> tuple[str | None, int | None]:
    framework_fallback = None
    offsets = (
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        -1, -2, -3, -4, -5, -6, -7, -8,
    )
    for offset in offsets:
        candidate_index = index + offset
        if candidate_index < 0 or candidate_index >= len(lines):
            continue
        candidate = re.sub(r"^\s*\d+:\s*", "", lines[candidate_index])
        match = (
            SHELL_LOCATION_RE.search(candidate)
            or RUST_LOCATION_RE.search(candidate)
            or PYTHON_LOCATION_RE.search(candidate)
            or FILE_LOCATION_RE.search(candidate)
            or BUILD_FILE_LOCATION_RE.search(candidate)
        )
        if match:
            location = (_normalize_path(match.group("path")), int(match.group("line")))
            if re.search(r'(?:^|/)(?:mocha|jest[^/]*|node:test)/', location[0]):
                framework_fallback = framework_fallback or location
                continue
            return location
    return framework_fallback or (None, None)


def classify_log_line(line: str) -> tuple[str, str, int] | None:
    line = normalize_log_line(line)
    if is_command_echo(line):
        return None
    lowered = line.lower()
    if lowered.startswith('installed documentation verification failed.') or re.fullmatch(r'\s*"unresolved_examples"\s*:\s*\[\s*',lowered):
        return "documentation", "error", 105
    if re.search(r":\d+:\s*\*\*\* unterminated call to function .+missing .+stop\.",lowered):
        return "make-syntax", "error", 105
    if re.search(r"(?:^|/)(?:ba|da|k|z)?sh: (?:line \d+: |\d+: )?.+: permission denied$",lowered):
        return "command-launch", "error", 102
    # An echoed Make recipe comment is not an undefined-symbol diagnostic.
    # Key-generation progress can be interleaved immediately before the '#'.
    # Keep TAP '# not ok' and real '# error:' diagnostics available below.
    if re.fullmatch(r'[.+*\s]*#\s*check\b[^\r\n]*\bno undefined symbols\b[.\s]*', lowered):
        return None
    # A successful test summary contains the word "failed" but is not a
    # failure. Do not discard a separate error merely because tests passed.
    if re.fullmatch(r"100% tests passed,\s*0 tests failed out of \d+", lowered):
        return None
    # A negative-test group title is not itself an error outcome. Keep explicit
    # diagnostics such as "error: unsupported architecture" and failed results.
    if re.fullmatch(r'\s*with an? unsupported (?:architecture|platform|runtime)\s*', line, re.I):
        return None
    if re.match(r'^\s*(?:[✓✔]|PASS\b|SKIP\b|ok\s+\d+\b)', line, re.I) and not re.search(r'\b(?:FAIL|AssertionError)\b', line):
        return None
    if re.match(r'^\s*(?:#\s*)?not ok\b', line, re.I) or re.search(r'\bFailed tests?\b', line):
        return "test", "error", 92
    # Allocator aborts may contain none of the generic error/signal words.
    # Match complete diagnostics, not quoted source, test names or prose.
    if re.fullmatch(
        r"(?:free\(\): )?double free(?: or corruption)?"
        r"(?: \([^\r\n()]+\)| detected in tcache \d+)?"
        r"|(?:free|munmap_chunk)\(\): invalid pointer"
        r"|malloc\(\): (?:memory corruption(?: \(fast\))?|corrupted top size|unaligned tcache chunk detected)",
        lowered,
    ):
        return "test-or-runtime", "fatal", 100
    if re.search(r"^(?:/[^:]+: \d+: )?cd: (?:can't cd to|cannot (?:cd|change directory))", lowered):
        return "missing-file-or-dependency", "error", 100
    if re.fullmatch(r'compiled library .+ makes inconsistent assumptions over library .+', lowered) or re.fullmatch(r'error: the file .+ is not a compilation unit description', lowered):
        return 'compilation', 'error', 100
    if re.search(r'\bbfd\b.*\bassertion fail\b|\bld(?:\.[\w-]+)? terminated with signal \d+', lowered):
        return 'linker-internal', 'fatal', 105
    if re.search(r'hidden symbol .+ is referenced by dso\b', lowered):
        return 'linker', 'error', 100
    if ("failed to extract bounding box from generated diagram" in lowered
            or re.match(r'^error: (?:layout type|format): .+ not recognized\. use one of:', lowered)
            or re.match(r"^help2man: can't get .+ info from ", lowered)
            or re.match(r"^(?:sphinx\.errors\.extensionerror:|extension error \()", lowered)):
        return "documentation", "error", 105
    if re.match(r'^(?:indexerror|keyerror):\s+\S', lowered):
        return "test-or-runtime", "error", 95
    if re.search(r':\d+: [\w.+-]+: syntax error$', lowered):
        return "parser", "error", 98
    if re.fullmatch(r".+ differ: byte \d+(?:, line \d+)?", line):
        return "test", "error", 100
    if re.search(r"\b(?:glib|glib-gobject|gobject)-critical\b.*\bassertion\b.*\bfailed\b", lowered):
        return "test-or-runtime", "fatal", 100
    if not any(hint in lowered for hint in SIGNAL_HINTS):
        return None
    if "warning:" in lowered and "error:" not in lowered:
        return None
    if re.search(r"file format not recognized|unrecognized file format|unsupported file format|invalid (?:dos|pe(?:/coff)?) header|unexpected sframe format version", lowered):
        return "binary-format", "error", 100
    if "relocation" in lowered and re.search(
            r"cannot be used|can not be used|requires dynamic|not representable|overflow|truncated to fit", lowered):
        return "linker", "error", 100
    if (
        "build killed with signal term" in lowered
        or "timed out after" in lowered
        or "timeout expired" in lowered
        or "maximum execution time exceeded" in lowered
    ):
        return "timeout", "fatal", 110
    if "bad substitution" in lowered:
        return "shell-compatibility", "error", 102
    if "dpkg-buildpackage: error:" in lowered:
        return "build-wrapper", "error", 15
    if re.search(r"(?:make(?:\[\d+\])?|ninja): .*\*\*\*|build stopped", lowered):
        return "build-wrapper", "error", 18
    if "dh_auto_" in lowered and ("error:" in lowered or "returned exit code" in lowered):
        return "build-wrapper", "error", 25
    if "collect2: error: ld returned" in lowered:
        return "build-wrapper", "error", 30
    if "final link failed" in lowered:
        return "build-wrapper", "error", 30
    if "could not compile" in lowered and "previous error" in lowered:
        return "build-wrapper", "error", 30
    if lowered.startswith('importerror:') and ': undefined symbol:' in lowered:
        return "runtime-loader", "error", 102
    if "undefined reference" in lowered or "undefined symbol" in lowered:
        return "linker", "error", 100
    if re.search(r"(?:^|/)(?:ld(?:\.[a-z0-9_-]+)?|[a-z0-9_-]*-ld): error:", lowered):
        return "linker", "error", 100
    # 类别只是调查提示；运行时非法指令仍交给原有分支，不认定为 CPU 根因。
    hint = failure_hint(line)
    if hint in {"assembly_or_target_option", "compiler_option_or_target_selection"}:
        return "architecture", "error", 105
    if "fatal error:" in lowered:
        return "compilation", "fatal", 100
    if re.search(r"\berror\[[a-z]\d{3,5}\]", lowered):
        return "compilation", "error", 100
    if (
        "this macro cannot be used on the current target" in lowered
        and "error:" in lowered
    ):
        return "architecture", "error", 105
    if "is not valid for this target" in lowered and "error:" in lowered:
        return "architecture", "error", 105
    if "exec format error" in lowered:
        return "architecture", "error", 100
    if "illegal instruction" in lowered:
        return "architecture", "error", 100
    if re.search(r"\bsigill\b", lowered):
        return "architecture", "fatal", 100
    # Signal names in actual failure outcomes are direct runtime evidence.
    # Merely mentioning a signal constant/handler in source is not a failure.
    if (re.search(r"\b(?:sigsegv|sigabrt|sigbus|segfault)\b", lowered)
            and re.search(r"killed by signal|uncaught target signal|signal:\s*\d+|\bfail(?:ed)?\b|\((?:sigsegv|sigabrt|sigbus|segfault)\)", lowered)):
        return "test-or-runtime", "fatal", 100
    if re.search(r"\bfatal python error:\s*(?:aborted|segmentation fault|bus error)\b", lowered):
        return "test-or-runtime", "fatal", 100
    if "segmentation fault" in lowered or "core dumped" in lowered:
        return "test-or-runtime", "fatal", 100
    if re.match(r"\s*(?:assertionerror(?:\s+\[[^\]]+\])?|attributeerror|importerror|modulenotfounderror|"
                r"typeerror|valueerror|runtimeerror|oserror|syntaxerror):", line, re.IGNORECASE):
        return "test-or-runtime", "error", 95
    if "error: check" in lowered or "assertion failed" in lowered:
        return "test", "error", 98
    if re.match(r"\s*---\s+FAIL:", line):
        return "test", "error", 100
    if re.search(r"\*\*\*\s+failed!\s+exception:", lowered):
        return "test-or-runtime", "error", 100
    if re.match(r"\s*panic:", line, re.IGNORECASE):
        return "test-or-runtime", "fatal", 100
    if re.match(r"\s*FAIL\s+\S+", line):
        return "test", "error", 92
    if re.search(r"\b(?:tests?|checks?)\b.*\b(?:failed|failure)\b", lowered):
        return "test", "error", 85
    if lowered.startswith("failed:") or " failed: " in lowered:
        return "build-step", "error", 78
    if re.search(r"\b(?:cmake|configure|meson)(?:\s+error|: error)", lowered):
        return "configuration", "error", 90
    # An explicitly failed library link probe is upstream evidence; an ordinary
    # 'checking ... no' alone remains a normal feature test, not a build error.
    if re.fullmatch(r'[\w.+ -]{1,100} link failed[.!]?', lowered):
        return "configuration", "error", 85
    if re.search(r"\bdh_[a-z0-9_]+: (?:error|cannot find)", lowered):
        return "packaging", "error", 88
    if "help2man:" in lowered and "can't get" in lowered:
        return "packaging", "error", 95
    if "no such file or directory" in lowered or "cannot find" in lowered:
        return "missing-file-or-dependency", "error", 90
    if re.match(r"\s*error:\s+\S", line, re.IGNORECASE):
        return "tool-error", "error", 88
    if "error:" in lowered:
        return "compilation-or-build", "error", 75
    if re.search(r"cannot\s+(?:assign|convert)|not declared|no member named|not a type identifier|undeclared name|\bincompatible\b", lowered):
        return "compilation-or-build", "error", 80
    return None


# Existing compactors keep using the same classifier.
_classify = classify_log_line


class WarningTraceContext:
    """Recognize an explicitly reported warning's traceback, not all earlier errors.

    The wrapper must itself say WARNING and announce an exception. A new
    command or unrelated diagnostic ends this context, including interleaved
    output from parallel jobs. No later success line erases arbitrary errors.
    """
    def __init__(self):
        self.remaining = 0
        self.in_trace = False
        self.ended = False
        self.chained = False

    def classify(self, line):
        text = normalize_log_line(line)
        if re.search(r'\bWARNING:.*(?:following exception|exception was raised)', text):
            self.remaining, self.in_trace, self.ended, self.chained = 80, False, False, False
            return classify_log_line(line)
        if not self.remaining:
            return classify_log_line(line)
        self.remaining -= 1
        if not text:
            return None
        if re.match(r'^(?:The above exception|During handling of the above exception)', text):
            self.chained = True
            return None
        if text.startswith('Traceback (most recent call last):'):
            if not self.ended or self.chained:
                self.in_trace, self.ended, self.chained = True, False, False
                return None
        elif self.in_trace and re.match(r'^[\w.]+(?:Error|Exception|Warning):', text):
            self.in_trace, self.ended = False, True
            return None
        elif self.in_trace and not is_command_echo(line):
            # Preserve compiler/tool diagnostics interleaved into a traceback.
            if classify_log_line(line) is None:
                return None
        self.remaining, self.in_trace = 0, False
        return classify_log_line(line)


def compact_build_log(log: str, max_chars: int = 60_000) -> str:
    """Keep likely failure regions from a large log instead of only head and tail."""
    cleaned = ANSI_RE.sub("", log)
    if len(cleaned) <= max_chars:
        return cleaned

    lines = cleaned.splitlines()
    signal_indexes: list[tuple[int, int]] = []
    warning_context = WarningTraceContext()
    for index, line in enumerate(lines):
        classification = warning_context.classify(line)
        if classification is not None:
            signal_indexes.append((classification[2], index))

    ranked_indexes = sorted(
        signal_indexes,
        key=lambda item: (item[0], item[1] / max(1, len(lines))),
        reverse=True,
    )
    selected_indexes: list[int] = []
    for _score, index in ranked_indexes:
        if any(abs(index - existing) <= 8 for existing in selected_indexes):
            continue
        selected_indexes.append(index)
        if len(selected_indexes) >= MAX_COMPACT_SIGNAL_RANGES:
            break

    ranges: list[tuple[int, int]] = [(0, min(len(lines), 35))]
    ranges.extend(
        (max(0, index - 6), min(len(lines), index + 9))
        for index in selected_indexes
    )
    ranges.append((max(0, len(lines) - 80), len(lines)))
    ranges.sort()

    merged: list[list[int]] = []
    for start, end in ranges:
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])

    sections: list[str] = []
    for start, end in merged:
        sections.append(
            f"--- original log lines {start + 1}-{end} ---\n"
            + "\n".join(lines[start:end])
        )
    compacted = "\n\n".join(sections)
    if len(compacted) <= max_chars:
        return compacted

    # Merged nearby regions can begin far before their strongest signal.
    # Preserve ranked signal lines before cropping any surrounding section.
    anchor_budget = max_chars // 2
    anchors = ['--- selected signals at original log line numbers ---']
    used = len(anchors[0]) + 1
    for index in selected_indexes:
        remaining = anchor_budget - used
        if remaining <= 32:
            break
        line = f'{index + 1}: ' + _clip_log_line(lines[index], min(800, remaining - 24))
        anchors.append(line)
        used += len(line) + 1
        # Keep the actual source frame beside its error when merged head/tail
        # ranges must be cropped. Never invent a source or original line number.
        path, source_line = _location_near(lines, index)
        if path and source_line:
            for nearby in range(max(0,index-8),min(len(lines),index+13)):
                match = FILE_LOCATION_RE.search(lines[nearby])
                if nearby==index or not match or _normalize_path(match['path'])!=path or int(match['line'])!=source_line:
                    continue
                remaining = anchor_budget-used
                if remaining>48:
                    frame=f'{nearby+1}: '+_clip_log_line(lines[nearby],min(400,remaining-16))
                    anchors.append(frame);used+=len(frame)+1
                break
    anchor_text = '\n'.join(anchors) if len(anchors) > 1 else ''
    remainder = max(0, max_chars - len(anchor_text) - 2)
    per_section = max(1, remainder // max(1, len(sections)))
    shortened = "\n\n".join(section[:per_section] for section in sections)
    return (anchor_text + '\n\n' + shortened[:remainder])[:max_chars]


def _clip_log_line(line: str, limit: int = 800) -> str:
    line = line.rstrip("\r\n")
    if len(line) <= limit:
        return line
    tail_size = min(160, limit // 4)
    return line[: limit - tail_size - 5] + " ... " + line[-tail_size:]


def _sample_large_log(path: Path, max_chars: int) -> str:
    """Bound I/O for exceptionally large logs while sampling their full timeline."""
    size = path.stat().st_size
    head_size = 2 * 1024 * 1024
    tail_size = 24 * 1024 * 1024
    sample_count = 12
    ranges: list[tuple[int, int]] = [(0, min(size, head_size))]
    middle_start = head_size
    middle_end = max(middle_start, size - tail_size)
    if middle_end > middle_start:
        span = middle_end - middle_start
        for index in range(sample_count):
            center = middle_start + (span * (index + 1)) // (sample_count + 1)
            start = max(middle_start, center - LARGE_LOG_SAMPLE_BYTES // 2)
            ranges.append((start, min(size, start + LARGE_LOG_SAMPLE_BYTES)))
    ranges.append((max(0, size - tail_size), size))

    sampled: list[str] = []
    with path.open("rb") as stream:
        for start, end in ranges:
            stream.seek(start)
            data = stream.read(end - start)
            if start > 0:
                newline = data.find(b"\n")
                if newline >= 0:
                    data = data[newline + 1 :]
            if end < size:
                newline = data.rfind(b"\n")
                if newline >= 0:
                    data = data[: newline + 1]
            sampled.append(
                f"--- sampled bytes {start}-{end} of {size} ---\n"
                + data.decode("utf-8", errors="replace")
            )
    return compact_build_log("\n".join(sampled), max_chars)


def _start_signal_snippet(
    issue: tuple[str, str, int],
    scan_line: str,
    line_number: int,
    clipped: str,
    before: deque[tuple[int, str]],
) -> dict[str, Any]:
    normalized_text = re.sub(r"^\s*\d+:\s*", "", scan_line).strip()
    return {
        "score": issue[2],
        "signature": (issue[0], normalized_text),
        "signal_line": line_number,
        "before": list(before),
        "signal": (line_number, clipped),
        "after": deque(maxlen=8),
        "remaining": 8,
    }


def compact_build_log_file(path: Path, max_chars: int = 60_000) -> str:
    """Stream a potentially huge log while retaining its strongest failure regions."""
    size = path.stat().st_size
    if size <= max_chars:
        return ANSI_RE.sub("", path.read_text(encoding="utf-8", errors="replace"))
    if size > LARGE_LOG_THRESHOLD_BYTES:
        return _sample_large_log(path, max_chars)
    head: list[tuple[int, str]] = []
    tail: deque[tuple[int, str]] = deque(maxlen=80)
    before: deque[tuple[int, str]] = deque(maxlen=6)
    strongest: list[tuple[int, int, int, dict[str, Any]]] = []
    serial = 0
    active: dict[str, Any] | None = None
    warning_context = WarningTraceContext()

    def finish_active() -> None:
        nonlocal active, serial
        if active is None:
            return
        serial += 1
        entry = (active["score"], active["signal_line"], serial, active)
        if len(strongest) < MAX_COMPACT_SIGNAL_RANGES:
            heapq.heappush(strongest, entry)
        elif entry[:2] > strongest[0][:2]:
            heapq.heapreplace(strongest, entry)
        active = None

    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line_number, raw_line in enumerate(stream, start=1):
            cleaned = ANSI_RE.sub("", raw_line)
            clipped = _clip_log_line(cleaned)
            if line_number <= 35:
                head.append((line_number, clipped))
            tail.append((line_number, clipped))

            scan_line = cleaned
            if len(scan_line) > 12_000:
                scan_line = scan_line[:10_000] + scan_line[-2_000:]
            classification = warning_context.classify(scan_line)

            if active is None:
                if classification is not None:
                    active = _start_signal_snippet(
                        classification, scan_line, line_number, clipped, before
                    )
            elif classification is not None:
                candidate = _start_signal_snippet(
                    classification, scan_line, line_number, clipped, before
                )
                if candidate["signature"] == active["signature"]:
                    active = candidate
                else:
                    finish_active()
                    active = candidate
            else:
                active["after"].append((line_number, clipped))
                active["remaining"] -= 1
                if active["remaining"] <= 0:
                    finish_active()

            before.append((line_number, clipped))

    finish_active()

    def render_lines(entries: list[tuple[int, str]], budget: int) -> str:
        if not entries or budget <= 0:
            return ""
        per_line = max(60, budget // len(entries) - 16)
        rendered = [
            f"{number}: {_clip_log_line(text, per_line)}" for number, text in entries
        ]
        return "\n".join(rendered)[:budget]

    head_budget = max_chars // 12
    tail_budget = max_chars // 8
    separator_budget = 600
    signal_budget = max(0, max_chars - head_budget - tail_budget - separator_budget)
    snippets = sorted((entry[3] for entry in strongest),
                      key=lambda item: (item['score'], item['signal_line']), reverse=True)
    # Small presentation budgets retain fewer useful regions, rather than
    # twenty headers whose clipped bodies omit the actual failure.
    snippets = snippets[:max(1, signal_budget // 240)]
    snippets.sort(key=lambda item: item["signal_line"])
    per_snippet = signal_budget // max(1, len(snippets))
    signal_sections: list[str] = []
    for snippet in snippets:
        entries = (
            [snippet["signal"]]
            + snippet["before"]
            + list(snippet["after"])
        )
        body = render_lines(entries, max(0, per_snippet - 80))
        signal_sections.append(
            f"--- failure region near original line {snippet['signal_line']} ---\n{body}"
        )

    sections = [
        "--- original log head ---\n" + render_lines(head, head_budget),
        *signal_sections,
        "--- original log tail ---\n" + render_lines(list(tail), tail_budget),
    ]
    return "\n\n".join(section for section in sections if section.strip())[:max_chars]


def _focused_excerpt(lines: list[str], issues: list[LogIssue]) -> str:
    ranges: list[tuple[int, int]] = []
    for issue in issues:
        index = issue.line_number - 1
        ranges.append((max(0, index - 4), min(len(lines), index + 7)))
    ranges.sort()
    merged: list[list[int]] = []
    for start, end in ranges:
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])

    sections: list[str] = []
    for start, end in merged:
        numbered = [f"{number + 1}: {lines[number]}" for number in range(start, end)]
        sections.append(f"--- log lines {start + 1}-{end} ---\n" + "\n".join(numbered))
    excerpt = "\n\n".join(sections)
    return excerpt[:MAX_FOCUSED_LOG_CHARS]


def analyze_build_log(log: str) -> DiagnosticReport:
    cleaned = ANSI_RE.sub("", log)
    lines = cleaned.splitlines()
    candidates: list[LogIssue] = []
    all_codes: set[str] = set()
    architectures = {
        name for name, pattern in ARCHITECTURE_PATTERNS.items() if pattern.search(cleaned)
    }
    warning_context = WarningTraceContext()

    for index, line in enumerate(lines):
        classification = warning_context.classify(line)
        if classification is None:
            continue
        display_line = re.sub(r"^\s*\d+:\s*", "", line).strip()
        category, severity, score = classification
        path, source_line = _location_near(lines, index)
        code_match = ERROR_CODE_RE.search(display_line)
        error_code = code_match.group("code").upper() if code_match else None
        if error_code:
            all_codes.add(error_code)
        if path and index < len(lines) // 3 and "conftest" in path.lower():
            score -= 45
        candidates.append(
            LogIssue(
                line_number=index + 1,
                text=display_line[:1000],
                category=category,
                severity=severity,
                score=score,
                path=path,
                source_line=source_line,
                error_code=error_code,
            )
        )

    meaningful = [item for item in candidates if item.category != "build-wrapper"]
    pool = meaningful or candidates

    ranked = sorted(
        pool,
        key=lambda item: (item.score, item.line_number / max(1, len(lines))),
        reverse=True,
    )
    selected: list[LogIssue] = []
    seen: set[tuple[str, str, str | None]] = set()
    selected_per_path: dict[str, int] = {}
    for item in ranked:
        signature = (item.category, item.text, item.path)
        if signature in seen:
            continue
        if (
            item.path
            and selected_per_path.get(item.path, 0) >= MAX_ROOT_CAUSES_PER_PATH
        ):
            continue
        seen.add(signature)
        selected.append(item)
        if item.path:
            selected_per_path[item.path] = selected_per_path.get(item.path, 0) + 1
        if len(selected) >= MAX_ROOT_CAUSES:
            break
    selected.sort(key=lambda item: item.line_number)

    focused_log = _focused_excerpt(lines, selected)
    symbols: set[str] = set()
    symbol_evidence = "\n".join(item.text for item in selected) + "\n" + focused_log
    path_evidence = "\n".join(item.text for item in selected)
    mentioned_paths = sorted(
        {item.path for item in selected if item.path}
        | {
            _normalize_path(match.group("path")).rstrip(".,:;)")
            for match in REPOSITORY_PATH_RE.finditer(path_evidence)
        }
    )
    symbols.update(
        match.group("symbol") for match in QUOTED_SYMBOL_RE.finditer(symbol_evidence)
    )
    symbols.update(
        match.group("symbol")
        for match in CALL_SYMBOL_RE.finditer(symbol_evidence)
        if match.group("symbol").lower() not in IGNORED_CALL_SYMBOLS
    )
    symbols.update(
        match.group("symbol")
        for match in BRACKETED_TEST_SYMBOL_RE.finditer(symbol_evidence)
        if match.group("symbol").lower() not in IGNORED_CALL_SYMBOLS
    )

    return DiagnosticReport(
        root_causes=selected,
        mentioned_paths=mentioned_paths,
        error_codes=sorted(all_codes),
        symbols=sorted(symbols),
        architectures=sorted(architectures),
        focused_log=focused_log,
        original_line_count=len(lines),
        focused_line_count=len(focused_log.splitlines()),
    )
