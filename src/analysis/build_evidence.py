"""只读取本轮明确提供的构建失败证据；不自行访问其他轮次日志。"""
from __future__ import annotations

import re
from pathlib import Path
from src.analysis.runtime_evidence import RuntimeObservations

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
OBS_TIME = re.compile(r"^\[\s*\d+(?:\.\d+)?s\]\s?")
COMPILER_VERSION = re.compile(r"The (CXX|C) compiler identification is (\S{1,40}) (\d+(?:\.\d+){1,3})\b")


def normalize_build_line(line: str) -> str:
    """去掉颜色和 OBS 秒数前缀，保留 diff 本身的空格、加号和行号位置。"""
    return OBS_TIME.sub("", ANSI.sub("", line))


def evidence_logs(input_dir: Path) -> list[Path]:
    """Bind the log supplied for this invocation, including official retry feedback.

    initial-build.log is the protocol's current input. original-build.log is only
    a compatibility fallback if the current input is absent. Never search output
    directories, infer a later log by timestamp or combine logs from other rounds.
    """
    for name in ("initial-build.log", "original-build.log"):
        path = input_dir / name
        if path.is_symlink():
            raise ValueError("original build evidence must not be a symbolic link")
        if path.exists():
            if not path.is_file():
                raise ValueError("original build evidence must be a regular file")
            return [path]
    return []


def scan_compiler_versions(lines, check_time=lambda: None, runtime=None) -> list[dict]:
    """只识别明确的 CMake 编译器版本记录，不根据错误名称猜测版本。"""
    versions, seen = [], set()
    for number, line in enumerate(lines, 1):
        if runtime is not None:
            runtime.observe(number, normalize_build_line(line))
        if number % 256 == 0:
            check_time()
        match = COMPILER_VERSION.search(normalize_build_line(line))
        if not match or match.groups() in seen:
            continue
        seen.add(match.groups())
        if len(versions) < 8:
            versions.append({"language": match[1], "compiler": match[2],
                             "version": match[3], "log_line": number})
    check_time()
    return versions


def load_build_evidence(input_dir: Path, check_time=lambda: None) -> dict:
    """仅摘要原始日志明确记录的编译器；不推测官网下一次构建的版本。"""
    observations = []
    for path in evidence_logs(input_dir):
        # Reuse one bounded original-line scan for compiler and runtime evidence.
        from src.analysis.original_log import OriginalLog
        runtime = RuntimeObservations(path.name)
        rows = OriginalLog(path, check_time).iter_line_excerpts()
        versions = scan_compiler_versions((row['text'] for row in rows), check_time, runtime)
        observations.append({"log_file": path.name, "compiler_versions": versions, 'runtime': runtime.summary()})
    return {"logs": observations, "input_policy": "current_invocation_log",
            "scope": "original_build_evidence_only", "target_build": "not_run"}
