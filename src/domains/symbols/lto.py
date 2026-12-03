"""Read original compiler/link commands and inspect effective Debian LTO options."""
from __future__ import annotations

import re
from pathlib import Path
from src.analysis.build_evidence import evidence_logs
from src.analysis.build_evidence import normalize_build_line

COMPILER = re.compile(r"(?<![\w-])(?:g\+\+|c\+\+|gcc|cc|clang\+\+|clang)(?:-\d+)?(?=\s|$)")
LTO_FLAG = re.compile(r"(?<!\S)(-flto(?:=[\w+-]+)?|-fno-lto)(?=\s|$)")
ASSIGNMENT = re.compile(r"^(?:export\s+)?DEB_BUILD_MAINT_OPTIONS\s*(:=|\+=|\?=|=)\s*(.*?)\s*$")


def scan_lto_commands(lines, check_time=lambda: None) -> dict:
    """扫描完整日志，只保留命令计数、行号和少量参数，避免增加大段模型输入。

    只把实际编译器命令作为线索；注释、提示中的 -flto 不证明构建启用 LTO。
    同一命令的最后一个 -flto/-fno-lto 决定本工具记录的显式状态。
    """
    counts = {"compile": 0, "shared_link": 0, "other_link": 0}
    samples, disabled = [], 0
    shared_links = {}
    for number, raw in enumerate(lines, 1):
        if number % 256 == 0:
            check_time()
        line = normalize_build_line(raw).strip()
        if line.startswith("#") or not COMPILER.search(line):
            continue
        flags = LTO_FLAG.findall(line)
        if not flags:
            continue
        if flags[-1] == "-fno-lto":
            disabled += 1
            continue
        stage = ("compile" if re.search(r"(?<!\S)-c(?=\s|$)", line) else
                 "shared_link" if re.search(r"(?<!\S)-shared(?=\s|$)", line) else
                 "other_link")
        counts[stage] += 1
        if stage == "shared_link" and len(shared_links) < 64:
            # Only attribute LTO to a library named by a real driver command.
            driver = line.split(maxsplit=1)[0].rsplit("/", 1)[-1]
            if COMPILER.fullmatch(driver):
                name = re.search(r"(?:^|\s)-Wl,-(?:soname|h),([A-Za-z0-9_+.-]+)(?=\s|$)", line)
                if name:
                    shared_links[name[1]] = {"log_line": number, "last_lto_flag": flags[-1]}

        # 每个阶段最多两个样本；不把源码内容或整个编译命令塞进提示词。
        if sum(item["stage"] == stage for item in samples) < 2:
            samples.append({"log_line": number, "stage": stage, "explicit_flags": flags[-4:]})
    check_time()
    return {"observed": any(counts.values()), "command_counts": counts,
            "explicitly_disabled_commands": disabled, "samples": samples, "shared_links": shared_links,
            "scope": "original_log_explicit_compiler_flags", "root_cause": "not_proven",
            "target_build": "not_run"}


def load_lto_commands(input_dir: Path, check_time=lambda: None) -> dict:
    """只扫描原始构建的开关，不用后续构建结果倒推或排除修复候选。"""
    observations = []
    for path in evidence_logs(input_dir):
        with path.open(encoding="utf-8", errors="replace") as stream:
            observations.append({"log_file": path.name, **scan_lto_commands(stream, check_time)})
    if not observations:
        return scan_lto_commands((), check_time)
    result = dict(observations[0])
    result["observed"] = any(item["observed"] for item in observations)
    result["logs"] = observations
    return result


def inspect_maint_options(text: str) -> dict:
    """只解释简单的顶层 DEB_BUILD_MAINT_OPTIONS，不声称检查全部 Make 语法。

    条件赋值、变量展开、续行、override、recipe 中的赋值一律不自动改写。
    读取支持范围内的 optimize 设置，区分继承默认值、显式启用和显式关闭。
    """
    options, assignments, unsupported = [], [], []
    depth = 0
    target_seen = False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^(?:ifeq|ifneq|ifdef|ifndef|define)\b", stripped):
            depth += 1
        elif re.match(r"^(?:endif|endef)\b", stripped):
            depth = max(0, depth - 1)
        if "DEB_BUILD_MAINT_OPTIONS" in line:
            match = ASSIGNMENT.fullmatch(line.split("#", 1)[0].rstrip())
            if (not match or line.startswith("\t") or depth or target_seen
                    or match[1] == "?=" or "$" in match[2] or "\\" in match[2]):
                unsupported.append(number)
                continue
            if match[1] != "+=":
                options = []
            options.extend(match[2].split())
            assignments.append(number)
        # recipe、目标特有变量及后面的赋值可能改变实际生效方式；保守拒绝。
        if not line.startswith("\t") and re.match(r"^[^#=]+:(?![=])", line):
            target_seen = True
    setting = "inherit_default"
    for option in options:
        if not option.startswith("optimize="):
            continue
        for feature in option.split("=", 1)[1].split(","):
            if feature in {"+lto", "lto", "+all", "all"}:
                setting = "enabled"
            elif feature in {"-lto", "-all"}:
                setting = "disabled"
    return {"status": "unavailable" if unsupported else "passed",
            "scope": "simple_debian_maint_options_only", "setting": setting,
            "assignment_lines": assignments, "unsupported_lines": unsupported[:20],
            "unsupported_line_count": len(unsupported), "target_build": "not_run"}
