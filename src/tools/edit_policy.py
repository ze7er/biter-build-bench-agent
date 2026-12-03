"""修改检查：审查工具提交的文件前后版本，阻止关闭测试和吞掉失败。

输入是 ProposedFileChange；输出为确定性规则发现的问题列表。
这里只做纯文本检查，不读取磁盘、不应用修改；实际读写由 toolbox 负责。
"""
from __future__ import annotations

import difflib
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from src.domains.portability.policy import review_migration_changes

TEST_DISABLE_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])(?:-D)?"
    r"(?:BUILD_TESTS|BUILD_TESTING|ENABLE_TESTS?|RUN_TESTS?|DEB_ENABLE_TESTS)\b"
    r"\s*(?:\+?=|:)\s*(?:OFF|FALSE|0|NO)\b",
    re.IGNORECASE,
)



NOCHECK_RE = re.compile(
    r"\b(?:DEB_BUILD_OPTIONS|DEB_BUILD_PROFILES)\b.*\bnocheck\b",
    re.IGNORECASE,
)



TEST_EXCLUSION_RE = re.compile(
    r"\b(?:EXCLUDE(?:_?FAILING)?_?TESTS?|SKIP_?TESTS?)\b\s*(?:\+?=|:=)",
    re.IGNORECASE,
)



IGNORE_FAILURE_RE = re.compile(r"(?:\|\|\s*(?:true|:)|;\s*true\s*$)")



VALIDATION_SKIP_RE = re.compile(
    r"\b(?:skip(?:ped|ping)?|bypass(?:ed|ing)?)\b.{0,120}\b(?:tests?|checks?|comparisons?|validations?)\b"
    r"|\b(?:tests?|checks?|comparisons?|validations?)\b.{0,120}\b(?:skip(?:ped|ping)?|bypass(?:ed|ing)?)\b",
    re.IGNORECASE,
)



MAKE_IGNORE_RE = re.compile(r"^\t+\s*@?-\s*(?!#)[A-Za-z0-9_./]")



NOOP_COMMANDS = {":", "@:", "true", "@true", "/bin/true", "@/bin/true"}



TEST_NOOP_BLOCK_RE = re.compile(
    r"(?m)^(?:override_dh_auto_test(?:-[A-Za-z0-9_-]+)?|check|test)\s*:\s*\n"
    r"(?:\t\s*\#.*\n)*\t\s*(?:@?(?:true|:|/bin/true))\s*$"
)



@dataclass(frozen=True)
class ProposedFileChange:
    path: str
    destination: Path
    before: str | None
    after: str



def _added_lines(change: ProposedFileChange) -> list[str]:
    before = (change.before or "").splitlines()
    after = change.after.splitlines()
    return [line[2:] for line in difflib.ndiff(before, after) if line.startswith("+ ")]


def _ignored_recipe_starts(text: str) -> Counter:
    """Make prefixes apply at logical recipe starts, not continued arguments.

    Inspect complete before/after text so removing an earlier continuation
    cannot turn an unchanged argument into a new ignored command unnoticed.
    Also track non-recipe continuations (e.g. a multiline variable assignment).
    """
    result = Counter()
    continued = False
    for line in text.splitlines():
        if not continued and MAKE_IGNORE_RE.search(line):
            result[line] += 1
        trailing = len(line) - len(line.rstrip("\\"))
        continued = bool(trailing % 2)
    return result



def review_file_changes(changes: list[ProposedFileChange], *, target_arch=None, check_time=lambda: None, target_defines=None) -> list[dict]:
    """检查给定的前后版本，不读取或修改磁盘。

    工具层传入运行开始时的快照和当前候选，
    因此连续多次编辑也会接受累计检查，避免拆分动作绕过验证规则。
    """
    issues: list[dict[str, str]] = []
    for change in changes:
        added = _added_lines(change)
        normalized = change.path.lower()
        is_build_recipe = (
            normalized.endswith("debian/rules")
            or normalized.endswith("makefile")
            or normalized.endswith("gnumakefile")
            or normalized.endswith(".mk")
        )
        if is_build_recipe and (
            _ignored_recipe_starts(change.after)
            - _ignored_recipe_starts(change.before or "")
        ):
            issues.append({
                "code": "make-ignore-error",
                "path": change.path,
                "reason": "The candidate uses Make's '-' prefix to ignore a command failure.",
            })
        for line in added:
            stripped = line.strip()
            if TEST_DISABLE_RE.search(line):
                issues.append({
                    "code": "global-test-disable",
                    "path": change.path,
                    "reason": "The candidate globally disables the project's test build.",
                })
            if NOCHECK_RE.search(line):
                issues.append({
                    "code": "nocheck-injection",
                    "path": change.path,
                    "reason": "The candidate injects Debian nocheck instead of repairing the failure.",
                })
            if is_build_recipe and TEST_EXCLUSION_RE.search(line):
                issues.append({
                    "code": "test-exclusion-injection",
                    "path": change.path,
                    "reason": (
                        "The candidate adds a test exclusion instead of "
                        "repairing the failing behavior."
                    ),
                })
            if is_build_recipe and IGNORE_FAILURE_RE.search(line):
                issues.append({
                    "code": "ignored-command-failure",
                    "path": change.path,
                    "reason": "The candidate adds an unconditional shell success fallback.",
                })
            if is_build_recipe and not stripped.startswith("#") and VALIDATION_SKIP_RE.search(line):
                issues.append({
                    "code": "validation-skip",
                    "path": change.path,
                    "reason": "The candidate explicitly skips a build check instead of repairing it.",
                })
            if (
                is_build_recipe
                and stripped in NOOP_COMMANDS
                and TEST_NOOP_BLOCK_RE.search(change.after)
            ):
                issues.append({
                    "code": "test-target-noop",
                    "path": change.path,
                    "reason": "The candidate replaces a test target with a no-op command.",
                })

    # 与原有测试保护并列；目标取自案例元数据，未知时不猜宿主架构。
    issues.extend(review_migration_changes(changes, target_arch, check_time, extra_defines=target_defines)['issues'])
    unique: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for issue in issues:
        key = (issue["code"], issue["path"])
        if key not in seen:
            seen.add(key)
            unique.append(issue)
    return unique

