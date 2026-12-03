"""Module::Build 源码范围调查与局部检查，不执行 Perl 或编译器。

只解释直接 Module::Build->new 中唯一的 c_source 字面路径列表。动态表达式、
条件、子类等返回 unavailable，交给模型继续阅读，不猜测执行结果。
扫描遵循 Module::Build 的递归 C/C++ 后缀规则；分页仅限制模型输出。
检查 wrapper 时只认可无条件、单一 #include 的简单包装文件，不解释任意 C。
"""
from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath

from src.analysis.source_adapter import EXCLUDED

MAX_SCAN = 25_000
MAX_CONFIG_CHARS = 128_000
C_SOURCE = re.compile(r"\.c(c|p|pp|xx|\+\+)?$")
# 注释、字符串先作为整体识别，避免把字符串中的 c_source 当成配置键。
TOKEN = re.compile(r"\s+|\#[^\n]*|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|[A-Za-z_]\w*(?:::\w+)*|=>|->|[^\s]", re.S)


def inspect_constructor_usage(config, text):
    """Identify a fresh empty standard builder used as a property getter.

    This positive API defect is independent of whether source selection parses.
    Do not reason through user overrides, conditional code or dynamic Perl.
    """
    if len(text) > MAX_CONFIG_CHARS:
        return []
    text = re.split(r'(?m)^__(?:END|DATA)__\s*$', text, maxsplit=1)[0]
    tokens = [(m.group(), m.start()) for m in TOKEN.finditer(text)
              if not m.group().isspace() and not m.group().startswith('#')]
    values = [t for t, _ in tokens]
    if any(t in {'sub','BEGIN','eval','require','if','unless','do','goto'} for t in values):
        return []
    issues = []
    for i in range(len(values)-4):
        if values[i:i+3] != ['Module::Build','->','new']:
            continue
        end = i+3
        if values[end:end+2] == ['(',')']:
            end += 2
        if values[end:end+1] != ['->'] or values[end+1:end+2] not in (['c_source'],['build_elements']):
            continue
        issues.append(dict(path=config,line=text.count('\n',0,tokens[i][1])+1,
            type='module_build_empty_constructor_getter',
            hint='Module::Build->new constructs a NEW builder; it does not read the outer configured builder. With no dist_name/module_name the standard constructor fails during configuration. build_elements is a list of processing categories (PL, support, pm, xs, etc.), not C source filenames and not a c_source exclusion filter. Preserve those processing categories. Repair the actual c_source selection (remove a recursively selected ancestor, retain required real providers), use a selected wrapper, or a source-supported compatible branch; do not invent an exclusion property.'))
    return issues


def literal_source_dirs(text: str) -> list[str]:
    """拒绝超出静态子集的配置；这不是通用 Perl 解析器或 Perl 语法检查。"""
    if len(text) > MAX_CONFIG_CHARS:
        raise ValueError("configuration_too_large")
    text = re.split(r"(?m)^__(?:END|DATA)__\s*$", text, maxsplit=1)[0]
    if re.search(r"(?m)^=\w", text):
        raise ValueError("embedded_documentation_not_supported")
    tokens = [m.group() for m in TOKEN.finditer(text) if not m.group().isspace() and not m.group().startswith("#")]
    if any(t in {"if", "unless", "for", "foreach", "while", "until", "eval", "do", "sub", "require", "qw", "qq", "q", "system", "exec", "chdir", "BEGIN", "CHECK", "INIT"} for t in tokens):
        raise ValueError("dynamic_or_custom_build_configuration")
    starts = [i for i in range(len(tokens) - 3) if tokens[i:i+4] == ["Module::Build", "->", "new", "("]]
    keys = [i for i, t in enumerate(tokens) if t.strip("'\"") == "c_source"]
    if len(starts) != 1 or len(keys) != 1:
        raise ValueError("requires_one_direct_constructor_and_one_c_source")
    start, key = starts[0] + 4, keys[0]
    depth, end = 1, start
    while end < len(tokens) and depth:
        depth += (tokens[end] == "(") - (tokens[end] == ")")
        end += 1
    if depth or not start <= key < end or tokens[key+1:key+3] != ["=>", "["]:
        raise ValueError("c_source_is_not_a_literal_list")
    nesting = 0
    for token in tokens[start:key]:
        nesting += (token in {"(", "[", "{"}) - (token in {")", "]", "}"})
    if nesting != 0:
        raise ValueError("c_source_is_not_a_direct_constructor_option")
    # 保守拒绝其他方法调用；避免把构造之后的属性变更漏当作固定配置。
    for i, token in enumerate(tokens):
        if token == "->" and tokens[i+1:i+2] not in (["new"], ["create_build_script"]):
            raise ValueError("custom_builder_mutation_not_supported")
    dirs, pos = [], key + 3
    while pos < len(tokens) and tokens[pos] != "]":
        token = tokens[pos]
        if len(token) < 2 or token[0] not in "'\"" or token[-1] != token[0]:
            raise ValueError("dynamic_c_source_directory")
        value = token[1:-1]
        if not value or any(c in value for c in "\\$@\n\r") or len(value) > 240:
            raise ValueError("unsupported_directory_literal")
        dirs.append(value)
        pos += 1
        if tokens[pos:pos+1] == [","]:
            pos += 1
        elif tokens[pos:pos+1] != ["]"]:
            raise ValueError("dynamic_c_source_expression")
    if not dirs or len(dirs) > 32 or tokens[pos:pos+1] != ["]"] or tokens[pos+1:pos+2] not in ([","], [")"]):
        raise ValueError("unsupported_c_source_list")
    return dirs


def safe_path(root: Path, relative: str) -> Path:
    """目录与 include 均不能越出仓库或穿越链接；include 可在仓库内使用 ../。"""
    raw = PurePosixPath(relative)
    if raw.is_absolute() or "\\" in relative or ":" in relative:
        raise ValueError("unsafe_repository_path")
    current = root
    for part in raw.parts:
        if part in EXCLUDED:
            raise ValueError("excluded_repository_path")
        current = current / part
        if current.is_symlink() or not current.resolve().is_relative_to(root.resolve()):
            raise ValueError("path_escape_or_symlink")
    return current.resolve()


def source_inventory(root: Path, config: str, read, check_time=lambda: None) -> dict:
    """返回配置目录及完整有界文件清单；目录缺失、链接、超限明确标记不可确定。"""
    base = safe_path(root, config).parent
    if Path(config).name != "Build.PL":
        return {"status": "unavailable", "reason": "only_Build.PL_supported"}
    try:
        dirs = literal_source_dirs(read(config))
        selected, visited, skipped = {}, 0, False
        for raw in dirs:
            check_time()
            directory = safe_path(root, (base / raw).relative_to(root).as_posix())
            # Module::Build delegates each root to File::Find, which also
            # accepts an individual file. Do not turn that valid API input
            # into a false missing-directory diagnosis.
            if directory.is_file():
                visited += 1
                if C_SOURCE.search(directory.name):
                    selected.setdefault(directory.relative_to(root).as_posix(), []).append(raw)
                continue
            if not directory.is_dir():
                return {"status": "unavailable", "reason": "source_path_missing",
                        "missing_paths": [directory.relative_to(root).as_posix()]}
            for parent, children, files in os.walk(directory, followlinks=False, onerror=lambda e: (_ for _ in ()).throw(e)):
                check_time()
                blocked = [d for d in children if d in EXCLUDED or (Path(parent) / d).is_symlink()]
                skipped |= bool(blocked)
                children[:] = sorted(d for d in children if d not in blocked)
                for name in sorted(files):
                    visited += 1
                    if visited > MAX_SCAN:
                        raise ValueError("source_scan_limit")
                    file = Path(parent) / name
                    if file.is_symlink():
                        skipped = True
                        continue
                    if C_SOURCE.search(name) and file.is_file():
                        selected.setdefault(file.relative_to(root).as_posix(), []).append(raw)
        return {"status": "unavailable" if skipped else "supported",
                "reason": "excluded_or_linked_entries_not_scanned" if skipped else None,
                "directories": dirs, "selected": selected,
                "scope": "literal_c_source_prediction_not_executed_perl"}
    except (ValueError, OSError, UnicodeError) as exc:
        return {"status": "unavailable", "reason": str(exc)[:200]}


def single_include(text: str) -> str | None:
    """只识别去掉注释后仅剩一条带引号 include 的包装文件，拒绝条件包含。"""
    # 先按字符串/注释分词，避免误删路径字符串中的 //。
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"|/\*.*?\*/|//[^\n]*',
                     lambda m: m.group() if m.group().startswith('"') else " ", text, flags=re.S)
    match = re.fullmatch(r'\s*#\s*include\s*"([^"\n]+)"\s*', cleaned)
    return match.group(1) if match else None


def inspect_module_sources(root: Path, config: str, read, required_sources: list[str],
                           offset: int = 0, limit: int = 40, check_time=lambda: None,
                           forbidden_sources: list[str] | None = None) -> dict:
    """分页调查选中源码，并检查调用者根据源码证据指定的必要实现是否仍被包含。

    required_sources 不是自动猜测的 API 清单；模型必须先调查接口再指定。
    这里只确认直接选中或单层简单 wrapper，不证明链接成功、函数齐全或架构兼容。
    """
    forbidden_sources = forbidden_sources or []
    if offset < 0 or not 1 <= limit <= 60 or max(len(required_sources), len(forbidden_sources)) > 16:
        raise ValueError("invalid_inventory_page_or_required_sources")
    inventory = source_inventory(root, config, read, check_time)
    selected = inventory.pop("selected", {})
    items = [{"path": p, "selected_by": roots} for p, roots in sorted(selected.items())]
    included, issues = {}, []
    for path in inventory.get('missing_paths', []):
        issues.append({'path': config, 'type': 'module_build_source_path_missing', 'selected_path': path,
                       'hint': 'The literal c_source input does not exist. Inspect the real provider path and keep required implementation code selected; an include directory supplies headers, not compiled definitions. This is a concrete missing input, not an unknown Perl expression.'})
    for path, directories in selected.items():
        if len(directories) > 1:
            issues.append({"path": path, "type": "overlapping_source_directories"})
    # 大仓库不盲读每个 C 文件；只读取小型 wrapper 的候选，普通源码留给通用工具。
    for path in selected:
        check_time()
        file = safe_path(root, path)
        if file.stat().st_size > 8192:
            continue
        try:
            target = single_include(read(path))
            if target is None or not C_SOURCE.search(target):
                continue
            destination = safe_path(root, (PurePosixPath(path).parent / target).as_posix())
            if not destination.is_file():
                issues.append({"path": path, "type": "wrapper_include_missing"})
                continue
            name = destination.relative_to(root).as_posix()
            included.setdefault(name, []).append(path)
        except (ValueError, OSError, UnicodeError):
            issues.append({"path": path, "type": "wrapper_unreadable_or_unsafe"})
    checks = []
    for path in required_sources:
        name = safe_path(root, path).relative_to(root).as_posix()
        wrappers = included.get(name, [])
        direct = name in selected
        checks.append({"path": name, "directly_selected": direct, "simple_wrappers": wrappers[:8],
                       "status": "covered" if direct or wrappers else "unconfirmed"})
        if not direct and not wrappers:
            issues.append({"path": name, "type": "required_implementation_not_confirmed"})
    for name, wrappers in included.items():
        if C_SOURCE.search(name) and (name in selected or len(wrappers) > 1):
            issues.append({"path": name, "type": "duplicate_implementation_candidate"})
    forbidden_checks = []
    for path in forbidden_sources:
        name = safe_path(root, path).relative_to(root).as_posix()
        wrappers = included.get(name, [])
        selected_here = name in selected or bool(wrappers)
        forbidden_checks.append({"path": name, "directly_selected": name in selected,
                                 "simple_wrappers": wrappers[:8],
                                 "status": "selected" if selected_here else "not_in_literal_selection"})
        if selected_here:
            issues.append({"path": name, "type": "incompatible_source_still_selected"})
    return {**inventory, "config": config, "items": items[offset:offset+limit],
            "total": len(items), "offset": offset, "next_offset": min(offset+limit, len(items)),
            "has_more": offset+limit < len(items), "required_sources": checks,
            "forbidden_sources": forbidden_checks,
            "issues": issues[:24], "issues_truncated": len(issues) > 24,
            "target_build": "not_run", "api_completeness": "not_checked"}
