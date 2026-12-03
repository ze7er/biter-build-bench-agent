"""受限、只读的 Make 配置关系调查；绝不调用 make 或执行变量中的命令。

只解释无条件的简单赋值、字面 include 和配置复制。输出是静态视图，不证明
哪个目标实际执行，也不把 Agent 容器的 CPU 当成软件包目标。复杂语法明确保留。
"""
from __future__ import annotations

from pathlib import Path, PurePosixPath
import json
import re
import shlex

from src.domains.portability.architecture import normalize_architecture
from src.analysis.source_adapter import EXCLUDED

ASSIGN = re.compile(r'^(?:(?:export|override)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(\?=|:=|\+=|=)\s*(.*)$')
VARIABLE = re.compile(r'\$\(([A-Za-z_][A-Za-z0-9_]*)\)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}')
PATH_TOKEN = re.compile(r'(?:\$\([A-Za-z_][A-Za-z0-9_]*\)|\$\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z0-9_+./-])+')
SOURCE_END = re.compile(r'\.(?:s|S|asm|c|cc|cpp|cxx|h|ha|mk|in)$')
RELEVANT = re.compile(r'arch|target|cpu|platform|flags|version', re.I)


def safe_path(root: Path, value: str) -> str:
    """拒绝越界、链接、隐藏凭据目录；路径只在仓库内读取。"""
    if not isinstance(value, str) or not value or len(value) > 500 or '\\' in value:
        raise ValueError('expected a bounded repository-relative path')
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(p == '..' or ':' in p or p in EXCLUDED or p.startswith('.env') for p in relative.parts):
        raise ValueError('configuration path is outside the permitted repository')
    target = root
    for part in relative.parts:
        target /= part
        if target.is_symlink():
            raise ValueError('configuration investigation does not follow symlinks')
    if not target.resolve().is_relative_to(root.resolve()):
        raise ValueError('configuration path escaped repository')
    return relative.as_posix()


def logical_lines(text: str):
    """只合并 Make 反斜杠续行；保留首行行号和 recipe 身份。"""
    pending, start, recipe = '', 1, False
    for number, line in enumerate(text.splitlines(), 1):
        if not pending:
            start, recipe = number, line.startswith('\t')
        pending += line
        if len(pending) > 8192:
            yield start, recipe, None
            pending = ''
        elif len(line) - len(line.rstrip('\\')) & 1:
            pending = pending[:-1] + ' '
        else:
            yield start, recipe, pending
            pending = ''
    if pending:
        yield start, recipe, None


def _comment(text: str) -> str:
    # Make 的 # 注释与 Shell 引号规则不同；保留转义的 #。
    return re.split(r'(?<!\\)#', text, 1)[0].strip()


def inspect_make_configuration(root: Path, read, entry='Makefile', packaging='debian/rules', *,
                               check_time=lambda: None, max_files=12, max_bytes=512_000) -> dict:
    """跟踪简单 include/复制/变量引用。截断、条件、函数或动态路径均不强行求值。"""
    root = root.resolve()
    entry = safe_path(root, entry)
    packaging = safe_path(root, packaging) if packaging else None
    working = PurePosixPath(entry).parent
    files, cache, variables, copies, references, limitations = [], {}, {}, [], [], []
    total_bytes = 0
    visits, expansion_steps, parsed_lines = 0, 0, 0
    seen_limits = set()
    unsupported, limitations_truncated = False, False

    def limit(path, line, reason):
        nonlocal unsupported, limitations_truncated
        if reason not in {'configure_copy_assumed_not_executed', 'variable_output_limit', 'reference_output_limit'}:
            unsupported = True
        key = path, line, reason
        if key not in seen_limits and len(limitations) < 32:
            seen_limits.add(key)
            limitations.append({'path': path, 'line': line, 'reason': reason})
        elif key not in seen_limits:
            limitations_truncated = True

    def load(path):
        nonlocal total_bytes
        check_time()
        path = safe_path(root, path)
        if path in cache:
            return cache[path]
        if len(cache) >= min(max_files, 12):
            limit(path, 1, 'file_limit')
            return None
        if not (root / path).is_file():
            limit(path, 1, 'file_not_found')
            return None
        # stat 在 read 前限流；现有工具读取器仍负责文件安全和自己的大小边界。
        size = (root / path).stat().st_size
        if size > 128_000 or total_bytes + size > min(max_bytes, 512_000):
            limit(path, 1, 'byte_limit')
            return None
        text = read(path)
        total_bytes += len(text.encode('utf-8'))
        cache[path] = text
        files.append(path)
        return text

    def expand(raw, stack=()):
        nonlocal expansion_steps
        expansion_steps += 1
        check_time()
        if expansion_steps > 4000:
            limit(entry, 1, 'expansion_limit')
            return None
        if len(stack) > 16 or len(raw) > 8192:
            return None
        unresolved = False

        def substitute(match):
            nonlocal unresolved
            name = match[1] or match[2]
            if name not in variables or name in stack:
                unresolved = True
                return ''
            value = variables[name]
            result = value['value'] if value['immediate'] else expand(value['raw'], (*stack, name))
            if result is None:
                unresolved = True
                return ''
            return result
        value = VARIABLE.sub(substitute, raw)
        # 不支持函数、自动变量、变量替换和 Shell 展开；任何剩余 $ 均保持未知。
        return None if unresolved or '$' in value or len(value) > 8192 else value.strip()

    def relative(raw):
        return safe_path(root, (working / raw).as_posix())

    # 先寻找可能在 configure 阶段复制的模板。只是 recipe 线索，不执行它。
    if packaging and (root / packaging).is_file():
        text = load(packaging)
        conditional = 0
        target = ''
        target_dynamic = False
        for line, recipe, body in logical_lines(text or ''):
            if body is None:
                limit(packaging, line, 'long_or_unfinished_line')
                continue
            clean = _comment(body)
            if not recipe and re.match(r'(?:ifeq|ifneq|ifdef|ifndef)\b', clean):
                conditional += 1
            elif not recipe and clean == 'endif':
                conditional = max(0, conditional - 1)
            elif not recipe and ':' in clean and not ASSIGN.match(clean):
                target = clean.split(':', 1)[0]
                target_dynamic = False
            elif recipe and re.search(r'\b(?:cd|if|for|while)\b|[;&|]|\$|`', clean):
                target_dynamic = True
            if not recipe or not re.match(r'[@+\-]*cp\s', clean):
                continue
            if conditional or target_dynamic:
                limit(packaging, line, 'conditional_or_dynamic_copy')
                continue
            try:
                words = shlex.split(clean.lstrip('@+-'))
                if len(words) != 3 or words[1].startswith('-'):
                    raise ValueError('only literal cp SOURCE DESTINATION is supported')
                src, dst = relative(words[1]), relative(words[2])
            except ValueError:
                limit(packaging, line, 'unsupported_copy')
                continue
            if len(copies) < 16:
                copies.append({'path': packaging, 'line': line, 'recipe_target': target,
                               'source': src, 'destination': dst, 'executed': False})
            else:
                limit(packaging, line, 'copy_limit')

    def parse(path, stack=()):
        nonlocal visits, parsed_lines
        visits += 1
        if visits > 24:
            limit(path, 1, 'include_visit_limit')
            return
        if path in stack or len(stack) >= 6:
            limit(path, 1, 'include_cycle_or_depth')
            return
        text = load(path)
        if text is None:
            return
        conditional, define = 0, False
        for line, recipe, body in logical_lines(text):
            check_time()
            parsed_lines += 1
            if parsed_lines > 20_000:
                limit(path, line, 'parsed_line_limit')
                return
            if body is None:
                limit(path, line, 'long_or_unfinished_line')
                continue
            clean = _comment(body)
            if not clean or recipe:
                continue
            if re.match(r'(?:define|endef)\b', clean):
                define = not clean.startswith('endef')
                limit(path, line, 'define_block_not_evaluated')
                continue
            if define:
                continue
            if re.match(r'(?:ifeq|ifneq|ifdef|ifndef)\b', clean):
                conditional += 1
                limit(path, line, 'conditional_not_evaluated')
                continue
            if clean == 'endif':
                conditional = max(0, conditional - 1)
                continue
            if conditional:
                continue
            include = re.match(r'(-?include|sinclude)\s+(.+)$', clean)
            if include:
                names = expand(include[2])
                if names is None:
                    limit(path, line, 'dynamic_include')
                    continue
                for name in names.split():
                    try:
                        included = relative(name)
                    except ValueError:
                        limit(path, line, 'unsafe_include')
                        continue
                    templates = {c['source'] for c in copies if c['destination'] == included}
                    if len(templates) > 1:
                        limit(path, line, 'ambiguous_config_copy')
                        continue
                    chosen = next(iter(templates)) if templates else included
                    if templates:
                        limit(path, line, 'configure_copy_assumed_not_executed')
                    if not (root / chosen).is_file() and include[1] != 'include':
                        continue
                    parse(chosen, (*stack, path))
                continue
            assignment = ASSIGN.match(clean)
            if not assignment:
                if clean.startswith(('$', 'undefine ', 'export ', '.RECIPEPREFIX')) or re.search(r'\w\s*!=|:\s*(?:override\s+)?\w+\s*[?:+]?=', clean):
                    limit(path, line, 'dynamic_or_target_specific_make_syntax')
                continue
            name, operator, raw = assignment.groups()
            if name not in variables and len(variables) >= 512:
                limit(path, line, 'variable_limit')
                continue
            if operator == '?=' and name in variables:
                continue
            prior = variables.get(name)
            immediate = operator == ':=' or (operator == '+=' and prior and prior['immediate'])
            if operator == '+=' and prior:
                first = prior['value'] if immediate else prior['raw']
                added = expand(raw) if immediate else raw
                raw = None if first is None or added is None else first + ' ' + added
            value = expand(raw) if immediate and raw is not None else None
            variables[name] = {'path': path, 'line': line, 'raw': raw or '', 'immediate': bool(immediate),
                               'value': value, 'operator': operator}
            if raw is None:
                variables[name]['immediate'] = True
            if '$(' in (raw or '') and re.search(r'\$\([^)]*[\s,:]', raw or ''):
                limit(path, line, 'make_function_or_substitution_not_evaluated')

    parse(entry)
    values, rows = {}, []
    for name, item in variables.items():
        value = item['value'] if item['immediate'] else expand(item['raw'], (name,))
        values[name] = value
        if RELEVANT.search(name) or name in {'CC', 'AS', 'LD', 'QBE'}:
            if len(rows) < 48:
                row = {'name': name, 'path': item['path'], 'line': item['line'],
                       'expression': item['raw'][:200], 'value': value[:200] if value is not None else None,
                       'value_truncated': value is not None and len(value) > 200,
                       'depends_on': [m[1] or m[2] for m in VARIABLE.finditer(item['raw'])][:12]}
                if 'arch' in name.lower() or 'target' in name.lower():
                    row['architecture_hint'] = normalize_architecture(value)
                rows.append(row)
            else:
                limit(item['path'], item['line'], 'variable_output_limit')
        # 只收集赋值内的显式路径；不把它们宣称为实际参与构建的完整文件集合。
        for match in PATH_TOKEN.finditer(item['raw']):
            token = match[0]
            if '/' not in token or not SOURCE_END.search(token):
                continue
            resolved = expand(token)
            try:
                resolved = relative(resolved) if resolved else None
            except ValueError:
                resolved = None
            if len(references) < 40:
                references.append({'path': item['path'], 'line': item['line'], 'variable': name,
                                   'expression': token[:200], 'resolved_path': resolved,
                                   'exists': (root / resolved).is_file() if resolved else None,
                                   'build_selection_verified': False})
            else:
                limit(item['path'], item['line'], 'reference_output_limit')
    # 复制假设只影响可信度，不与真正的不支持/截断混为一谈。
    return {'scope': 'static_make_configuration_relationships', 'entry': entry, 'packaging': packaging,
            'status': 'partial' if unsupported else 'supported', 'files': files, 'bytes_read': total_bytes,
            'configuration_copies': copies, 'variables': rows, 'source_references': references,
            'limitations': limitations, 'limitations_truncated': limitations_truncated,
            'target_build': 'not_run', 'commands_executed': False,
            'note': 'A literal configure-copy is assumed for this view. Conditions, CLI/environment overrides and target execution are not proven.',
            '_values': values}


def public_report(report: dict) -> dict:
    """完整求值只用于本地断言；模型看到有界摘要。"""
    result = {key: value for key, value in report.items() if not key.startswith('_')}
    result['truncated_sections'] = []
    if 'registered_check' in result and len(result['registered_check'].get('issues', [])) > 4:
        check = result['registered_check']
        result['registered_check'] = {**check, 'issues': check['issues'][:4], 'issue_count': len(check['issues'])}
        result['truncated_sections'].append('registered_check.issues')
    while len(json.dumps(result, ensure_ascii=False)) > 10_000:
        choices = [key for key in ('variables', 'source_references', 'configuration_copies', 'limitations') if len(result[key]) > 1]
        if not choices:
            raise ValueError('configuration report metadata exceeds output bound')
        key = max(choices, key=lambda name: len(json.dumps(result[name], ensure_ascii=False)))
        result[key] = result[key][:max(1, len(result[key]) // 2)]
        if key not in result['truncated_sections']:
            result['truncated_sections'].append(key)
    return result


def check_expectations(report: dict, expected: dict, required_sources: list[str]) -> dict:
    """复查模型显式登记的结构预期；不推断 ABI 或强迫所有架构线索变成修复任务。"""
    issues = []
    # 对复杂配置不能将不完整解释当成真实错误，以 unavailable 交还模型。
    if report['status'] != 'supported':
        return {'scope': 'registered_make_relationships', 'status': 'unavailable', 'issues': [],
                'reason': 'static_configuration_incomplete', 'target_build': 'not_run'}
    for name, value in expected.items():
        actual = report['_values'].get(name)
        if actual is None:
            return {'scope': 'registered_make_relationships', 'status': 'unavailable', 'issues': [],
                    'reason': 'registered_variable_not_resolved', 'variable': name, 'target_build': 'not_run'}
        if actual != value:
            issues.append({'path': report['entry'], 'type': 'registered_make_value_mismatch', 'variable': name,
                           'expected': value, 'actual': actual[:200]})
    known = {row['resolved_path']: row['exists'] for row in report['source_references'] if row['resolved_path']}
    for path in required_sources:
        if path not in known:
            return {'scope': 'registered_make_relationships', 'status': 'unavailable', 'issues': [],
                    'reason': 'registered_source_outside_static_view', 'target_build': 'not_run'}
        if not known[path]:
            issues.append({'path': path, 'type': 'registered_make_source_missing'})
    return {'scope': 'registered_make_relationships', 'status': 'source_error' if issues else 'passed',
            'issues': issues, 'target_build': 'not_run', 'semantics': 'model_registered_structural_expectations'}
