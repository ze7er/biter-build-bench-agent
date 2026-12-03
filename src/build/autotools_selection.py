"""有限的 Autotools 后端关系检查；不运行 shell、Autoconf、Make 或 C 编译器。

只解释字面赋值和简单 case 分支，用显式 OS/CPU 形成静态假设视图。AC_SUBST
及 Make 模板引用只是结构证据；配置执行、条件编译、链接和硬件功能均未验证。
不支持的写法保持未知。登记内容来自模型证据，不是程序发现的完整接口契约。
"""
from __future__ import annotations

import fnmatch
import json
from pathlib import PurePosixPath
import re

from src.build.make_configuration import inspect_make_configuration
from src.build.make_configuration import safe_path as _safe_relative

IDENT = r'[A-Za-z_][A-Za-z0-9_]*'
ASSIGN = re.compile(r'^\s*(' + IDENT + r')=(.*)$')
REF = re.compile(r'\$(?:\{(' + IDENT + r')\}|(' + IDENT + r'))')
SUBST = re.compile(r'^\s*AC_SUBST\(\s*\[?(' + IDENT + r')\]?\s*\)\s*(?:dnl.*)?$')
SLOT = re.compile(r'@(' + IDENT + r')@')


def _expand(raw, values):
    """shell 字面字符串和已知变量替换；单引号里的 Make $() 原样保留。"""
    raw = raw.strip()
    if len(raw) > 8192:
        return None
    if raw.startswith("'") and re.fullmatch(r"'[^']*'\s*(?:#.*)?", raw):
        return raw[1:raw.index("'", 1)]
    if raw.startswith('"') and re.fullmatch(r'"[^"\\]*"\s*(?:#.*)?', raw):
        raw = raw[1:raw.index('"', 1)]
    else:
        raw = re.sub(r'\s+#.*$', '', raw)
        if re.search(r'[\s\'"\\]', raw):
            return None
    if re.search(r'[`;|&<>\n]|\$\(', raw):
        return None
    unknown, expanded = False, 0
    def replacement(match):
        nonlocal unknown, expanded
        value = values.get(match[1] or match[2])
        if value is None or expanded + len(value) > 8192:
            unknown = True
            return ''
        expanded += len(value)
        return value
    result = REF.sub(replacement, raw)
    return None if unknown or '$' in result or len(result) > 8192 else result


def _view(text, names, os_name, cpu_name, check_time):
    """跟踪选定变量；无法求值的分支只使其中相关变量未知。"""
    values = {name: None for name in names}
    values.update(host_os=os_name or None, host_cpu=cpu_name or None)
    stack, events, substitutes = [], [], set()
    opaque = 0
    globally_unknown = False
    lines = text.splitlines()
    for number, raw in enumerate(lines, 1):
        check_time()
        line = raw.strip()
        if not line or line.startswith(('#', 'dnl')):
            continue
        subst = SUBST.fullmatch(raw)
        if subst and not stack and not opaque:
            substitutes.add(subst[1])
            continue
        # 带第二参数的 AC_SUBST 可能重新赋值；宏和函数的运行语义不在子集内。
        subst_other = re.match(r'AC_SUBST\(\s*\[?(' + IDENT + r')\]?\s*,', line)
        if subst_other and subst_other[1] in names:
            values[subst_other[1]] = None
            substitutes.discard(subst_other[1])
        if (re.match(r'(?:AC_|AS_|m4_)\w*\(', line) and not line.endswith(')')) or re.match(r'[A-Za-z_]\w*\s*\(\)\s*\{', line):
            globally_unknown = True
        start = re.fullmatch(r'case\s+(.+?)\s+in', line)
        if start:
            selector = _expand(start[1], values)
            stack.append({'selector': selector, 'matched': False, 'active': False, 'waiting': True})
            if len(stack) > 6:
                globally_unknown = True
            continue
        if line == 'esac':
            if stack:
                stack.pop()
            else:
                globally_unknown = True
            continue
        if stack and line == ';;':
            stack[-1]['active'] = False
            stack[-1]['waiting'] = True
            continue
        if stack and stack[-1]['waiting'] and line.endswith(')'):
            patterns = [p.strip().strip("'\"") for p in line[:-1].split('|')]
            frame = stack[-1]
            valid = all(re.fullmatch(r'[A-Za-z0-9_.*?/:+\-]+', p) for p in patterns)
            if frame['selector'] is None or not valid or frame['matched'] is None:
                frame['active'] = None
                frame['matched'] = None
            elif frame['matched']:
                frame['active'] = False
            else:
                frame['active'] = any(fnmatch.fnmatchcase(frame['selector'], p) for p in patterns)
                frame['matched'] = frame['active']
            frame['waiting'] = False
            continue
        if stack and stack[-1]['waiting']:
            # 单行 case 分支、扩展语法等不能让后续 default 变成确定选择。
            stack[-1].update(active=None, matched=None, waiting=False)
        if line in {';&', ';;&'} or re.match(r'(?:exit|return)\b', line):
            globally_unknown = True
        # 这些结构没有解释器；绝不在 if/循环/函数体内猜测一次赋值必然生效。
        if re.match(r'(?:if\b|for\b|while\b|until\b|[A-Za-z_]\w*\s*\(\)\s*\{)', line):
            opaque += 1
        if re.match(r'(?:eval\b|source\b|\.\s)', line) or '<<' in line:
            globally_unknown = True
        assignment = ASSIGN.fullmatch(raw)
        if assignment and assignment[1] in names:
            name = assignment[1]
            active = all(f['active'] is True for f in stack)
            inactive = any(f['active'] is False for f in stack)
            if not inactive:
                value = _expand(assignment[2], values) if active and not opaque else None
                values[name] = value
                events.append({'variable': name, 'line': number, 'value': value,
                               'status': 'literal' if value is not None else 'unavailable'})
        elif any(re.search(r'\b' + re.escape(name) + r'\s*[+?:]?=', line) for name in names):
            # 同一行命令、宏内赋值、+= 等超出受支持子集；只污染相关变量。
            for name in names:
                if re.search(r'\b' + re.escape(name) + r'\s*[+?:]?=', line):
                    values[name] = None
        if line in {'fi', 'done', '}'}:
            opaque = max(0, opaque - 1)
    if stack or opaque or globally_unknown:
        values = {name: None for name in values}
    return {name: values.get(name) for name in names}, substitutes, events


def inspect_autotools_selection(root, read, config='configure.ac', template='Makefile.in', *,
                                os_name='', cpu_name='', object_variable='OBJS',
                                expected_variables=None, required_sources=None,
                                forbidden_objects=None, check_time=lambda: None):
    """回读配置及模板形成假设视图；预期只检查明确支持的静态关系。

    OS/CPU 必须由模型根据原始元数据、日志或配置确认，不读取 Agent 主机。
    required_sources 只支持同路径 .c/.cc/.cpp/.cxx -> .o 的明确模型预期。
    """
    config = _safe_relative(root, config)
    template = _safe_relative(root, template)
    expected = expected_variables or {}
    required = [_safe_relative(root, p) for p in required_sources or []]
    forbidden = forbidden_objects or []
    if not re.fullmatch(IDENT, object_variable) or len(object_variable) > 64:
        raise ValueError('Expected a simple object-list variable')
    if len(expected) > 12 or len(required) > 12 or len(forbidden) > 16:
        raise ValueError('Too many Autotools expectations')
    if any(not re.fullmatch(IDENT, key) or len(key) > 64 or not isinstance(value, str) or len(value) > 400 for key, value in expected.items()):
        raise ValueError('Expected bounded literal variable values')
    for token in [os_name, cpu_name]:
        if len(token) > 80 or (token and not re.fullmatch(r'[A-Za-z0-9_.+\-]+', token)):
            raise ValueError('Expected literal OS/CPU names from Case evidence')
    for obj in forbidden:
        _safe_relative(root, obj)
        if not obj.endswith('.o'):
            raise ValueError('forbidden_objects requires literal .o paths')
    # stat 在受限读取前限制总量；直接模块调用也不会读取超大文件。
    if any((root / p).stat().st_size > 128 * 1024 for p in [config, template]):
        return {'scope': 'autotools_backend_relationships', 'status': 'unavailable', 'issues': [],
                'config': config, 'template': template, 'reason': 'file_byte_limit', 'target_build': 'not_run'}
    source, make = read(config), read(template)
    if max(len(source.encode('utf-8')), len(make.encode('utf-8'))) > 128 * 1024 or max(len(source.splitlines()), len(make.splitlines())) > 5000:
        return {'scope': 'autotools_backend_relationships', 'status': 'unavailable', 'issues': [],
                'config': config, 'template': template, 'reason': 'line_limit', 'target_build': 'not_run'}
    # 注释里的占位符不算连接；只追踪模板引用和模型明确登记的变量。
    make_view = '\n'.join(line.split('#', 1)[0] for line in make.splitlines())
    names = set(SLOT.findall(make_view)) | set(expected)
    if len(names) > 80:
        raise ValueError('Template variable limit reached')
    values, substitutes, events = _view(source, names, os_name, cpu_name, check_time)
    def fill(match):
        name = match[1]
        value = values.get(name)
        return value if name in substitutes and value is not None else '$(BB_UNRESOLVED_' + name + ')'
    substituted = SLOT.sub(fill, make)
    def virtual_read(path):
        return substituted if path == template else read(path)
    report = inspect_make_configuration(root, virtual_read, template, '', check_time=check_time)
    objects = report.get('_values', {}).get(object_variable)
    # Existing Make reader treats undefined variables as unavailable, not empty.
    known_objects = report['status'] == 'supported' and objects is not None and not re.search(r'[$@;|&<>]', objects)
    selected = objects.split() if known_objects else []
    if any(not re.fullmatch(r'[A-Za-z0-9_./+\-]+\.o', item) for item in selected):
        known_objects = False
    # 与现有 Make 调查器一致，假设 Make 工作目录为模板所在目录；输出明确标注。
    object_base = PurePosixPath(template).parent
    selected_paths = set()
    if known_objects:
        try:
            selected_paths = {_safe_relative(root, (object_base / obj).as_posix()) for obj in selected}
        except ValueError:
            known_objects = False
    issues, unknown = [], []
    for name, wanted in expected.items():
        actual = values.get(name)
        if actual is None:
            unknown.append('variable:' + name)
            continue
        if actual != wanted:
            issues.append({'type': 'autotools_variable_mismatch', 'path': config, 'variable': name,
                           'expected': wanted, 'actual': actual})
        if name not in substitutes:
            unknown.append('AC_SUBST:' + name)
        if name not in SLOT.findall(make_view):
            issues.append({'type': 'autotools_template_slot_missing', 'path': template, 'variable': name})
    if required or forbidden:
        if not known_objects:
            unknown.append('object_selection:' + object_variable)
        for path in required:
            if not (root / path).is_file():
                issues.append({'type': 'autotools_required_source_missing', 'path': path})
            elif PurePosixPath(path).suffix not in {'.c', '.cc', '.cpp', '.cxx'}:
                unknown.append('source_mapping:' + path)
            elif known_objects and str(PurePosixPath(path).with_suffix('.o')) not in selected_paths:
                issues.append({'type': 'autotools_required_object_not_selected', 'path': path})
        if known_objects:
            for obj in forbidden:
                if obj in selected_paths:
                    issues.append({'type': 'autotools_forbidden_object_selected', 'path': template, 'object': obj})
    consumers = [{'line': i, 'text': line.strip()[:180]} for i, line in enumerate(make.splitlines(), 1)
                 if re.search(r'\$\(' + re.escape(object_variable) + r'\)|\$\{' + re.escape(object_variable) + r'\}', line)
                 and not line.lstrip().startswith('#')]
    if (required or forbidden) and not consumers:
        unknown.append('object_variable_consumers_not_found_in_template')
    return {'scope': 'autotools_backend_relationships', 'status': 'source_error' if issues else 'unavailable' if unknown else 'observed',
            'config': config, 'template': template, 'assumed_host_os': os_name, 'assumed_host_cpu': cpu_name,
            'values': {name: values[name] for name in sorted(expected or {e['variable'] for e in events})},
            'assignments': events[:24], 'assignments_truncated': len(events) > 24,
            'substitutions': sorted(substitutes & names), 'object_variable': object_variable,
            'assumed_object_path_base': object_base.as_posix(),
            'selected_objects': selected[:40] if known_objects else None,
            'object_consumers': consumers[:8], 'issues': issues, 'unknown': unknown[:20],
            'target_build': 'not_run', 'configuration_execution': 'not_run',
            'note': 'Assumed literal selection and simple .c-to-.o relationships only; consumers are lexical clues, not proof of final linkage. Unknown syntax/CLI/environment/generated files remain unverified. No C syntax, API completeness or hardware behavior check.'}


def public_report(report):
    """工具输出限长并明确省略；完整预期仍由工具箱保存，检查不使用裁剪值。"""
    result = dict(report)
    result['truncated'] = False
    for key in ['assignments', 'selected_objects', 'object_consumers', 'issues']:
        if isinstance(result.get(key), list):
            result[key + '_count'] = len(result[key])
    if len(json.dumps(result, ensure_ascii=False)) <= 9500:
        return result
    result['truncated'] = True
    result['assignments'] = []
    result['object_consumers'] = result.get('object_consumers', [])[:3]
    result['issues'] = result.get('issues', [])[:6]
    result['values'] = {key: value[:160] if isinstance(value, str) else value
                        for key, value in list(result.get('values', {}).items())[:12]}
    result['selected_objects'] = (result.get('selected_objects') or [])[:12]
    # 即使异常长的路径/变量值也不让工具结果突破预算；此时只保留定位与计数。
    if len(json.dumps(result, ensure_ascii=False)) > 9500:
        for key in ['values', 'selected_objects', 'object_consumers', 'issues']:
            result[key] = {} if key == 'values' else []
    return result
