"""后端接入的有限静态核对：公共 API 引用、对象与 include 关系。

不运行 C/Make/Autoconf。只有完整的受限视图才能报告“没有接入”；未知条件、
动态 include 和读取限制保留未知。词法引用、简单对象列表都不是构建或硬件证明。
"""
from __future__ import annotations

from collections import deque
from pathlib import Path, PurePosixPath
import re

from src.domains.portability.architecture import normalize_architecture
from src.domains.portability.investigation import source_views
from src.domains.portability.investigation import source_findings
from src.build.make_configuration import inspect_make_configuration
from src.build.make_configuration import safe_path
from src.build.partial_make_objects import inspect_partial_objects
from src.analysis.source_adapter import walk_files
from src.analysis.source_adapter import SourceCapabilityError
from src.domains.portability.policy import _definitions
from src.domains.portability.policy import target_line_activity

C_SUFFIXES = {'.c', '.h', '.cc', '.cpp', '.cxx', '.hh', '.hpp'}
IMPLEMENTATION_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx'}


def _exported(text, definitions):
    """提取简单的非 static 定义；复杂 C/C++ 声明仍不保证完整。"""
    _, code = source_views(text)
    result = []
    for definition in definitions:
        if definition['macro']:
            continue
        prefix = code[max(0, definition['start'] - 200):definition['start']]
        prefix = re.split(r'[;{}#]', prefix)[-1]
        if definition['name'] not in {'main', 'wmain'} and not re.search(r'\bstatic\b', prefix):
            result.append(definition['name'])
    return sorted(set(result))


def _references(text, definitions, names):
    """排除定义名和普通原型；保留函数调用、宏与函数指针引用。"""
    _, code = source_views(text)
    spans = [(d['start'], d['start'] + len(d['name'])) for d in definitions if not d['macro']]
    prototype = re.compile(r'(?m)^[ \t]*(?P<type>(?:[A-Za-z_]\w*[\s*]+){1,8})(?P<name>[A-Za-z_]\w*)\s*\([^;{}]{0,512}\)\s*;')
    for match in prototype.finditer(code):
        if not re.search(r'\b(?:return|if|while|for|switch)\b', match['type']):
            spans.append((match.start('name'), match.end('name')))
    return {name: sum(not any(start <= match.start() < end for start, end in spans)
                      for match in re.finditer(r'\b' + re.escape(name) + r'\b', code))
            for name in names}


def _guard(text):
    """只识别文件开头的常规 include guard；其余宏修改不能当作已求值。"""
    significant = [line.strip() for line in source_views(text)[0].splitlines() if line.strip()]
    if len(significant) < 2:
        return None
    match = re.fullmatch(r'#\s*ifndef\s+([A-Za-z_]\w*)', significant[0])
    if not match:
        match = re.fullmatch(r'#\s*if\s+!\s*defined\s*(?:\(\s*([A-Za-z_]\w*)\s*\)|\s+([A-Za-z_]\w*))', significant[0])
    name = next((group for group in match.groups() if group), None) if match else None
    return name if name and re.fullmatch(r'#\s*define\s+' + re.escape(name), significant[1]) else None


def _relative_include(root, source, name):
    """允许仓库内部 ../，但在任何文件访问前拒绝越界、链接和凭据路径。"""
    if not name or '\\' in name or PurePosixPath(name).is_absolute():
        raise ValueError('include path outside repository')
    parts = list(PurePosixPath(source).parent.parts)
    for part in PurePosixPath(name).parts:
        if part == '..':
            if not parts:
                raise ValueError('include path outside repository')
            parts.pop()
        elif part != '.':
            parts.append(part)
    return safe_path(root, '/'.join(parts))


def inspect_backend_integration(root, read, implementations, target_arch, *, build_entry='',
                                interfaces=None, object_variable='OBJS', check_time=lambda: None):
    """最多读取 80 个文件、8 MB、单文件 512 KB；不把受限静态关系称为通过。

    interfaces 是整个 implementation 集合的入口契约，不要求每个文件重复定义。
    .c 既可直接对应对象，也可由已选中的翻译单元 include 引入。
    """
    implementations = sorted(set(safe_path(root, p) for p in implementations))
    interfaces = sorted(set(interfaces or []))
    if len(implementations) > 8 or len(interfaces) > 12 or any(not re.fullmatch(r'[A-Za-z_]\w{0,63}', p) for p in interfaces):
        raise ValueError('Backend inspection limit exceeded')
    if not re.fullmatch(r'[A-Za-z_]\w{0,63}', object_variable):
        raise ValueError('Expected a simple object-list variable')
    cache, definitions, limitations, issues = {}, {}, [], []
    used, limit_keys = 0, set()

    def limitation(reason, path='', **extra):
        key = (reason, path, tuple(sorted(extra.items())))
        if key not in limit_keys:
            limit_keys.add(key)
            limitations.append({'reason': reason, **({'path': path} if path else {}), **extra})

    def load(path):
        nonlocal used
        check_time()
        path = safe_path(root, path)
        if path in cache:
            return cache[path]
        size = (root / path).stat().st_size
        if len(cache) >= 80 or size > 512_000 or used + size > 8_000_000:
            limitation('backend_scan_limit', path)
            return None
        text = read(path)
        actual = len(text.encode('utf-8'))
        if actual > 512_000 or used + actual > 8_000_000:
            limitation('backend_scan_limit', path)
            return None
        used += actual
        cache[path] = text
        defs, truncated = _definitions(text, check_time)
        definitions[path] = defs
        if truncated:
            limitation('definition_limit', path)
        return text

    def try_load(path):
        try:
            return load(path)
        except (OSError, ValueError, UnicodeError) as exc:
            limitation(type(exc).__name__, path)
            return None

    names = []
    try:
        for path in walk_files(root):
            check_time()
            if path.suffix.lower() not in C_SUFFIXES:
                continue
            if 'bb_simd_vendor' in path.parts:
                limitation('dependency_sources_outside_reference_scan')
                continue
            names.append(path.relative_to(root).as_posix())
            if len(names) > 80:
                limitation('source_inventory_limit')
                break
    except SourceCapabilityError:
        limitation('source_inventory_incomplete')
    for name in sorted(set(implementations + names[:80])):
        if try_load(name) is None and name in implementations and not (root / name).is_file():
            issues.append({'path': name, 'type': 'backend_implementation_missing'})

    # 部分未知不抹去确定保留的对象；未知贡献绝不能用于断言“未选择”。
    # selected_sources 仍是假定对象视图，不是实际 make 执行结果。
    selected, defines, mapping_complete, partial_selection = [], {}, False, None
    if build_entry:
        build_entry = safe_path(root, build_entry)
        report = inspect_make_configuration(root, read, build_entry, '', check_time=check_time)
        values = report.get('_values', {})
        objects = values.get(object_variable)
        if report['status'] == 'supported' and objects is not None and re.fullmatch(r'[A-Za-z0-9_./+\-\s]*', objects):
            mapping_complete = True
            object_tokens = objects.split()
        else:
            limitation('object_selection_not_interpreted; use inspect_autotools_selection if needed', build_entry)
            object_tokens, values = [], {}
            try:
                # 先检查文件大小；不把 Make 文本加入 C 定义/宏库存。
                if (root / build_entry).stat().st_size <= 128_000:
                    partial_selection = inspect_partial_objects(read(build_entry), object_variable, check_time)
                    if partial_selection['consumer_lines']:
                        object_tokens = partial_selection['known_objects']
                        values = partial_selection['known_values']
                    elif partial_selection['known_objects']:
                        limitation('partial_object_list_consumer_not_observed', build_entry)
                else:
                    limitation('partial_make_input_limit', build_entry)
            except (OSError, ValueError, UnicodeError) as exc:
                limitation(type(exc).__name__, build_entry)
        for item in object_tokens:
            if not item.endswith('.o'):
                mapping_complete = False
                limitation('unsupported_object_mapping', build_entry)
                continue
            try:
                candidates = [safe_path(root, (PurePosixPath(build_entry).parent / PurePosixPath(item).with_suffix(suffix)).as_posix())
                              for suffix in ('.c', '.cc', '.cpp', '.cxx')]
            except ValueError:
                mapping_complete = False
                limitation('unsupported_object_path', build_entry)
                continue
            existing = [p for p in candidates if (root / p).is_file()]
            if len(existing) == 1:
                selected.extend(existing)
            else:
                mapping_complete = False
                limitation('object_source_mapping_not_unique', item)
        for variable in ['DEFS', 'CPPFLAGS', 'CFLAGS']:
            value = values.get(variable, '')
            for match in re.finditer(r'(?:^|\s)-([DU])([A-Za-z_]\w*)(?:=(\S+))?(?=\s|$)', value):
                # 任意值不能同时解释 defined() 和 #if，保留未知。
                defines[match[2]] = False if match[1] == 'U' else True if match[3] in {None, '1'} else None
    elif implementations:
        limitation('build_entry_not_registered')
    selected = sorted(set(selected))

    # 某些项目把配置/实现放在 .inc 等扩展名中。先有界读取字面的本地 include，
    # 再收集可能修改的宏；不能因为它不在 C 文件库存中，就沿用已失效的 -D 值。
    inventory_queue, inventoried, include_inventory_count = deque(cache), set(), 0
    macro_inventory_complete = True
    while inventory_queue:
        check_time()
        path = inventory_queue.popleft()
        if path in inventoried:
            continue
        inventoried.add(path)
        for match in re.finditer(r'(?m)^[ \t]*#\s*include\s*"([^"\n]+)"', source_views(cache[path])[0]):
            include_inventory_count += 1
            if include_inventory_count > 2048:
                limitation('include_inventory_limit')
                macro_inventory_complete = False
                inventory_queue.clear()
                break
            if include_inventory_count % 64 == 0:
                check_time()
            try:
                target = _relative_include(root, path, match[1])
            except ValueError:
                continue
            if target not in cache and (root / target).is_file():
                if try_load(target) is not None:
                    inventory_queue.append(target)
                else:
                    macro_inventory_complete = False

    # 本工具不展开宏。文件内/被 include 文件中的宏修改会使相应条件未知，不能继续使用旧值。
    # 常规 include guard 是首次包含的结构标记，独立处理，不当成配置值。
    mutated = set()
    for text in cache.values():
        guard = _guard(text)
        for match in re.finditer(r'(?m)^\s*#\s*(?:define|undef)\s+([A-Za-z_]\w*)', source_views(text)[0]):
            if match[1] != guard:
                mutated.add(match[1])
    cautious_defines = {**defines, **{name: None for name in mutated}}
    arch = normalize_architecture(target_arch)

    def activity(text):
        # target_line_activity 不承诺 include 中的宏传播；已知修改被降为未知，绝不猜测。
        if not macro_inventory_complete:
            return {number: None for number, _ in enumerate(text.splitlines(), 1)}
        guard = _guard(text)
        if guard in cautious_defines:
            limitation('include_guard_configuration_not_interpreted')
            return {number: None for number, _ in enumerate(text.splitlines(), 1)}
        commentless, _ = source_views(text)
        nesting, malformed = [], False
        for directive in re.finditer(r'(?m)^[ \t]*#\s*(if|ifdef|ifndef|elif|else|endif)\b', commentless):
            if directive[1] in {'if', 'ifdef', 'ifndef'}:
                nesting.append(False)
            elif directive[1] == 'endif':
                if nesting:
                    nesting.pop()
                else:
                    malformed = True
            elif not nesting or nesting[-1]:
                malformed = True
            elif directive[1] == 'else':
                nesting[-1] = True
        if malformed or nesting:
            limitation('unbalanced_preprocessor_structure')
            return {number: None for number, _ in enumerate(text.splitlines(), 1)}
        values = {line: active for line, _, active in target_line_activity(text, arch, check_time, cautious_defines)}
        result, current = {}, True
        for number, _ in enumerate(text.splitlines(), 1):
            current = values.get(number, current)
            result[number] = current
        return result

    # 先建立 include 闭包，随后才判定对象未选择。已选 A.c #include B.c 时，B 不需要独立 B.o。
    queue, reachable, included, include_complete = deque((path, 0, [path]) for path in selected), set(), set(), True
    include_count = 0
    while queue:
        check_time()
        path, depth, chain = queue.popleft()
        if path in reachable:
            continue
        text = try_load(path)
        if text is None:
            include_complete = False
            continue
        reachable.add(path)
        line_activity = activity(text)
        if arch and arch not in {'x86', 'x86_64'}:
            for finding in source_findings(path, text):
                if finding['kind'] != 'inline_assembly' or not re.search(r'\b(?:in[bwl]|out[bwl])\b', finding['detail']):
                    continue
                active = line_activity.get(finding['line'])
                if active is True:
                    issues.append({'type': 'selected_x86_port_assembly', 'path': path, 'line': finding['line'],
                                   'selected_source': chain[0], 'include_chain': chain,
                                   'hint': 'Reached through the assumed selected objects/includes; select a real target backend or guard the legacy implementation.'})
                elif active is None:
                    limitation('assembly_condition_not_interpreted', path, line=finding['line'])
        commentless, _ = source_views(text)
        for match in re.finditer(r'(?m)^[ \t]*#\s*(include|include_next)\b([^\n]*)', commentless):
            include_count += 1
            if include_count > 2048:
                limitation('include_relationship_limit')
                include_complete = False
                queue.clear()
                break
            if include_count % 64 == 0:
                check_time()
            line = text.count('\n', 0, match.start()) + 1
            active = line_activity.get(line)
            if active is False:
                continue
            if active is None:
                include_complete = False
                limitation('include_condition_not_interpreted', path, line=line)
                continue
            quoted = re.fullmatch(r'\s*"([^"\n]+)"\s*', match[2])
            if match[1] == 'include_next' or not quoted:
                # 普通系统头不属于仓库 include 图；宏 include / 本地尖括号头仍需真实 include 搜索路径。
                angle = re.fullmatch(r'\s*<([^>\n]+)>\s*', match[2])
                local_angle = bool(angle and ((root / angle[1]).is_file() or PurePosixPath(angle[1]).suffix in IMPLEMENTATION_SUFFIXES))
                if match[1] == 'include_next' or not angle or local_angle:
                    include_complete = False
                    limitation('include_search_not_interpreted', path, line=line)
                continue
            try:
                target = _relative_include(root, path, quoted[1])
            except ValueError:
                include_complete = False
                limitation('include_path_not_interpreted', path, line=line)
                continue
            if not (root / target).is_file():
                include_complete = False
                limitation('include_not_found_in_local_directory', path, line=line)
                continue
            if target in reachable:
                included.add(target)
                continue
            if depth >= 6:
                include_complete = False
                limitation('include_depth_limit', path)
                continue
            included.add(target)
            queue.append((target, depth + 1, [*chain, target]))

    # 读取、库存或定义超限时，不能从一个不完整视图断言“没有选中”。
    if mapping_complete and include_complete and not limitations:
        for implementation in implementations:
            if implementation in cache and Path(implementation).suffix.lower() in IMPLEMENTATION_SUFFIXES and implementation not in reachable:
                issues.append({'path': implementation, 'type': 'backend_object_not_selected',
                               'hint': 'Not reached by the registered simple object/include view; inspect the real build entry and connect the backend.'})

    # 公共入口按整个实现集合确认；集合内部的调用可以传递接入，但孤立的互相调用不算接入。
    union = {d['name'] for path in implementations for d in definitions.get(path, []) if not d['macro']}
    if interfaces and any(name not in union for name in interfaces):
        limitation('registered_interface_definition_not_confirmed')
    exports = {}
    for path in implementations:
        if path not in cache:
            continue
        owned = {d['name'] for d in definitions[path] if not d['macro']}
        public = [name for name in interfaces if name in owned] if interfaces else _exported(cache[path], definitions[path])
        if len(public) > 24:
            limitation('export_limit', path)
            public = public[:24]
        exports[path] = public
    references = {path: [] for path in exports}
    connected = set()
    edges = {path: set() for path in implementations}
    for caller, text in cache.items():
        check_time()
        states = activity(text)
        lines = text.splitlines(keepends=True)
        known = ''.join(line if states.get(number) is True else ''.join('\n' if char == '\n' else ' ' for char in line)
                        for number, line in enumerate(lines, 1))
        unknown = ''.join(line if states.get(number) is None else ''.join('\n' if char == '\n' else ' ' for char in line)
                          for number, line in enumerate(lines, 1))
        for implementation, symbols in exports.items():
            if caller == implementation:
                continue
            found = _references(known, definitions[caller], symbols)
            if any(found.values()):
                references[implementation].append({'path': caller, 'interfaces': [symbol for symbol, count in found.items() if count]})
                if caller in edges:
                    edges[caller].add(implementation)
                else:
                    connected.add(implementation)
            if any(_references(unknown, definitions[caller], symbols).values()):
                limitation('reference_condition_not_interpreted', caller)
    queue = deque(connected)
    while queue:
        for callee in edges[queue.popleft()]:
            if callee not in connected:
                connected.add(callee)
                queue.append(callee)
    usage = []
    for implementation, symbols in exports.items():
        callers = references[implementation]
        usage.append({'path': implementation, 'interfaces': symbols, 'external_references': callers[:8],
                      'reference_count': len(callers), 'connected_from_outside_implementations': implementation in connected})
        if symbols and implementation not in connected and not limitations:
            issues.append({'type': 'backend_api_not_referenced', 'path': implementation,
                           'hint': 'Connect the frontend/API dispatch; prototypes, self calls and isolated backend-to-backend calls do not establish use.'})
    return {'scope': 'backend_integration_relationships', 'status': 'source_error' if issues else 'unavailable' if limitations else 'observed',
            'issues': issues[:16], 'issue_count': len(issues), 'implementations': implementations,
            'usage': usage, 'build_entry': build_entry, 'selected_sources': selected[:32],
            'object_selection_complete': mapping_complete, 'partial_object_selection': partial_selection,
            'included_sources': sorted(included)[:80], 'reachable_sources': sorted(reachable)[:80],
            'include_closure_complete': include_complete,
            'source_files_scanned': len(cache), 'bytes_scanned': used, 'limitations': limitations[:12],
            'limitations_truncated': len(limitations) > 12,
            'target_build': 'not_run', 'hardware_tests': 'not_run',
            'note': 'Bounded lexical references and an assumed simple Make/include view only; not a full preprocessor, link/call graph, API/ABI proof or target hardware validation.'}


def public_report(report):
    """限长观察；完整检查始终使用未裁剪报告。"""
    import json
    result = dict(report)
    result['truncated'] = False
    if len(json.dumps(result, ensure_ascii=False)) > 9500:
        result.update(truncated=True, usage=[], selected_sources=[], included_sources=[], reachable_sources=[],
                      partial_object_selection=None,
                      issues=result['issues'][:4], implementations=result['implementations'][:4], limitations=result['limitations'][:4])
    return result
