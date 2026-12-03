"""硬件调用返回值的有限检查：只拦截已识别状态返回值的直接丢弃。

输入是累计源码变化，不访问设备或执行 C 代码。read/write 系统调用返回字节数
或错误；简单仓库 helper 只有在签名、调用和错误返回均明确时才继承这项契约。
本模块不把普通 void 函数或 inb 等读取数值的函数当成状态接口，也不声称完成
C 数据流分析。未知目标条件、重名定义、复杂宏/类型和间接调用均保留为未知。
"""
from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
import re

from src.domains.portability.investigation import source_views

IDENT = r'[A-Za-z_][A-Za-z0-9_]*'
FUNCTION = re.compile(r'\b(?P<name>' + IDENT + r')\s*\((?P<args>[^;{}()]{0,512})\)\s*\{')
CALL = re.compile(r'\b(' + IDENT + r')\s*\(')
ROOTS = {'pread', 'pwrite', 'read', 'write'}
SOURCE_SUFFIXES = {'.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh'}
SIGNED_TYPES = {'int', 'signed', 'signed int', 'long', 'long int', 'signed long',
                'signed long int', 'long long', 'long long int', 'ssize_t', 'ptrdiff_t'}
QUALIFIERS = {'static', 'extern', 'inline', '__inline', '__inline__', '__extension__'}
MAX_FUNCTIONS, MAX_CALLS, MAX_FILES = 512, 512, 80


def _close(code, opening, left='(', right=')', limit=8192, check_time=lambda: None):
    """只平衡已去注释/字符串的括号；超限返回未知。"""
    depth = 1
    for end in range(opening + 1, min(len(code), opening + limit)):
        if end % 4096 == 0:
            check_time()
        depth += (code[end] == left) - (code[end] == right)
        if not depth:
            return end
    return None


def _type(prefix):
    prefix = re.sub(r'(?m)^\s*#[^\n]*', '', prefix)
    words = prefix.split()
    if not words or any(not re.fullmatch(IDENT, word) for word in words):
        return None, False
    return ' '.join(word for word in words if word not in QUALIFIERS), 'static' in words


def _definitions(changes, side, arch, check_time, activity, extra_defines):
    definitions, unavailable, count, used, files = [], [], 0, 0, 0
    for change in changes:
        check_time()
        text = (getattr(change, side) or '')
        if Path(change.path).suffix.lower() not in SOURCE_SUFFIXES or not text:
            continue
        files += 1
        if files > MAX_FILES:
            unavailable.append({'path': change.path, 'reason': 'io_result_review_file_limit'})
            return definitions, unavailable
        if len(text) > 512_000 or used + len(text) > 8_000_000:
            unavailable.append({'path': change.path, 'reason': 'io_result_review_byte_limit'})
            continue
        used += len(text)
        _, code = source_views(text)
        # 续行条件的所有物理行使用同一个活动状态；不自行猜测 OS 宏。
        states, logical = {}, list(activity(text, arch, check_time, extra_defines))
        for index, (number, _, active) in enumerate(logical):
            stop = logical[index + 1][0] if index + 1 < len(logical) else len(text.splitlines()) + 1
            for physical in range(number, stop):
                states[physical] = active
        macros = set(re.findall(r'(?m)^\s*#\s*(?:define|undef)\s+(' + IDENT + r')', code))
        position = 0
        while (match := FUNCTION.search(code, position)) is not None:
            check_time()
            if match['name'] in {'if', 'while', 'for', 'switch'}:
                position = match.end()
                continue
            end = _close(code, match.end() - 1, '{', '}', limit=512_000, check_time=check_time)
            if end is None:
                unavailable.append({'path': change.path, 'reason': 'io_function_body_not_interpreted'})
                break
            count += 1
            if count > MAX_FUNCTIONS:
                unavailable.append({'path': change.path, 'reason': 'io_function_count_limit'})
                return definitions, unavailable
            line = text.count('\n', 0, match.start()) + 1
            # 不跨上一条语句/函数取类型；复杂声明一律不推断返回契约。
            boundary = max(code.rfind(';', 0, match.start()), code.rfind('}', 0, match.start()),
                           code.rfind('{', 0, match.start()), match.start() - 512)
            return_type, local = _type(code[boundary + 1:match.start()])
            definitions.append({'name': match['name'], 'path': change.path, 'line': line,
                                'args': match['args'], 'return_type': return_type, 'static': local,
                                'body': code[match.end():end], 'body_start': match.end(),
                                'code': code, 'states': states, 'active': states.get(line),
                                'macros': macros, 'key': (change.path, match.start()),
                                'pointer_aliases': set(re.findall(r'\(\s*\*\s*(' + IDENT + r')\s*\)\s*\(', code[match.end():end]))})
            position = end + 1
    return definitions, unavailable


def _calls(definition):
    """给出有界的直接调用位置；函数指针和复杂嵌套不猜测。"""
    if '_calls' in definition:
        return definition['_calls']
    body = definition['body']
    stack, pairs, result = [], {}, []
    # 一次配对，避免嵌套调用反复向后扫描导致平方级耗时。
    for index, char in enumerate(body):
        if char == '(':
            stack.append(index)
        elif char == ')' and stack:
            pairs[stack.pop()] = index
    for index, match in enumerate(CALL.finditer(body)):
        if index >= MAX_CALLS:
            break
        if match[1] in {'if', 'while', 'for', 'switch', 'sizeof', '_Alignof'}:
            continue
        opening = body.find('(', match.start(), match.end())
        end = pairs.get(opening)
        if end is None:
            continue
        absolute = definition['body_start'] + match.start()
        line = definition['code'].count('\n', 0, absolute) + 1
        result.append({'name': match[1], 'start': match.start(), 'end': end,
                       'line': line, 'active': definition['states'].get(line)})
    definition['_calls'] = result
    return result


def _bare(body, call):
    """只证明完整表达式语句或显式 (void) 丢弃；赋值/return/条件不拦截。"""
    if not re.match(r'\s*;', body[call['end'] + 1:]):
        return False
    prefix = body[:call['start']].rstrip()
    explicit = re.search(r'\(\s*void\s*\)\s*$', prefix)
    if explicit:
        prefix = prefix[:explicit.start()].rstrip()
    if not prefix or prefix[-1] in ';{}':
        return True
    if re.search(r'\b(?:else|do)\s*$', prefix):
        return True
    if prefix.endswith(')'):
        depth, opening = 1, len(prefix) - 2
        while opening >= 0 and depth:
            depth += (prefix[opening] == ')') - (prefix[opening] == '(')
            opening -= 1
        return depth == 0 and re.search(r'\b(?:if|while|for)\s*$', prefix[:opening + 1]) is not None
    return False


def _index(definitions):
    result = defaultdict(list)
    for definition in definitions:
        if definition['active'] is not False:
            result[definition['name']].append(definition)
    return result


def _resolve(caller, name, index, known):
    """只接受调用文件内唯一实现或仓库内唯一外部实现；不按名字猜 helper。"""
    if name in caller['macros']:
        return None, 'io_callee_macro_not_interpreted'
    if name in caller['pointer_aliases']:
        return None, 'io_callee_function_pointer_not_interpreted'
    same_file = [item for item in index.get(name, []) if item['path'] == caller['path']]
    choices = same_file or [item for item in index.get(name, []) if not item['static']]
    if choices:
        if len(choices) != 1:
            return None, 'io_callee_definition_ambiguous'
        chosen = choices[0]
        if chosen['active'] is not True:
            return None, 'io_callee_condition_not_interpreted'
        if chosen['return_type'] == 'void':
            return False, None
        return chosen['key'] in known, None
    # 自定义同名实现/静态函数存在时，不当成 POSIX 系统调用。
    if index.get(name):
        return None, 'io_callee_linkage_not_interpreted'
    return name in ROOTS, None


def _known_helpers(definitions, index, check_time):
    """有限追踪显式 -1/0、指针参数和直接转发的有符号状态 helper。"""
    known = set()
    for _ in range(8):
        previous = len(known)
        for definition in definitions:
            check_time()
            if definition['active'] is not True or definition['return_type'] not in SIGNED_TYPES:
                continue
            calls = list(_calls(definition))
            status_calls = [call for call in calls if call['active'] is True and
                            _resolve(definition, call['name'], index, known)[0] is True]
            if not status_calls:
                continue
            body = definition['body']
            # 指针型输入/输出 + 明确错误码和成功码是有限的状态契约，普通
            # inb/value getter 不具备这项特征，不能据此误报其忽略返回值。
            returns = [(match, definition['states'].get(
                definition['code'].count('\n', 0, definition['body_start'] + match.start()) + 1))
                for match in re.finditer(r'\breturn\s+(-\s*(?:1|E[A-Z0-9_]+)|0)\s*;', body)]
            failure = any(active is True and match[1].lstrip().startswith('-') for match, active in returns)
            success = any(active is True and match[1].strip() == '0' for match, active in returns)
            # 还有任意数据值返回时，不能把它臆断为纯 -1/0 状态接口。
            all_returns = list(re.finditer(r'\breturn\s+([^;]+);', body))
            only_status_literals = len(all_returns) == len(returns)
            forwarding = any(re.fullmatch(r'\s*return\s*', body[:call['start']]) and
                             re.fullmatch(r'\s*;\s*', body[call['end'] + 1:]) for call in status_calls)
            # 仅完整的简单局部变量转发；不推断任意赋值之后的错误处理。
            local_forwarding = False
            for call in status_calls:
                assignment = re.fullmatch(r'\s*(?:(?:int|ssize_t|long)\s+)?(' + IDENT + r')\s*=\s*', body[:call['start']])
                if assignment and re.fullmatch(r'\s*;\s*return\s+' + re.escape(assignment[1]) + r'\s*;\s*', body[call['end'] + 1:]):
                    local_forwarding = True
            if (failure and success and only_status_literals and '*' in definition['args']) or forwarding or local_forwarding:
                known.add(definition['key'])
        if len(known) == previous:
            return known, False
    return known, True


def _find(definitions, sensitive, check_time):
    index = _index(definitions)
    known, depth_limited = _known_helpers(definitions, index, check_time)
    possible = {definition['name'] for definition in definitions if definition['active'] is None and
                definition['return_type'] in SIGNED_TYPES and '*' in definition['args'] and
                re.search(r'\breturn\s*-\s*1\s*;', definition['body']) and
                re.search(r'\breturn\s+0\s*;', definition['body']) and
                any(call['name'] in ROOTS for call in _calls(definition))}
    findings, unavailable = [], []
    for definition in definitions:
        if definition['name'] not in sensitive or definition['active'] is False:
            continue
        check_time()
        if len(CALL.findall(definition['body'])) > MAX_CALLS:
            unavailable.append({'path': definition['path'], 'line': definition['line'], 'reason': 'io_call_count_limit'})
        for call in _calls(definition):
            if call['active'] is False or not _bare(definition['body'], call):
                continue
            status, reason = _resolve(definition, call['name'], index, known)
            if status is False:
                continue
            if status is None:
                # 重名普通函数不因此变成 I/O 问题；只提示与已识别 I/O helper
                # 或系统调用同名的歧义，不给出“所有未知函数都需要改”的指令。
                related = call['name'] in ROOTS or call['name'] in possible or any(item['key'] in known for item in index.get(call['name'], []))
                if related:
                    unavailable.append({'path': definition['path'], 'line': call['line'],
                                        'symbol': definition['name'], 'callee': call['name'], 'reason': reason})
                continue
            record = {'path': definition['path'], 'line': call['line'], 'symbol': definition['name'], 'callee': call['name']}
            if definition['active'] is not True or call['active'] is not True:
                unavailable.append({**record, 'reason': 'io_call_target_condition_not_interpreted'})
                continue
            findings.append(record)
    if depth_limited:
        unavailable.append({'reason': 'io_status_helper_depth_limit'})
    return findings, unavailable, known


def review_hardware_io_results(changes, arch, sensitive, check_time, activity, extra_defines=None):
    """返回新增的确定性丢弃及未知项；不把任何未知项变成源码错误。"""
    changes = list(changes)
    old_defs, old_unavailable = _definitions(changes, 'before', arch, check_time, activity, extra_defines)
    new_defs, new_unavailable = _definitions(changes, 'after', arch, check_time, activity, extra_defines)
    before, old_unknown, _ = _find(old_defs, sensitive, check_time)
    after, unknown, known = _find(new_defs, sensitive, check_time)
    # 受限扫描可能遗漏另一个同名定义或原有调用，不能继续给出唯一实现/新增
    # 丢弃的确定结论；单纯目标条件未知由每个调用分别报告。
    old_limits = [item for item in old_unknown if item['reason'].endswith('_limit')]
    new_limits = [item for item in unknown if item['reason'].endswith('_limit')]
    if old_unavailable or new_unavailable or old_limits or new_limits:
        after = []
    previous = Counter((item['path'], item['symbol'], item['callee']) for item in before)
    issues = []
    for item in after:
        key = item['path'], item['symbol'], item['callee']
        if previous[key]:
            previous[key] -= 1
        else:
            issues.append({'code': 'hardware-io-result-discarded', **item,
                           'reason': 'The known error/status return from ' + item['callee'] +
                           ' is discarded. Check errors/short transfers and propagate failure to the frontend; '
                           'do not return default/partial readings or silently lose writes. A cast or helper rename does not fix this.'})
    unavailable = old_unavailable + new_unavailable + old_limits + unknown
    # 这是有限模式检查的范围说明，不是完整 C 语法、赋值后使用或 I/O 能力证明。
    return {'issues': issues, 'unavailable': unavailable[:32],
            'scope': {'mode': 'bounded_discarded_status_calls', 'checked_functions': len(new_defs),
                      'recognized_status_helpers': [{'path': definition['path'], 'line': definition['line'],
                                                     'symbol': definition['name']}
                                                    for definition in new_defs if definition['key'] in known][:24],
                      'unavailable_count': len(unavailable),
                      'limits': {'files': MAX_FILES, 'functions': MAX_FUNCTIONS, 'calls_per_function': MAX_CALLS, 'helper_depth': 8},
                      'limitations': 'Changed C files only; no full preprocessor, build selection, indirect/macro calls, '
                                     'assigned-result data flow, error-path correctness, hardware or target build verification.'}}
