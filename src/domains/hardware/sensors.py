"""新增测量后端的有限契约检查：通道编号与错误传播。

这里不依靠软件包名、接口名或人工修复模板。输入是仓库读取器与累计变化，
仅在真实代码包含 Linux hwmon 路径时调查直接调用关系。只有简单、可复现的
数据流才成为 issue；角色映射、复杂表达式、未知目标条件保留为调查提示。
前后版本采用相同规则比较，避免把旧后端的可选通道约定当成新引入的缺陷。
"""
from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path
import re

from src.domains.portability.architecture import normalize_architecture
from src.domains.portability.investigation import source_views
from src.build.make_configuration import safe_path
from src.analysis.source_adapter import walk_files
from src.analysis.source_adapter import SourceCapabilityError
from src.domains.portability.policy import target_line_activity

IDENT = r'[A-Za-z_][A-Za-z0-9_]*'
FUNCTION = re.compile(r'\b(?P<name>' + IDENT + r')\s*\((?P<args>[^;{}()]{0,1024})\)\s*\{')
CALL = re.compile(r'\b(' + IDENT + r')\s*\(')
SOURCE_SUFFIXES = {'.c', '.h', '.cc', '.cpp', '.cxx', '.hh', '.hpp'}
HWMON = re.compile(r'"(?:[^"\\]|\\.)*/sys/(?:class|devices)/[^"\n]*hwmon[^"\n]*"')
CHANNEL_FORMAT = re.compile(r'^"(?:[^"\n]*/)?(temp|fan|in)%[diu]_input"$')
MAX_FILES, MAX_BYTES, MAX_FILE_BYTES = 80, 8_000_000, 512_000
MAX_FUNCTIONS, MAX_CALLS = 2048, 512


def _blank(text):
    return ''.join('\n' if c == '\n' else ' ' for c in text)


def _close(code, opening, left='(', right=')', check_time=lambda: None):
    """有界平衡已去字符串的括号；无法平衡时返回未知。"""
    depth = 1
    for end in range(opening + 1, min(len(code), opening + MAX_FILE_BYTES)):
        if end % 4096 == 0:
            check_time()
        depth += (code[end] == left) - (code[end] == right)
        if depth == 0:
            return end
    return None


def _number(expression, environment):
    """只解释整数、已知变量和加减；绝不 eval C/Python 或猜数组映射。"""
    expression = expression.strip()
    # 单个普通整数强转不改变这里检查的 0/1 编号关系。
    expression = re.sub(r'\(\s*(?:unsigned\s+)?(?:int|long|short)\s*\)', '', expression)
    try:
        tree = ast.parse(expression, mode='eval')
    except (SyntaxError, ValueError, RecursionError):
        return None
    if sum(1 for _ in ast.walk(tree)) > 32:
        return None
    def value(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value if abs(node.value) < 2 ** 63 else None
        if isinstance(node, ast.Name):
            return environment.get(node.id)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            operand = value(node.operand)
            return None if operand is None else -operand if isinstance(node.op, ast.USub) else operand
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            left, right = value(node.left), value(node.right)
            return None if left is None or right is None else left + right if isinstance(node.op, ast.Add) else left - right
        return None
    return value(tree.body)


def _views(text, arch, extra_defines, check_time):
    """保留位置的目标视图；补充解释本文件确定活动的字面 #define。

    例如 #if 目标条件下定义 USE_READER=1，后面 #ifdef USE_READER 应能
    继续识别；外部 config.h 未知的内容不能由当前操作系统替代。
    """
    commentless, code = source_views(text)
    macros = dict(extra_defines or {})
    for _ in range(6):
        previous = dict(macros)
        for _, line, active in target_line_activity(text, arch, check_time, macros):
            match = re.match(r'\s*#\s*define\s+(' + IDENT + r')\s+([01])\s*$', line)
            if active is True and match:
                macros[match[1]] = bool(int(match[2]))
        if previous == macros:
            break
    logical = list(target_line_activity(text, arch, check_time, macros))
    states = {}
    for index, (number, _, active) in enumerate(logical):
        stop = logical[index + 1][0] if index + 1 < len(logical) else len(text.splitlines()) + 1
        for physical in range(number, stop):
            states[physical] = active
    constants = {}
    for number, line in enumerate(commentless.splitlines(), 1):
        match = re.match(r'\s*#\s*define\s+(' + IDENT + r')\s+(.+?)\s*$', line)
        if match and states.get(number) is True:
            value = _number(match[2], constants)
            if value is not None:
                constants[match[1]] = value
    strings, visible = [], []
    for number, (raw, masked) in enumerate(zip(commentless.splitlines(True), code.splitlines(True)), 1):
        active = states.get(number)
        directive = raw.lstrip().startswith('#')
        strings.append(_blank(raw) if active is False or directive else raw)
        visible.append(_blank(masked) if active is False or directive else masked)
    return ''.join(strings), ''.join(visible), states, constants


def _functions(path, text, arch, extra_defines, check_time):
    strings, code, states, constants = _views(text, arch, extra_defines, check_time)
    code_lines = code.splitlines()
    hwmon_file = bool(HWMON.search(source_views(text)[0]))
    result, position = [], 0
    while (match := FUNCTION.search(code, position)) is not None:
        check_time()
        if match['name'] in {'if', 'while', 'for', 'switch'}:
            position = match.end()
            continue
        end = _close(code, match.end() - 1, '{', '}', check_time)
        if end is None or len(result) >= MAX_FUNCTIONS:
            return result, True
        start_line = code.count('\n', 0, match.start()) + 1
        end_line = code.count('\n', 0, end) + 1
        boundary = max(code.rfind(';', 0, match.start()), code.rfind('}', 0, match.start()),
                       code.rfind('{', 0, match.start()), match.start() - 256)
        prefix = code[boundary + 1:match.start()]
        args = re.sub(r'\\\s*\n', '', match['args'])
        parameters = []
        for argument in args.split(','):
            names = re.findall(IDENT, argument)
            parameters.append(names[-1] if names and argument.strip() != 'void' else None)
        body_start = match.end()
        unknown = any(states.get(n) is None and code_lines[n - 1].strip()
                      for n in range(start_line, end_line + 1))
        result.append({'path': path, 'name': match['name'], 'line': start_line,
                       'body': code[body_start:end], 'strings': strings[body_start:end],
                       'prefix': prefix, 'args': args, 'parameters': parameters,
                       'constants': constants, 'static': bool(re.search(r'\bstatic\b', prefix)),
                       'unknown': unknown, 'hwmon_file': hwmon_file,
                       'unknown_lines': {n for n in range(start_line, end_line + 1)
                                         if states.get(n) is None and code_lines[n - 1].strip()},
                       'declaration_unknown': states.get(start_line) is None,
                       'body_line': code.count('\n', 0, body_start) + 1})
        position = end + 1
    return result, False


def _calls(function, check_time):
    """字符串与代码视图位置相同；格式串中的逗号不会分裂参数。"""
    body, strings = function['body'], function['strings']
    result = []
    for match in CALL.finditer(body):
        if match[1] in {'if', 'while', 'for', 'switch', 'sizeof'}:
            continue
        if len(result) >= MAX_CALLS:
            return result, True
        opening = body.find('(', match.start(), match.end())
        end = _close(body, opening, check_time=check_time)
        if end is None:
            continue
        start, depth, args = opening + 1, 0, []
        for index in range(start, end):
            char = body[index]
            depth += char in '(['
            depth -= char in ')]'
            if char == ',' and depth == 0:
                args.append(strings[start:index].strip())
                start = index + 1
        args.append(strings[start:end].strip())
        result.append({'name': match[1], 'start': match.start(), 'end': end, 'args': args,
                       'line': function['body_line'] + body.count('\n', 0, match.start())})
    return result, False


def _resolve(caller, name, index):
    """只连接文件内唯一实现或唯一外部实现；重名/函数宏不推断。"""
    choices = [f for f in index.get(name, []) if f['path'] == caller['path']]
    choices = choices or [f for f in index.get(name, []) if not f['static']]
    return choices[0] if len(choices) == 1 else None


def _environment(function, stop, initial):
    """追踪格式化前的简单赋值；条件赋值和复合修改使结果保持未知。"""
    env = {**function['constants'], **initial}
    prefix = function['body'][:stop]
    assignment = re.compile(r'\b(' + IDENT + r')\s*(\+=|-=|=(?!=))\s*([^;{}]+);|\b(' + IDENT + r')\s*\+\+|\+\+\s*(' + IDENT + r')')
    for match in assignment.finditer(prefix):
        name = match[1] or match[4] or match[5]
        # 简单的变量名赋值若位于控制块内，不把某一条路径当成必然执行。
        previous = prefix[max(0, prefix.rfind(';', 0, match.start()) + 1):match.start()]
        conditional = bool(re.search(r'\b(?:if|for|while|switch)\b', previous) or prefix[:match.start()].count('{') != prefix[:match.start()].count('}'))
        if conditional:
            env[name] = None
        elif not match[1]:
            env[name] = None if env.get(name) is None else env[name] + 1
        else:
            value = _number(match[3], env)
            env[name] = value if match[2] == '=' else None if value is None or env.get(name) is None else env[name] + value * (1 if match[2] == '+=' else -1)
    return env


def _zero_bindings(function, call, check_time):
    """只证明确实包含首次迭代的简单 0-based for；复杂循环不猜测。"""
    result, body = {}, function['body']
    for match in re.finditer(r'\bfor\s*\(', body):
        opening = body.find('(', match.start(), match.end())
        end = _close(body, opening, check_time=check_time)
        if end is None:
            continue
        header = body[opening + 1:end].split(';')
        if len(header) != 3:
            continue
        initial = re.fullmatch(r'\s*(?:(?:unsigned\s+)?(?:int|long|size_t)\s+)?(' + IDENT + r')\s*=\s*0\s*', header[0])
        if not initial:
            continue
        name = initial[1]
        condition = re.fullmatch(r'\s*' + re.escape(name) + r'\s*(<|<=)\s*(' + IDENT + r'|\d+)\s*', header[1])
        bound = _number(condition[2], function['constants']) if condition else None
        if bound is None or bound < (1 if condition[1] == '<' else 0):
            continue
        if not re.fullmatch(r'\s*(?:\+\+\s*' + re.escape(name) + '|' + re.escape(name) + r'\s*(?:\+\+|\+=\s*1))\s*', header[2]):
            continue
        start = end + 1
        while start < len(body) and body[start].isspace():
            start += 1
        stop = _close(body, start, '{', '}', check_time) if start < len(body) and body[start] == '{' else body.find(';', start)
        if stop is None or not start <= call['start'] < stop:
            continue
        preceding = body[start:call['start']]
        # 循环内提前 continue/return、跳转或重新赋值可能跳过第 0 次访问。
        # 不执行控制流分析时不能把这种循环当成必然访问 temp0/fan0。
        if re.search(r'\b(?:continue|break|return|goto)\b', preceding) or re.search(
                r'\b' + re.escape(name) + r'\s*(?:=(?!=)|\+=|-=|\+\+|--)|(?:\+\+|--)\s*\b' + re.escape(name) + r'\b', preceding):
            continue
        guarded = False
        for control in re.finditer(r'\b(?:if|while|switch)\s*\(', body[start:call['start']]):
            control_open = body.find('(', start + control.start(), start + control.end())
            control_end = _close(body, control_open, check_time=check_time)
            # 调用本身位于 if 的条件中时，它会先执行；&&/|| 左侧可能阻止它。
            if control_end is not None and control_end >= call['start']:
                guarded |= bool(re.search(r'&&|\|\||\?', body[control_open + 1:call['start']]))
            elif control_end is not None:
                tail = control_end + 1
                while tail < len(body) and body[tail].isspace():
                    tail += 1
                controlled_end = _close(body, tail, '{', '}', check_time) if tail < len(body) and body[tail] == '{' else body.find(';', tail)
                guarded |= controlled_end is not None and tail <= call['start'] <= controlled_end
        if not guarded:
            result[name] = 0
    return result


def _formats(function):
    result = []
    for call in function['calls']:
        slot = 2 if call['name'] == 'snprintf' else 1 if call['name'] == 'sprintf' else None
        if slot is not None and len(call['args']) > slot + 1:
            match = CHANNEL_FORMAT.fullmatch(call['args'][slot])
            if match:
                result.append((call, match[1], call['args'][slot + 1]))
    return result


def _return_constant(expression, constants):
    """只为状态/哨兵解释标量强转；不把任意 C 表达式当作常量。"""
    cast = re.compile(r'\(\s*((?:(?:signed|unsigned)\s+)?(?:int|long|short|float|double))\s*\)')
    expression, conversions = expression.strip(), []
    while (match := cast.match(expression)) is not None:
        conversions.append(' '.join(match[1].split()))
        expression = expression[match.end():].strip()
    # 对 (int)large + other 一类表达式，不能把整个表达式当成被强转的值。
    if cast.search(expression) or (conversions and not re.fullmatch(IDENT + r'|[+-]?\s*(?:0[xX][0-9a-fA-F]+|\d+)', expression)):
        return None
    value = _number(expression, constants)
    if value is None:
        return None
    for conversion in reversed(conversions):
        if conversion in {'float', 'double'}:
            if abs(value) > 2 ** (24 if conversion == 'float' else 53):
                return None  # 不猜浮点舍入后的哨兵值。
        else:
            unsigned = conversion.startswith('unsigned ')
            maximum = (2 ** 32 - 1 if 'long' in conversion else 65535) if unsigned else (2 ** 31 - 1 if 'long' in conversion else 32767)
            if not (0 if unsigned else -maximum) <= value <= maximum:
                return None  # 只使用 C 保证的最小范围，不猜目标整数截断规则。
    return value


def _statement_end(body, start, check_time):
    """有限的单语句边界，仅用于 if 的直接 return/简单赋值分支。

    嵌套控制语句不在这里猜测；调用方将其保留为未知。字符串、注释已在
    body 中按原位置清空，所以其中的分号和大括号不会改变边界。
    """
    while start < len(body) and body[start].isspace():
        start += 1
    if start >= len(body):
        return None
    if body[start] == '{':
        end = _close(body, start, '{', '}', check_time)
        return None if end is None else end + 1
    if re.match(r'(?:if|for|while|switch|do)\b', body[start:]):
        return None
    end = body.find(';', start)
    return None if end < 0 else end + 1


def _conditionals(function, check_time):
    """返回可以可靠配对的 if 条件和 then 分支，不运行预处理器或 C。"""
    if 'controls' in function:
        return function['controls']
    result, body = [], function['body']
    for match in re.finditer(r'\bif\s*\(', body):
        check_time()
        if len(result) >= MAX_CALLS:
            function['control_limit'] = True
            break
        opening = body.find('(', match.start(), match.end())
        end = _close(body, opening, check_time=check_time)
        if end is None:
            continue
        branch = end + 1
        while branch < len(body) and body[branch].isspace():
            branch += 1
        stop = _statement_end(body, branch, check_time)
        if stop is not None:
            result.append({'start': match.start(), 'condition_start': opening + 1,
                           'condition_end': end, 'branch_start': branch, 'end': stop})
    function['controls'] = result
    return result


def _direct_return(body, start, end, constants):
    statement = body[start:end].strip()
    if statement.startswith('{') and statement.endswith('}'):
        statement = statement[1:-1].strip()
    match = re.fullmatch(r'return\s+([^;]+);', statement)
    return _return_constant(match[1], constants) if match else None


def _status_guard(function, call, conditional):
    """仅接受直接的 reader(...) 与 -1/0 比较，返回 then 的成功/失败含义。"""
    body = function['body']
    if not conditional['condition_start'] <= call['start'] < call['end'] < conditional['condition_end']:
        return None
    before = body[conditional['condition_start']:call['start']].strip()
    after = body[call['end'] + 1:conditional['condition_end']].strip()
    if before:
        return None
    match = re.fullmatch(r'(!=|==|<|>=|>|<=)\s*(-?\s*\d+)', after)
    if not match:
        return None
    other = _number(match[2], {})
    def test(value):
        return {'!=': value != other, '==': value == other, '<': value < other,
                '>=': value >= other, '>': value > other, '<=': value <= other}[match[1]]
    failed, succeeded = test(-1), test(0)
    return 'failure' if failed and not succeeded else 'success' if succeeded and not failed else None


def _reader_status(function):
    """只确证已有 read/fgets 等调用、输出指针和 -1/0 返回的数字读取器。"""
    if function['unknown'] or '*' not in function['args']:
        return False
    values = [_return_constant(m[1], function['constants'])
              for m in re.finditer(r'\breturn\s+([^;]+);', function['body'])]
    return bool(values) and set(values) == {-1, 0} and any(
        call['name'] in {'read', 'pread', 'fgets', 'fscanf'} for call in function['calls'])


def _failure_sentinel(getter, index, check_time):
    """识别两种等价写法：成功分支返回测量/尾部失败；失败提前返回/尾部测量。

    必须把哨兵与确证的数字读取器状态条件连上；仅仅看到 getter 返回 -1
    或某个大常量不构成失败契约，NaN、errno 和复杂分支不在这里猜测。
    """
    if getter['unknown']:
        return None
    body, constants = getter['body'], getter['constants']
    controls = _conditionals(getter, check_time)
    if getter.get('control_limit'):
        return None
    proven = set()
    success_controls = []
    for call in getter['calls']:
        helper = _resolve(getter, call['name'], index)
        if helper is None or not _reader_status(helper):
            continue
        for control in controls:
            status = _status_guard(getter, call, control)
            if status == 'failure':
                value = _direct_return(body, control['branch_start'], control['end'], constants)
                if value is not None and value != 0:
                    proven.add(value)
            elif status == 'success':
                success_controls.append(control)
                tail = re.fullmatch(r'\s*return\s+([^;]+);\s*', body[control['end']:])
                if tail:
                    value = _return_constant(tail[1], constants)
                    if value is not None and value != 0 and re.search(r'\breturn\s+', body[control['branch_start']:control['end']]):
                        proven.add(value)
    # 多设备查找常把 reader 放在 for 内：某次读取成功就返回测量，所有
    # 设备读取失败后返回同一哨兵。循环闭合的大括号不应丢失这一旧能力。
    tail = re.search(r'\breturn\s+([^;]+);\s*$', body)
    tail_value = _return_constant(tail[1], constants) if tail else None
    returns = list(re.finditer(r'\breturn\s+([^;]+);', body))
    if tail_value is not None and tail_value != 0 and success_controls:
        other = [statement for statement in returns if _return_constant(statement[1], constants) != tail_value]
        if other and all(any(control['branch_start'] <= statement.start() < control['end']
                             for control in success_controls) for statement in other):
            proven.add(tail_value)
    return next(iter(proven)) if len(proven) == 1 else None


def _enclosing_scopes(function, position, check_time):
    """包含调用的各个复合语句，从内到外；函数体作为最后一个范围。

    一个函数可能在 hwmon 分支成功返回、在另一个后端返回失败。检查应追踪
    当前调用所在分支，不能因为别处分支有 return -1 就误判为已传递错误。
    """
    body, stack = function['body'], []
    for index, char in enumerate(body[:position]):
        if index % 4096 == 0:
            check_time()
        if char == '{':
            stack.append(index)
        elif char == '}' and stack:
            stack.pop()
    for start in reversed(stack):
        end = _close(body, start, '{', '}', check_time)
        if end is not None:
            yield start + 1, end
    yield 0, len(body)


def _zero_output_failure(caller, call, sentinel, check_time):
    """证实哨兵被过滤、输出仍全零、所在分支固定成功返回的直接数据流。"""
    body = caller['body']
    if caller.get('declaration_unknown') or re.search(r'\berrno\s*=', body):
        return False
    assignment = re.search(r'\bif\s*\(\s*\(\s*(' + IDENT + r')\s*=\s*$', body[:call['start']])
    condition = re.match(r'\s*\)\s*(!=|==|>=|>|<=|<)\s*(' + IDENT + r'|0[xX][0-9A-Fa-f]+|-?\s*\d+)\s*\)\s*\{?\s*(' + IDENT + r')\s*\[[^\]]+\]\s*=\s*(' + IDENT + r')\s*;', body[call['end'] + 1:])
    if not assignment or not condition or condition[4] != assignment[1]:
        return False
    other = _number(condition[2], caller['constants'])
    if other is None:
        return False
    passes = {'!=': sentinel != other, '==': sentinel == other, '>=': sentinel >= other,
              '>': sentinel > other, '<=': sentinel <= other, '<': sentinel < other}[condition[1]]
    if passes:
        return False
    array = condition[3]
    initializer = re.search(r'\b' + re.escape(array) + r'\s*\[[^\]]{1,64}\]\s*=\s*\{\s*0(?:[0.,fF\s]*)\}', body[:call['start']])
    if not initializer:
        return False
    initializer_line = caller['body_line'] + body.count('\n', 0, initializer.start())
    if initializer_line in caller.get('unknown_lines', ()):
        return False
    # 从初始化到返回，除上述条件写入外的同数组写入可能编码有效性状态。
    # 调用方有 errno、额外输出状态或计数返回时，都不能宣称其失败被隐藏。
    pointers = set(re.findall(r'\*\s*(' + IDENT + r')', caller['args']))
    controls = _conditionals(caller, check_time)
    if caller.get('control_limit'):
        return False
    # An explicit else can publish an unavailable flag or another error contract;
    # a direct assignment-only success branch does not prove that it is ignored.
    for control in controls:
        if control['condition_start'] <= call['start'] < control['condition_end']:
            if re.match(r'\s*else\b', body[control['end']:]):
                return False
    for start, end in _enclosing_scopes(caller, call['start'], check_time):
        scope = body[start:end]
        first_line = caller['body_line'] + body.count('\n', 0, start)
        last_line = caller['body_line'] + body.count('\n', 0, end)
        if any(first_line <= line <= last_line for line in caller.get('unknown_lines', ())):
            continue
        returns = list(re.finditer(r'\breturn\s+([^;]+);', scope))
        if not returns or not re.search(r'\breturn\s+0\s*;\s*$', scope):
            continue
        if any(_return_constant(m[1], caller['constants']) != 0 for m in returns):
            continue
        if re.search(r'\b(?:errno\s*=|goto\b)', scope):
            continue
        outputs = re.findall(r'\*\s*(' + IDENT + r')\s*=\s*' + re.escape(array) + r'\s*\[', scope)
        if not outputs or set(outputs) != pointers:
            continue
        stores = list(re.finditer(r'\b' + re.escape(array) + r'\s*\[[^\]]+\]\s*(?:=(?!=)|\+=|-=|\*=|/=|\+\+|--)', body[initializer.end():end]))
        filtered_store = call['end'] + 1 + condition.start(3)
        def zero_guarded(position):
            # The existing frontend may convert Celsius only when t[n] != 0.
            # With all failed reads, every element remains zero and this branch
            # cannot execute. Do not confuse that with an unguarded NaN/error store.
            for control in controls:
                if not control['branch_start'] <= position < control['end']:
                    continue
                expression = body[control['condition_start']:control['condition_end']].strip()
                if re.fullmatch(re.escape(array) + r'\s*\[[^\]]+\]\s*(?:(?:!=|>|<)\s*0(?:\.0*)?[fF]?)?', expression):
                    return True
            return False
        if any(initializer.end() + store.start() != filtered_store and not zero_guarded(initializer.end() + store.start()) for store in stores):
            continue
        if re.search(r'(?:\+\+|--)\s*\b' + re.escape(array) + r'\s*\[', scope):
            continue
        if any(initializer.end() <= other['start'] < end and any(re.fullmatch(r'&?\s*' + re.escape(array) + r'(?:\s*\[[^\]]*\])?', argument)
                   and not re.fullmatch(re.escape(array) + r'\s*\[[^\]]+\]', argument) for argument in other['args'])
               for other in caller['calls']):
            continue
        return True
    return False


def _temperature_negative_rejections(getter, index, check_time):
    """追踪 temp 输入→数字读取器输出→负数拒绝→原值返回的短链。

    只有无附加条件的 raw < 0 失败分支才成为 issue。物理下界、通道类型
    分支、转换/校准以及不明控制流保持未知，避免把合法范围策略硬拦下来。
    """
    if getter['unknown'] or not any(kind == 'temp' for _, kind, _ in _formats(getter)):
        return []
    found = []
    for call in getter['calls']:
        helper = _resolve(getter, call['name'], index)
        if helper is None or not _reader_status(helper):
            continue
        formatted_inputs = {formatting['args'][0] for formatting, kind, _ in _formats(getter)
                            if kind == 'temp' and re.fullmatch(IDENT, formatting['args'][0])}
        if not formatted_inputs.intersection(call['args']):
            continue
        for parameter_index, argument in enumerate(call['args']):
            output_arg = re.fullmatch(r'&\s*(' + IDENT + r')', argument)
            if not output_arg or parameter_index >= len(helper['parameters']):
                continue
            measured, parameter = output_arg[1], helper['parameters'][parameter_index]
            # 温度 getter 必须直接返回这一有符号原值的线性单位换算，不能把
            # 某个元数据/故障属性的负值限制误认成 temp_input 的限制。
            tail = re.search(r'\breturn\s+([^;]+);\s*$', getter['body'])
            expression = re.sub(r'\(\s*(?:float|double)\s*\)', '', tail[1]).strip() if tail else ''
            if not re.fullmatch(re.escape(measured) + r'(?:\s*/\s*(?:1000(?:\.0*)?[fF]?))?', expression):
                continue
            writes = list(re.finditer(r'\*\s*' + re.escape(parameter or '') + r'\s*=\s*(' + IDENT + r')\s*;', helper['body']))
            for write in writes:
                raw = write[1]
                parsed = [parsed for parsed in helper['calls'] if parsed['name'] in {'strtol', 'strtoll'} and
                          re.search(r'\b' + re.escape(raw) + r'\s*=\s*$', helper['body'][:parsed['start']])]
                if len(parsed) != 1:
                    continue
                # 如果读入后又调整了原值，或将其地址交给其他逻辑，就不再是
                # 可证的“所有负温度被丢弃”关系。
                after_parse = helper['body'][parsed[0]['end'] + 1:write.start()]
                if re.search(r'\b' + re.escape(raw) + r'\s*(?:=(?!=)|\+=|-=|\+\+|--)|&\s*\b' + re.escape(raw) + r'\b', after_parse):
                    continue
                controls = _conditionals(helper, check_time)
                if helper.get('control_limit'):
                    continue
                for control in controls:
                    condition = helper['body'][control['condition_start']:control['condition_end']].strip()
                    if not re.fullmatch(r'(?:' + re.escape(raw) + r'\s*<\s*0|0\s*>\s*' + re.escape(raw) + r')', condition):
                        continue
                    if not parsed[0]['end'] < control['start'] < control['end'] <= write.start():
                        continue
                    if _direct_return(helper['body'], control['branch_start'], control['end'], helper['constants']) != -1:
                        continue
                    # 顶层语句才是不依赖通道类型/模式的无条件范围策略。
                    prefix = helper['body'][:control['start']]
                    if prefix.count('{') != prefix.count('}'):
                        continue
                    preceding = prefix[max(prefix.rfind(';'), prefix.rfind('}')) + 1:]
                    if re.search(r'\b(?:if|for|while|switch|else)\b', preceding):
                        continue
                    found.append({'code': 'hwmon-negative-temperature-rejected', 'path': helper['path'],
                                  'line': helper['body_line'] + helper['body'].count('\n', 0, control['start']),
                                  'symbol': helper['name'], 'caller': getter['name'], 'caller_path': getter['path'],
                                  'channel': 'temp',
                                  'reason': 'The raw signed temp_input reading is rejected whenever it is negative before the temperature getter converts it to Celsius. Linux hwmon temperatures may legitimately be below zero; keep generic parsing signed and apply channel-specific bounds.'})
    return found


def _measurement_functions(definitions, index, check_time):
    """从实际属性格式和通道集合开始，避免把同文件配置读取误认为测量 API。"""
    collections = defaultdict(set)
    for function in definitions:
        for call in function['calls']:
            if not any(arg in {'"temp"', '"fan"', '"in"'} for arg in call['args']):
                continue
            callee = _resolve(function, call['name'], index)
            if callee is None or not re.search(r'"%s%[diu]_input"', callee['strings']):
                continue
            for argument in call['args']:
                match = re.fullmatch(r'&\s*(' + IDENT + r')\s*\[[^\]]+\]', argument)
                if match:
                    collections[function['path']].add(match[1])
    selected = set()
    for function in definitions:
        if not function['hwmon_file']:
            continue
        if (_formats(function) or re.search(r'"[^"\n]*/(?:temp|fan|in)\d+_input"', function['strings']) or
                any(re.search(r'\b' + re.escape(name) + r'\s*\[', function['body']) for name in collections[function['path']])):
            selected.add((function['path'], function['name']))
    for _ in range(4):
        previous = set(selected)
        for function in definitions:
            check_time()
            if (function['path'], function['name']) not in previous:
                continue
            for call in function['calls']:
                target = _resolve(function, call['name'], index)
                if target is not None and target['hwmon_file']:
                    selected.add((target['path'], target['name']))
        if selected == previous:
            break
    return selected


def _status_outputs(function, reaches_reader, check_time):
    """确证测量状态 API 存在失败且没有写输出的路径，不依赖接口名称。"""
    if function['unknown'] or not function['hwmon_file'] or not re.search(r'\bint\b', function['prefix']):
        return []
    if not reaches_reader(function):
        return []
    returns = [_return_constant(m[1], function['constants']) for m in re.finditer(r'\breturn\s+([^;]+);', function['body'])]
    if set(returns) != {-1, 0}:
        return []
    outputs = []
    for slot, declaration in enumerate(function['args'].split(',')):
        match = re.fullmatch(r'\s*(?:(?:signed|unsigned)\s+)?(?:float|double|int|long|short)\s*\*\s*(' + IDENT + r')\s*', declaration)
        if match:
            outputs.append((slot, match[1]))
    body = function['body']
    if not outputs or re.search(r'\b(?:goto|setjmp|longjmp)\b', body):
        return []
    for failed in re.finditer(r'\breturn\s+-\s*1\s*;', body):
        check_time()
        prefix = body[:failed.start()]
        untouched = [(slot, name) for slot, name in outputs if not re.search(
            r'(?:\*\s*' + re.escape(name) + r'\b|\b' + re.escape(name) + r'\s*\[[^\]]+\])\s*=', prefix)]
        untouched = [(slot, name) for slot, name in untouched if not any(
            any(re.fullmatch(r'&?\s*' + re.escape(name), argument) for argument in call['args'])
            for call in function['calls'] if call['start'] < failed.start())]
        if untouched:
            return untouched
    return []


def _ignored_status_issues(definitions, index, reaches_reader, check_time):
    """连接唯一测量 API 与丢弃状态的调用；未改动的前端也必须参与审查。"""
    measured = _measurement_functions(definitions, index, check_time)
    contracts = {(f['path'], f['name']): _status_outputs(f, reaches_reader, check_time)
                 for f in definitions if (f['path'], f['name']) in measured}
    issues, hints = [], []
    for caller in definitions:
        for call in caller['calls']:
            callee = _resolve(caller, call['name'], index)
            if callee is None:
                # 新旧后端常导出同一组 API。这里核对拟采用的 hwmon 契约与
                # 前端是否兼容，不据此声称构建已选择该文件。多个 hwmon 实现
                # 仍然保持未知，不能按文件名或扫描顺序猜测。
                variants = [f for f in index.get(call['name'], []) if not f['static']
                            and contracts.get((f['path'], f['name']))]
                callee = variants[0] if len(variants) == 1 else None
            outputs = contracts.get((callee['path'], callee['name'])) if callee else None
            if not outputs:
                continue
            body = caller['body']
            beginning = max(body.rfind(';', 0, call['start']), body.rfind('{', 0, call['start']),
                            body.rfind('}', 0, call['start'])) + 1
            before = body[beginning:call['start']].strip()
            after = body[call['end'] + 1:]
            if not re.match(r'\s*;', after):
                continue
            assigned = re.fullmatch(r'(?:(?:int|long|short|auto)\s+)?(' + IDENT + r')\s*=\s*', before)
            if assigned:
                status_name = assigned[1]
                use = re.search(r'\b' + re.escape(status_name) + r'\b', after)
                if use:
                    position = call['end'] + 1 + use.start()
                    overwritten = re.match(r'\s*=(?!=)', after[use.end():])
                    discarded = bool(re.search(r'\(\s*void\s*\)\s*$', after[:use.start()]))
                    if not overwritten and not discarded:
                        if (any(control['condition_start'] <= position < control['condition_end']
                                for control in _conditionals(caller, check_time)) or
                                re.search(r'\breturn\s*$', after[:use.start()])):
                            continue
                        hints.append({'path': caller['path'], 'line': call['line'], 'symbol': caller['name'],
                                      'reason': 'hwmon_assigned_status_use_needs_review'})
                        continue
            elif before not in {'', '(void)'}:
                continue
            actual = []
            for slot, _ in outputs:
                argument = call['args'][slot] if slot < len(call['args']) else ''
                match = re.fullmatch(r'&?\s*(' + IDENT + r')(?:\s*\[[^\]]+\])?', argument)
                if match:
                    actual.append(match[1])
            item = {'path': caller['path'], 'line': call['line'], 'symbol': caller['name'],
                    'callee': callee['name'], 'callee_path': callee['path']}
            if len(actual) != len(outputs) or caller.get('declaration_unknown') or call['line'] in caller.get('unknown_lines', ()):
                hints.append({**item, 'reason': 'hwmon_status_call_or_target_condition_unknown'})
                continue
            controls = _conditionals(caller, check_time)
            if caller.get('control_limit'):
                hints.append({**item, 'reason': 'hwmon_status_control_limit'})
                continue

            def protected_by_validity_guard(name):
                # 数组别名/逐通道有效性需要更完整的数据流，不把检查一个下标
                # 当成整组输出已经受保护；此时直接消费 API 状态最明确。
                if any('[' in call['args'][slot] for slot, _ in outputs):
                    return False
                uses = [call['end'] + 1 + m.start() for m in re.finditer(
                    r'\b' + re.escape(name) + r'\b', body[call['end'] + 1:])]
                if not uses:
                    return False
                for control in controls:
                    expression = body[control['condition_start']:control['condition_end']].strip()
                    positive = bool(re.fullmatch(r'(?:isfinite\s*\(\s*' + re.escape(name) + r'\s*\)|!\s*isnan\s*\(\s*' + re.escape(name) + r'\s*\))', expression))
                    negative = bool(re.fullmatch(r'(?:!\s*isfinite\s*\(\s*' + re.escape(name) + r'\s*\)|isnan\s*\(\s*' + re.escape(name) + r'\s*\))', expression))
                    if positive and all(control['condition_start'] <= pos < control['end'] for pos in uses):
                        return True
                    branch = body[control['branch_start']:control['end']].strip()
                    if branch.startswith('{') and branch.endswith('}'):
                        branch = branch[1:-1].strip()
                    # 简单失败分支真正退出后，后续测量使用才受保护。
                    terminal = re.search(r'\breturn(?:\s+[^;{}]+)?;\s*$', branch)
                    if negative and terminal and not re.search(r'\b(?:if|for|while|switch|goto)\b|[{}]', branch[:terminal.start()]):
                        if all(pos >= control['condition_start'] for pos in uses):
                            return True
                return False
            if all(protected_by_validity_guard(name) for name in actual):
                continue

            def retains_nan(name):
                # 部分数组初始化不代表所有输出位置都是 NaN。
                if any(slot < len(call['args']) and '[' in call['args'][slot] for slot, _ in outputs):
                    return False
                writes = list(re.finditer(r'\b' + re.escape(name) + r'\s*=\s*([^;]+);', body[:call['start']]))
                if not writes or writes[-1][1].strip() != 'NAN':
                    return False
                write = writes[-1]
                prefix = body[:write.start()]
                if prefix.count('{') != prefix.count('}'):
                    return False
                previous = prefix[max(prefix.rfind(';'), prefix.rfind('}')) + 1:]
                if re.search(r'\b(?:if|while|for|else|switch)\b', previous):
                    return False
                if any(write.end() <= other['start'] < call['start'] and any(
                       re.fullmatch(r'&?\s*' + re.escape(name), arg) for arg in other['args']) for other in caller['calls']):
                    return False
                return True
            if all(retains_nan(name) for name in actual):
                continue
            issues.append({'code': 'hwmon-status-result-discarded', **item,
                'reason': 'If the proposed hwmon implementation is selected, its API can return -1 without writing measurement outputs, but this caller discards its status. Check the result and propagate unavailable values before displaying or using outputs; zero initialization alone is not error handling.'})
    return issues, hints


# 常见电源轨参数名用于识别明确命名的前端输出，普通 values/channels 不在此列。
# 这些是通用电压角色，不是某个软件包的 API 或预制通道顺序。
RAIL_NAME = re.compile(r'(?:v(?:core\d*|c\d+|\d{2,3}[pn]?)|(?:vdd|vcc|vcore|vbat|vsb)(?:_?\d+)?)\Z', re.I)
LABEL_FIELD = re.compile(r'\b' + IDENT + r'(?:\s*\[[^\]\n]{1,120}\])?\s*(?:\.|->)\s*label\b')


def _voltage_mapping_issues(definitions, index, reaches_reader, check_time):
    """仅拦截可见的固定电源轨映射且标签确定只被记录/打印的短模式。

    已有芯片身份分支、标签比较、未知使用或跨文件数据流时保留提示，不能
    宣称映射已证明错误或强迫模型改动正确的复杂实现。
    """
    issues, hints = [], []
    by_path = defaultdict(list)
    for function in definitions:
        by_path[function['path']].append(function)
    for path, functions in by_path.items():
        check_time()
        if not any(f['hwmon_file'] for f in functions):
            continue
        # 直接 in%d_input，或将字面 in 交给实际格式化 _input 的辅助函数。
        voltage = any(any(kind == 'in' for _, kind, _ in _formats(f)) for f in functions)
        if not voltage:
            voltage = any(any('"in"' in call['args'] and (helper := _resolve(f, call['name'], index)) is not None
                              and re.search(r'"%s%[diu]_input"', helper['strings']) for call in f['calls']) for f in functions)
        if not voltage:
            continue
        label_seen, label_unknown, identity_seen = False, False, False
        for function in functions:
            if function['unknown']:
                label_unknown = True
            for call in function['calls']:
                # 任意标签/芯片身份比较都需要完整映射调查。hwmon 目录名前缀
                # 过滤只识别设备目录，不建立电源轨语义。
                if call['name'] in {'strcmp', 'strcasecmp', 'strncmp', 'strncasecmp', 'strstr', 'strcasestr'}:
                    directory_filter = call['name'] == 'strncmp' and '"hwmon"' in call['args']
                    identity_seen |= not directory_filter
            for use in LABEL_FIELD.finditer(function['strings']):
                label_seen = True
                containers = [call for call in function['calls'] if call['start'] <= use.start() < call['end']]
                known = False
                for call in containers:
                    if call['name'] in {'printf', 'fprintf', 'puts', 'fputs'}:
                        known = True  # 输出标签不等于按标签路由数据。
                    helper = _resolve(function, call['name'], index)
                    if helper and any(c['name'] == 'fgets' for c in helper['calls']):
                        for slot, argument in enumerate(call['args']):
                            if not LABEL_FIELD.search(argument) or slot >= len(helper['parameters']):
                                continue
                            dest = helper['parameters'][slot]
                            if dest and any(c['name'] in {'memcpy', 'strncpy', 'strcpy', 'snprintf'} and c['args'] and c['args'][0] == dest for c in helper['calls']):
                                known = True
                if not known:
                    label_unknown = True
        for function in functions:
            if not reaches_reader(function) or function['unknown']:
                continue
            role_parameters = {p for p in function['parameters'] if p and RAIL_NAME.fullmatch(p)}
            stores = list(re.finditer(r'\*\s*(' + IDENT + r')\s*=\s*(' + IDENT + r')\s*\[\s*(\d+)\s*\]', function['body']))
            groups = defaultdict(list)
            for store in stores:
                if store[1] in role_parameters:
                    groups[store[2]].append(store)
            for array, assignments in groups.items():
                if len({m[1] for m in assignments}) < 3 or len({m[3] for m in assignments}) < 3:
                    continue
                # 只有同一数组直接接收读入值，才把它与 hwmon 数据连接。
                if not re.search(r'\b' + re.escape(array) + r'\s*\[[^\]]+\]\s*=\s*(?:\(\s*(?:float|double)\s*\)\s*)?' + IDENT + r'\s*(?:/\s*1000(?:\.0*)?[fF]?)?\s*;', function['body']):
                    continue
                item = {'path': path, 'line': function['body_line'] + function['body'].count('\n', 0, assignments[0].start()),
                        'symbol': function['name']}
                if identity_seen or label_unknown or not label_seen:
                    hints.append({**item, 'reason': 'hwmon_named_voltage_role_mapping_needs_source_evidence',
                                  'suggestion': 'Trace each named rail to labels or verified chip/board identity; unsupported mapping syntax is not proof that it is wrong.'})
                else:
                    issues.append({'code': 'hwmon-voltage-labels-not-used', **item,
                        'reason': 'Fixed array indices feed several named voltage rails, while the available channel labels are only read and printed. Use evidence-backed role selection, or expose unknown roles as unavailable; debug labels do not justify assigning channel order to Vcore/3.3V/5V/12V.'})
    return issues, hints


def _array_channel_contracts(definitions, index, reaches_reader, check_time):
    """Prove short local array flows; do not infer arbitrary C data flow."""
    issues, hints, families = [], [], {}
    library_calls = {'fopen', 'fclose', 'fscanf', 'fgetc', 'fgets', 'open', 'openat', 'close',
        'read', 'pread', 'snprintf', 'sprintf', 'memset', 'memcpy', 'strtol', 'strtoll',
        'strcmp', 'strcasecmp', 'strncmp', 'strncasecmp', 'strstr', 'strcasestr',
        'opendir', 'readdir', 'closedir', 'sizeof'}
    for helper in definitions:
        if helper['unknown'] or not helper['static'] or not helper['hwmon_file'] or not reaches_reader(helper):
            continue
        body = helper['body']
        for loop in re.finditer(r'\bfor\s*\(\s*(' + IDENT + r')\s*=\s*0\s*;\s*\1\s*<\s*(' + IDENT +
                r')\s*;\s*(?:\1\+\+|\+\+\1)\s*\)\s*\{', body):
            check_time()
            position, count = loop.groups()
            if count not in helper['parameters']:
                continue
            end = _close(body, loop.end()-1, '{', '}', check_time)
            if end is None:
                continue
            stores = list(re.finditer(r'\b(' + IDENT + r')\s*\[\s*' + re.escape(position) + r'\s*\]\s*=', body[loop.end():end]))
            outputs = [m[1] for m in stores if m[1] in helper['parameters']]
            if len(outputs) != 1:
                continue  # A validity bitmap/count output needs its own contract.
            output = outputs[0]
            store = next(m for m in stores if m[1] == output)
            store_position = loop.end() + store.start()
            guarded = False
            for call in helper['calls']:
                reader = _resolve(helper, call['name'], index)
                if (reader is None or not reader['static'] or reader['path'] != helper['path']
                        or not _reader_status(reader) or not loop.end() <= call['start'] < store_position):
                    continue
                for conditional in _conditionals(helper, check_time):
                    branch = body[conditional['branch_start']:conditional['end']].strip()
                    if branch.startswith('{') and branch.endswith('}'):
                        branch = branch[1:-1].strip()
                    if _status_guard(helper, call, conditional) == 'failure' and branch == 'continue;':
                        guarded = True
            if not guarded:
                continue
            increments = re.findall(r'\b(' + IDENT + r')\s*\+\+\s*;', body[store_position:end])
            counters = [name for name in increments if re.search(r'\b' + re.escape(name) + r'\s*=\s*0\b', body[:loop.start()])
                        and re.search(r'\breturn\s+' + re.escape(name) + r'\s*;', body[end:])]
            if len(counters) != 1:
                continue
            if not re.fullmatch(r'[\s}]*return\s+' + re.escape(counters[0]) + r'\s*;\s*', body[end+1:]):
                continue  # Later completeness checks or transformations need their own flow analysis.
            families[(helper['path'], helper['name'])] = {'output_slot': helper['parameters'].index(output),
                'count_slot': helper['parameters'].index(count), 'counter': counters[0]}

    store_pattern = re.compile(r'\*\s*(' + IDENT + r')\s*=\s*(?:\(\s*(?:float|double|int|long)\s*\)\s*)?('
                               + IDENT + r')\s*\[\s*(\d+)\s*\]\s*;')
    for caller in definitions:
        if caller['unknown'] or not caller['hwmon_file']:
            continue
        for call in caller['calls']:
            helper = _resolve(caller, call['name'], index)
            profile = families.get((helper['path'], helper['name'])) if helper else None
            if not profile or helper['path'] != caller['path'] or max(profile['output_slot'], profile['count_slot']) >= len(call['args']):
                continue
            array = call['args'][profile['output_slot']]
            width = _number(call['args'][profile['count_slot']], caller['constants'])
            if not re.fullmatch(IDENT, array) or width is None or not 2 <= width <= 32 or int(width) != width:
                continue
            width = int(width)
            stores = [m for m in store_pattern.finditer(caller['body'], call['end']+1)
                      if m[1] in caller['parameters'] and m[2] == array]
            if len(stores) < 2 or any(int(m[3]) >= width for m in stores):
                continue
            item = {'path': caller['path'], 'line': call['line'], 'symbol': caller['name'],
                    'callee': helper['name'], 'callee_path': helper['path'],
                    'proof_scope': 'complete_local_reader_flow'}
            prefix = caller['body'][:call['start']]
            assignment = re.search(r'\b(' + IDENT + r')\s*=\s*$', prefix)
            zeros, clean_prefix = set(), prefix
            for match in re.finditer(r'((?:\b' + re.escape(array) + r'\s*\[\s*\d+\s*\]\s*=\s*)+)0(?:\.0*)?\s*;', prefix):
                zeros.update(int(n) for n in re.findall(r'\[\s*(\d+)\s*\]', match[1]))
                clean_prefix = clean_prefix.replace(match[0], '')
            memset = r'\bmemset\s*\(\s*' + re.escape(array) + r'\s*,\s*0\s*,\s*sizeof\s*\(\s*' + re.escape(array) + r'\s*\)\s*\)\s*;'
            clean_prefix = re.sub(memset, '', clean_prefix)
            clean_prefix = re.sub(r'\b(?:double|float|int|long)\s+' + re.escape(array) + r'\s*\[\s*\d+\s*\]\s*;', '', clean_prefix)
            simple_initialization = not re.search(r'\b(?:if|for|while|switch|goto)\b|\b' + re.escape(array) + r'\b', clean_prefix)
            initialized = zeros >= set(range(width)) or bool(re.search(
                r'\bmemset\s*\(\s*' + re.escape(array) + r'\s*,\s*0\s*,\s*sizeof\s*\(\s*' + re.escape(array) + r'\s*\)\s*\)', prefix))
            if assignment and initialized and simple_initialization:
                count = re.escape(assignment[1])
                between = caller['body'][call['end']+1:stores[0].start()]
                zero_guard = re.fullmatch(r'\s*;\s*if\s*\(\s*(?:' + count + r'\s*(?:==|<=)\s*0|'
                    + count + r'\s*<\s*1|!\s*' + count + r')\s*\)\s*(?:\{\s*)?return\s*-\s*1\s*;\s*(?:}\s*)?', between)
                after_stores = caller['body'][stores[-1].end():].strip()
                output_sequence = caller['body'][stores[0].start():stores[-1].end()]
                for store in stores:
                    output_sequence = output_sequence.replace(store[0], '', 1)
                if zero_guard and not output_sequence.strip() and re.fullmatch(r'return\s+0\s*;', after_stores):
                    issues.append({'code': 'hwmon-partial-channels-zero-filled', **item,
                        'reason': 'A local reader skips failed channels and returns only the success count; its caller accepts any positive count, copies a zero-initialized array to measurement outputs and returns success. Partial failures become valid-looking zeros. Preserve per-channel availability or reject incomplete reads before assigning outputs.'})

            rails = [m for m in stores if RAIL_NAME.fullmatch(m[1])]
            if len({m[1] for m in rails}) < 3 or len({m[3] for m in rails}) < 3 or '"in"' not in call['args']:
                continue
            reachable, queue, complete = [], [helper], True
            while queue and len(reachable) < 12:
                function = queue.pop()
                if function in reachable:
                    continue
                reachable.append(function)
                complete &= not function['unknown']
                for nested in function['calls']:
                    target = _resolve(function, nested['name'], index)
                    if target:
                        if not target['static'] or target['path'] != caller['path']:
                            complete = False
                        else:
                            queue.append(target)
                    elif nested['name'] not in library_calls:
                        complete = False
            complete &= not queue
            complete &= not any(c['name'] not in library_calls and c['name'] != helper['name']
                                for c in caller['calls'])
            dynamic_devices = any('readdir' in {c['name'] for c in f['calls']} for f in reachable)
            ordinal = bool(re.search(r'"(?:%s|in)%[diu]_(?:%s|input)"', helper['strings']))
            label_or_identity = any(re.search(r'_label|\blabel\b', f['strings']) or any(
                c['name'] in {'strcmp','strcasecmp','strncmp','strncasecmp','strstr','strcasestr'}
                and not (c['name']=='strncmp' and '"hwmon"' in c['args']) for c in f['calls']) for f in [caller, *reachable])
            if complete and dynamic_devices and ordinal and not label_or_identity:
                issues.append({'code': 'hwmon-unmapped-voltage-roles', **item,
                    'reason': 'An ordinal array collected from enumerated hwmon devices is assigned to several fixed named voltage rails without label or device-identity selection in the complete local reader flow. Channel numbers alone do not identify these roles; map verified labels/identity or mark unsupported roles unavailable.'})
            else:
                hints.append({**item, 'reason': 'hwmon_named_voltage_role_mapping_needs_source_evidence'})
    return issues, hints


def _find(definitions, check_time):
    """找两类可以证明的新缺陷；其余重要语义只给调查提示。"""
    issues, hints, index = [], [], defaultdict(list)
    for function in definitions:
        index[function['name']].append(function)
        function['calls'], limited = _calls(function, check_time)
        function['unknown'] |= limited
    def reaches_reader(function, seen=()):
        if len(seen) >= 4 or (function['path'], function['name']) in seen:
            return False
        if any(call['name'] in {'fopen', 'open', 'openat', 'read', 'pread', 'fgets', 'fscanf'} for call in function['calls']):
            return True
        return any(reaches_reader(target, (*seen, (function['path'], function['name'])))
                   for call in function['calls'] if (target := _resolve(function, call['name'], index)) is not None)
    for review in (_ignored_status_issues, _voltage_mapping_issues, _array_channel_contracts):
        found, notes = review(definitions, index, reaches_reader, check_time)
        issues.extend(found)
        hints.extend(notes)
    # hwmon 字面路径和读取调用链共同限定范围，普通名称格式化不代表传感器访问。
    getters = [f for f in definitions if f['hwmon_file'] and _formats(f) and reaches_reader(f)]
    for caller in definitions:
        check_time()
        for call in caller['calls']:
            # 字面路径是更直接的证据；只接受真正的打开操作，不能把日志文本、
            # strcmp 比较或注释中的 temp0 当成一次传感器访问。
            path_slot = 0 if call['name'] in {'open', 'fopen'} else 1 if call['name'] == 'openat' else None
            literal = call['args'][path_slot] if path_slot is not None and len(call['args']) > path_slot else ''
            zero = re.search(r'(?:^"|/)(temp|fan)0_input"$', literal) if literal.startswith('"') else None
            if zero and (caller['hwmon_file'] or HWMON.search(literal)):
                record = {'path': caller['path'], 'line': call['line'], 'symbol': caller['name'], 'channel': zero[1]}
                if caller['unknown']:
                    hints.append({**record, 'reason': 'hwmon_channel_zero_target_condition_unknown'})
                else:
                    issues.append({'code': 'hwmon-channel-index-zero', **record,
                                   'reason': 'The new backend directly opens ' + zero[1] + '0_input; hwmon temperature and fan channels start at 1.'})
            getter = _resolve(caller, call['name'], index)
            if getter not in getters:
                continue
            bindings = _zero_bindings(caller, call, check_time)
            values = [_number(argument, {**caller['constants'], **bindings}) for argument in call['args']]
            initial = {name: values[i] for i, name in enumerate(getter['parameters']) if name and i < len(values)}
            for formatting, kind, expression in _formats(getter):
                if kind == 'in':
                    continue  # 电压 in0_input 是合法起始编号。
                value = _number(expression, _environment(getter, formatting['start'], initial))
                if value != 0:
                    continue
                record = {'path': getter['path'], 'line': formatting['line'], 'symbol': getter['name'],
                          'caller': caller['name'], 'caller_path': caller['path'], 'channel': kind}
                if getter['unknown'] or caller['unknown']:
                    hints.append({**record, 'reason': 'hwmon_channel_zero_target_condition_unknown'})
                else:
                    issues.append({'code': 'hwmon-channel-index-zero', **record,
                                   'reason': 'A proven caller index maps directly to ' + kind + '0_input; hwmon temperature and fan channels start at 1. Preserve 0-based frontend indexing by an explicit mapping.'})

    # 先确证 reader 的 -1/0 状态契约，再追 getter 的常量失败回退；
    # 成功分支返回或失败提前返回应有相同结论。
    fallbacks = {}
    for getter in getters:
        sentinel = _failure_sentinel(getter, index, check_time)
        if sentinel is not None:
            fallbacks[(getter['path'], getter['name'])] = sentinel
        issues.extend(_temperature_negative_rejections(getter, index, check_time))
    for caller in definitions:
        if not re.search(r'\bint\b', caller['prefix']) or '*' not in caller['args']:
            continue
        for call in caller['calls']:
            getter = _resolve(caller, call['name'], index)
            if getter is None:
                continue
            sentinel = fallbacks.get((getter['path'], getter['name']))
            if sentinel is None:
                continue
            if not _zero_output_failure(caller, call, sentinel, check_time):
                continue
            issues.append({'code': 'hwmon-all-read-failures-hidden', 'path': caller['path'], 'line': call['line'],
                           'symbol': caller['name'], 'callee': getter['name'], 'callee_path': getter['path'],
                           'reason': 'Reader failures become a constant unavailable value, but this API leaves zero-initialized outputs and only returns success. Preserve the distinction between unavailable measurements and valid zero readings, and propagate complete read failure.'})

    for function in definitions:
        if function.get('control_limit'):
            hints.append({'path': function['path'], 'line': function['line'], 'symbol': function['name'],
                          'reason': 'sensor_contract_conditional_limit'})
        if 'readdir' in {c['name'] for c in function['calls']} and not any(c['name'] in {'read', 'pread', 'fgets', 'fscanf'} or _resolve(function, c['name'], index) in getters for c in function['calls']):
            hints.append({'path': function['path'], 'line': function['line'], 'symbol': function['name'],
                          'reason': 'hwmon_directory_discovery_does_not_prove_readable_channels'})
    return issues, hints


def review_sensor_contracts(root, read, changes, target_arch, *, extra_defines=None, check_time=lambda: None):
    """最多 80 个源码文件/8 MB；只报告累计变化新引入的可证问题。

    read 必须是调用方已有的受限仓库读取器。所有路径在使用前仍通过 safe_path；
    扫描不完整时保留提示，避免依据漏掉的重名函数作出硬结论。
    """
    root, changes = Path(root).resolve(), list(changes)
    arch = normalize_architecture(target_arch)
    limitations, sources, snapshots, used = [], {}, {}, 0
    for change in changes:
        path = safe_path(root, change.path)
        if Path(path).suffix.lower() in SOURCE_SUFFIXES:
            snapshots[path] = change
    if not snapshots:
        return {'scope': 'modified_hwmon_sensor_contracts', 'status': 'not_applicable', 'issues': [], 'review_hints': [], 'limitations': []}
    paths = list(snapshots)
    try:
        for file in walk_files(root):
            check_time()
            if file.suffix.lower() in SOURCE_SUFFIXES:
                path = safe_path(root, file.relative_to(root).as_posix())
                if path not in snapshots:
                    paths.append(path)
                if len(paths) > MAX_FILES:
                    limitations.append({'reason': 'sensor_contract_file_limit'})
                    break
    except (OSError, ValueError, SourceCapabilityError) as exc:
        limitations.append({'reason': type(exc).__name__})
    for path in paths[:MAX_FILES]:
        check_time()
        try:
            if path in snapshots:
                text = snapshots[path].after
            else:
                if (root / path).stat().st_size > MAX_FILE_BYTES:
                    limitations.append({'path': path, 'reason': 'sensor_contract_file_byte_limit'})
                    continue
                text = read(path)
            size = len(text.encode('utf-8'))
            if size > MAX_FILE_BYTES or used + size > MAX_BYTES:
                limitations.append({'path': path, 'reason': 'sensor_contract_byte_limit'})
                continue
            sources[path], used = text, used + size
        except (OSError, UnicodeError, ValueError) as exc:
            limitations.append({'path': path, 'reason': type(exc).__name__})
    if not any(HWMON.search(source_views(text)[0]) for text in sources.values()):
        return {'scope': 'modified_hwmon_sensor_contracts', 'status': 'not_applicable', 'issues': [], 'review_hints': [], 'limitations': limitations}
    sides = {}
    for side in ('before', 'after'):
        definitions = []
        for path, current in sources.items():
            text = (snapshots[path].before or '') if side == 'before' and path in snapshots else current
            if len(text.encode('utf-8')) > MAX_FILE_BYTES:
                limitations.append({'path': path, 'reason': 'sensor_contract_snapshot_byte_limit'})
                continue
            found, limited = _functions(path, text, arch, extra_defines, check_time)
            definitions.extend(found)
            if limited or len(definitions) > MAX_FUNCTIONS:
                limitations.append({'path': path, 'reason': 'sensor_contract_function_limit'})
                definitions = definitions[:MAX_FUNCTIONS]
                break
        sides[side] = _find(definitions, check_time)
    def key(item):
        return item['code'], item['path'], item.get('symbol'), item.get('caller'), item.get('callee'), item.get('channel')
    old = {key(item) for item in sides['before'][0]}
    issues = []
    for item in sides['after'][0]:
        if key(item) not in old and not any(key(existing) == key(item) for existing in issues):
            # Toolbox 的所有检查共用 type；保留 code 便于独立审查结果。
            issues.append({**item, 'type': item['code']})
    old_notes = {(item.get('path'), item.get('reason'), item.get('symbol'), item.get('callee'))
                 for item in sides['before'][1]}
    hints = [item for item in sides['after'][1] if item.get('path') in snapshots or
             (item.get('reason', '').startswith(('hwmon_status_', 'hwmon_assigned_status_')) and
              (item.get('path'), item.get('reason'), item.get('symbol'), item.get('callee')) not in old_notes)]
    for path, change in snapshots.items():
        commentless, code = source_views(change.after)
        if path not in sources or not (HWMON.search(commentless) or CHANNEL_FORMAT.search(commentless)):
            continue
        if re.search(r'"(?:temp|in)%[diu]_input"', commentless) and not re.search(r'_label|\blabel\b', code):
            hints.append({'path': path, 'reason': 'hwmon_channel_numbers_do_not_establish_frontend_sensor_roles',
                          'suggestion': 'Check frontend roles, labels/chip identity, units and calibration; channel order alone does not identify a CPU, board or voltage rail.'})
        if re.search(r'\bstrto(?:l|ll)\s*\(', code) and not re.search(r'\*\s*' + IDENT + r'\s*(?:!=|==)', code):
            hints.append({'path': path, 'reason': 'hwmon_numeric_tail_validation_needs_review'})
        if 'fan' in commentless and re.search(r'\(\s*int\s*\)\s*' + IDENT, code) and 'INT_MAX' not in code:
            hints.append({'path': path, 'reason': 'hwmon_integer_narrowing_range_needs_review'})
    if limitations:
        limited_paths = {item.get('path') for item in limitations if item.get('path')}
        proven = [item for item in issues if item.get('proof_scope') == 'complete_local_reader_flow'
                  and item['path'] not in limited_paths]
        hints.extend({**item, 'reason': 'unproven_' + item['code']} for item in issues if item not in proven)
        issues = proven
    unique_hints = []
    for hint in hints:
        if hint not in unique_hints:
            unique_hints.append(hint)
    return {'scope': 'modified_hwmon_sensor_contracts', 'status': 'source_error' if issues else 'limited' if limitations else 'reviewed',
            'issues': issues, 'review_hints': unique_hints[:32], 'limitations': limitations[:32]}
