"""迁移修改检查：只拦截可明确识别的目标排除与硬件空实现。

输入是首次快照到当前候选的累计变化及案例目标架构；不读取宿主架构、不执行
预处理器或源码。检查不是完整 Debian/C 解释器，复杂条件和大文件明确未覆盖。
普通常量函数不受影响；硬件检查仅针对原有读写实现及能追踪的宏/函数别名。
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import re

from src.domains.portability.architecture import normalize_architecture
from src.domains.portability.architecture import PORT_IO_CALL
from src.domains.portability.investigation import source_views

DEBIAN_NAMES = {'x86_64': 'amd64', 'x86': 'i386', 'aarch64': 'arm64',
                'arm': 'armhf', 'riscv64': 'riscv64', 'riscv32': 'riscv32',
                'ppc64le': 'ppc64el', 'ppc64': 'ppc64', 's390x': 's390x', 'loongarch64': 'loong64'}
KNOWN_DEBIAN = set(DEBIAN_NAMES.values()) | {'armel', 'mips', 'mipsel', 'mips64el', 'ia64', 'alpha', 'hppa', 'sparc64'}
ARCH_MACROS = {'x86_64': {'__x86_64__', '__amd64__', '_M_X64'},
               'x86': {'__i386__', '_M_IX86'}, 'aarch64': {'__aarch64__', '_M_ARM64'},
               'arm': {'__arm__', '_M_ARM'}, 'riscv64': {'__riscv', '__riscv__'},
               'riscv32': {'__riscv', '__riscv__'}}
IDENT = r'[A-Za-z_][A-Za-z0-9_]*'
FUNCTION = re.compile(r'\b(?P<name>' + IDENT + r')\s*\((?P<args>[^;{}()]{0,512})\)\s*\{')
DIRECT_HW = re.compile(r'\b(?:__asm__|__asm|asm)\s*(?:(?:volatile|__volatile__|inline|goto)\s*)*\(')
PORT_MNEMONIC = re.compile(r'\b(?:in[bwl]|out[bwl]|ins[bwl]|outs[bwl])\b', re.I)
CALL = re.compile(r'\b(' + IDENT + r')\s*\(')
MACRO = re.compile(r'^\s*#\s*define\s+(' + IDENT + r')(?:\([^\n]*?\))?\s+(.*)$')


def _and(a, b):
    return False if a is False or b is False else None if a is None or b is None else bool(a and b)


def _or(a, b):
    return True if a is True or b is True else None if a is None or b is None else bool(a or b)


def _not(a):
    return None if a is None else not a


def _condition(expression, macros):
    """仅解释 defined、整数、!、&&、|| 和括号；其他表达式为未知，绝不 eval。"""
    parts = re.findall(r'defined\s*(?:\(\s*' + IDENT + r'\s*\)|\s+' + IDENT + r')|&&|\|\||!|\(|\)|\b\d+\b|\b' + IDENT + r'\b', expression)
    if len(parts) > 128 or re.sub(r'\s+', '', ''.join(parts)) != re.sub(r'\s+', '', expression):
        return None
    position = 0
    def atom():
        nonlocal position
        if position >= len(parts):
            raise ValueError('incomplete condition')
        token = parts[position]
        position += 1
        if token == '!':
            return _not(atom())
        if token == '(':
            value = either()
            if position >= len(parts) or parts[position] != ')':
                raise ValueError('unbalanced condition')
            position += 1
            return value
        if token.startswith('defined'):
            name = re.findall(IDENT, token)[-1]
            return macros.get(name)
        if token.isdigit():
            return bool(int(token))
        return macros.get(token)
    def both():
        nonlocal position
        value = atom()
        while position < len(parts) and parts[position] == '&&':
            position += 1
            value = _and(value, atom())
        return value
    def either():
        nonlocal position
        value = both()
        while position < len(parts) and parts[position] == '||':
            position += 1
            value = _or(value, both())
        return value
    try:
        value = either()
        return value if position == len(parts) else None
    except (ValueError, RecursionError):
        return None


def _lines(text):
    """只合并有限的反斜杠续行，保留首行行号。"""
    pending, start = '', 1
    for number, line in enumerate(text.splitlines(), 1):
        if not pending:
            start = number
        pending += line
        if len(pending) > 8192:
            yield start, ''
            pending = ''
        elif line.endswith('\\'):
            pending = pending[:-1] + ' '
        else:
            yield start, pending
            pending = ''


def target_line_activity(text, arch, check_time, extra_defines=None):
    """逐行给出有限目标条件的真假/未知；不展开宏或执行预处理器。"""
    commentless, _ = source_views(text)
    macros = {name: name in ARCH_MACROS.get(arch, set()) for names in ARCH_MACROS.values() for name in names} if arch in ARCH_MACROS else {}
    macros.update(extra_defines or {})
    # 常见头文件 include guard 在首次包含时成立；不能让它掩盖内部目标拒绝。
    significant = [line.strip() for line in commentless.splitlines() if line.strip()]
    if len(significant) >= 2:
        first = re.fullmatch(r'#\s*ifndef\s+(' + IDENT + r')', significant[0])
        if not first:
            first = re.fullmatch(r'#\s*if\s+!\s*defined\s*\(\s*(' + IDENT + r')\s*\)', significant[0])
        if first and re.match(r'#\s*define\s+' + re.escape(first[1]) + r'\b', significant[1]):
            macros[first[1]] = False
    stack = []
    for number, line in _lines(commentless):
        if number % 128 == 0:
            check_time()
        match = re.match(r'\s*#\s*(if|ifdef|ifndef|elif|else|endif|error|define)\b(.*)', line)
        active = False if any(f['current'] is False for f in stack) else None if any(f['current'] is None for f in stack) else True
        yield number, line, active
        if not match:
            continue
        directive, body = match[1], match[2].strip()
        if directive in {'if', 'ifdef', 'ifndef'}:
            value = _condition(body, macros) if directive == 'if' else macros.get(body)
            if directive == 'ifndef':
                value = _not(value)
            stack.append({'taken': value, 'current': value})
        elif directive in {'elif', 'else'} and stack:
            frame = stack[-1]
            value = _condition(body, macros) if directive == 'elif' else True
            frame['current'] = _and(_not(frame['taken']), value)
            frame['taken'] = _or(frame['taken'], value)
        elif directive == 'endif' and stack:
            stack.pop()


def _active_errors(text, arch, check_time):
    """复用逐行视图找确定或未知的 #error。"""
    errors, unknown = [], []
    for number, line, active in target_line_activity(text, arch, check_time):
        match = re.match(r'\s*#\s*error\b(.*)', line)
        if match and active is True:
            errors.append((number, match[1].strip()))
        elif match and active is None:
            unknown.append((number, match[1].strip()))
    return errors, unknown


def _control_packages(text):
    """只读标准 control 段及续行；重复/动态字段保持未知。"""
    packages = {}
    for stanza in re.split(r'\n\s*\n', text):
        fields, previous, duplicate = {}, None, False
        for line in stanza.splitlines():
            if line.lstrip().startswith('#'):
                continue
            if line[:1].isspace() and previous:
                fields[previous] += ' ' + line.strip()
            elif (match := re.match(r'^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$', line)):
                previous = match[1].lower()
                duplicate |= previous in fields
                fields[previous] = match[2]
        name = fields.get('package')
        if name:
            if name in packages:
                duplicate = True
            packages[name] = None if duplicate else fields.get('architecture')
    return packages


def _includes_target(field, target):
    if field is None or target is None:
        return None
    tokens = field.split()
    if not tokens:
        return None
    states = []
    for token in tokens:
        if token == 'any' or token == target or token == 'any-' + target:
            states.append(True)
        elif token in KNOWN_DEBIAN or (token.startswith('any-') and token[4:] in KNOWN_DEBIAN):
            states.append(False)
        else:
            # OS 限定或复杂通配不猜测；不拿 Agent 所在 OS 来填空。
            states.append(None)
    return True if True in states else None if None in states else False


def _definitions(text, check_time):
    """提取简单函数体/宏供空实现比对；不是完整 C 语法或调用图。"""
    commentless, code = source_views(text)
    definitions, position = [], 0
    while (match := FUNCTION.search(code, position)) is not None:
        check_time()
        if len(definitions) >= 512:
            return definitions, True
        start, depth, end = match.end(), 1, match.end()
        if match['name'] in {'if', 'for', 'while', 'switch'}:
            position = match.end()
            continue
        while end < len(code) and depth:
            depth += (code[end] == '{') - (code[end] == '}')
            end += 1
        if depth:
            break
        definitions.append({'name': match['name'], 'body': code[start:end - 1],
                            'literal_body': commentless[start:end - 1], 'start': match.start(),
                            'line': text.count('\n', 0, match.start()) + 1, 'macro': False})
        position = end
    for number, line in _lines(commentless):
        if number % 128 == 0:
            check_time()
        match = MACRO.match(line)
        if match:
            if len(definitions) >= 512:
                return definitions, True
            definitions.append({'name': match[1], 'body': source_views(match[2])[1],
                                'literal_body': match[2],
                                'line': number, 'macro': True})
    return definitions, False


def _stub(body, macro):
    """只匹配常量读数/空操作，明确设置 errno 并返回错误的代码不拦截。"""
    body = re.sub(r'\(\s*void\s*\)\s*' + IDENT + r'\s*;', '', body).strip()
    if not macro:
        if re.fullmatch(r'(?:return\s*;)?', body):
            return 'noop'
        match = re.fullmatch(r'return\s+(?:\(\s*(?:unsigned\s+|signed\s+)?' + IDENT + r'\s*\)\s*)?\(?\s*(?:0[xX][0-9A-Fa-f]+[uUlL]*|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?[uUlLfF]*)\s*\)?\s*;', body)
        return 'constant_reading' if match else None
    flat = re.sub(r'\s+', '', body)
    if re.fullmatch(r'\(*\(void\)0\)*|do\{\}while\(0\);?', flat):
        return 'noop'
    if re.fullmatch(r'\(*\+?(?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\)*', flat):
        return 'constant_reading'
    return None


def _verified_dependency(change):
    """精确识别工具复制的固定版本依赖；绝不仅凭 vendor 文件夹名放行。

    bundled_assets 会先核对 Agent 自带清单的 SHA-256。只有新建/原样保留的
    完整内容相同才免于本模块的浅层 C 扫描；任何后续修改都会重新接受检查。
    原有 SIMD 专用检查仍验证文件完整性、依赖、对齐和安装关系。
    """
    from src.domains.portability.simde_repair import bundled_assets
    files, _ = bundled_assets()
    basename = Path(change.path).name
    return any(Path(name).name == basename and change.after == expected
               and change.before in {None,expected} for name,expected in files.items())


def review_migration_changes(changes, target_arch=None, check_time=lambda: None, extra_defines=None):
    """返回确定性问题及检查范围；未覆盖项不假装通过，也不无限要求模型重试。"""
    arch = normalize_architecture(target_arch)
    target = DEBIAN_NAMES.get(arch) if arch != 'arm' else None
    # armel/armhf 是不同 Debian ABI，不能凭 'arm' 合并后猜测。
    if target_arch in {'armel', 'armhf'}:
        target = target_arch
    elif target_arch == 'arm':
        target = None
    issues, skipped, old_defs, new_defs, checked, dependencies, io_changes = [], [], [], [], [], [], []
    used = 0
    def issue(code, path, reason, **extra):
        issues.append({'code': code, 'path': path, 'reason': reason, **extra})
    for change in changes:
        check_time()
        old, new, path = change.before or '', change.after, change.path
        if re.search(r'(?:^|/)debian/control(?:\.in)?$', path):
            before, after = _control_packages(old), _control_packages(new)
            for package, field in before.items():
                if _includes_target(field, target) is not True:
                    continue
                if package not in after or _includes_target(after[package], target) is False:
                    issue('target-architecture-excluded', path,
                          'Keep the target binary package; implement its backend instead of excluding the Case target.', package=package)
                elif field != 'all' and after[package] == 'all':
                    issue('target-binary-made-independent', path,
                          'Do not turn an architecture-dependent binary into Architecture: all to avoid its target build.', package=package)
                elif field != after[package] and _includes_target(after[package], target) is None:
                    skipped.append({'path': path, 'reason': 'package_architecture_pattern_not_interpreted'})
            if target is None and old != new:
                skipped.append({'path': path, 'reason': 'target_architecture_not_known'})
            checked.append(path)
        if Path(path).suffix.lower() not in {'.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh'}:
            continue
        if _verified_dependency(change):
            dependencies.append(path)
            continue
        if max(len(old), len(new)) > 512_000 or used + len(old) + len(new) > 8_000_000:
            skipped.append({'path': path, 'reason': 'lexical_review_byte_limit'})
            continue
        used += len(old) + len(new)
        checked.append(path)
        io_changes.append(change)
        old_errors, old_unknown = _active_errors(old, arch, check_time)
        new_errors, new_unknown = _active_errors(new, arch, check_time)
        previous = Counter(message for _, message in old_errors)
        for number, message in new_errors:
            if previous[message]:
                previous[message] -= 1
            else:
                issue('target-rejected-by-preprocessor', path,
                      'The added #error is active under the supported target condition; provide a real implementation instead.', line=number)
        old_unknown_count = Counter(message for _, message in old_unknown)
        for number, message in new_unknown:
            if old_unknown_count[message]:
                old_unknown_count[message] -= 1
            else:
                skipped.append({'path': path, 'line': number, 'reason': 'preprocessor_error_condition_not_interpreted'})
        before_defs, old_truncated = _definitions(old, check_time)
        after_defs, new_truncated = _definitions(new, check_time)
        if old_truncated or new_truncated:
            skipped.append({'path': path, 'reason': 'lexical_definition_limit'})
        for definition in before_defs:
            old_defs.append({**definition, 'path': path})
        for definition in after_defs:
            new_defs.append({**definition, 'path': path})
    # 从真实旧硬件操作和通用端口函数起步，有限跟踪宏/函数别名，跨本轮修改文件。
    sensitive = {'inb', 'inw', 'inl', 'outb', 'outw', 'outl', 'insb', 'insw', 'insl', 'outsb', 'outsw', 'outsl'}
    sensitive.update(d['name'] for d in old_defs if PORT_IO_CALL.search(d['body']) or
                     (DIRECT_HW.search(d['body']) and PORT_MNEMONIC.search(d['literal_body'])))
    for _ in range(8):
        check_time()
        before = len(sensitive)
        for definition in old_defs:
            if any(m[1] in sensitive for m in CALL.finditer(definition['body'])):
                sensitive.add(definition['name'])
        for definition in new_defs:
            if definition['name'] in sensitive:
                sensitive.update(m[1] for m in CALL.finditer(definition['body']) if m[1] not in {'if', 'while', 'for', 'switch'})
        if len(sensitive) > 1024:
            skipped.append({'reason': 'hardware_alias_count_limit'})
            break
        if len(sensitive) == before:
            break
    else:
        skipped.append({'reason': 'hardware_alias_depth_limit'})
    previous = Counter((d['path'], d['name'], _stub(d['body'], d['macro'])) for d in old_defs)
    for definition in new_defs:
        kind = _stub(definition['body'], definition['macro'])
        if not kind or definition['name'] not in sensitive:
            continue
        key = definition['path'], definition['name'], kind
        if previous[key]:
            previous[key] -= 1
            continue
        issue('hardware-access-stub', definition['path'],
              'A hardware interface became a constant/no-op. Implement a real OS backend and select it; do not fabricate data or discard writes.',
              line=definition['line'], symbol=definition['name'], stub_kind=kind)
    # 只把已证明会返回错误的硬件 I/O 调用的裸丢弃视为错误。未知条件、
    # 复杂返回类型和宏不猜测；底层 helper 新增后也会重新审查累计调用方。
    from src.domains.hardware.io_results import review_hardware_io_results
    io_review = review_hardware_io_results(io_changes, arch, sensitive, check_time,
                                          target_line_activity, extra_defines)
    issues.extend(io_review['issues'])
    skipped.extend(io_review['unavailable'])
    return {'scope': 'migration_edit_policy', 'status': 'source_error' if issues else 'unavailable' if skipped else 'observed',
            'issues': issues[:24], 'issue_count': len(issues), 'checked': sorted(set(checked)), 'skipped': skipped,
            'reported_target_arch': target_arch, 'debian_target_arch': target,
            'verified_bundled_dependencies': dependencies,
            'io_result_review': io_review['scope'],
            'target_build': 'not_run', 'hardware_tests': 'not_run',
            'note': 'Bounded literal package fields, target #error, hardware stubs and proven discarded I/O status returns; unknown conditions are not failures. Not a compiler, complete C data-flow analysis, portability proof or hardware test.'}
