"""后端替换后的有界依赖检查：寻找仍然活动的旧后端引用。

只核对本地证据明确的两类关系：被排除头文件提供的宏、被移出对象列表的
唯一全局定义。不运行预处理器、Make、配置脚本或源码；未知条件只给调查提示。
这里不是通用 C 链接器，不能把“没有查到定义”当成“定义不存在”。
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path, PurePosixPath
import re
import shlex

from src.domains.portability.architecture import normalize_architecture
from src.domains.portability.investigation import source_views
from src.build.make_configuration import ASSIGN
from src.build.make_configuration import VARIABLE
from src.build.make_configuration import logical_lines
from src.build.make_configuration import safe_path
from src.analysis.source_adapter import SourceCapabilityError
from src.analysis.source_adapter import walk_files
from src.build.autotools_selection import SLOT
from src.build.autotools_selection import _view as _autotools_view
from src.build.partial_make_objects import inspect_partial_objects
from src.domains.portability.policy import ARCH_MACROS
from src.domains.portability.policy import _definitions

IDENT = r'[A-Za-z_]\w*'
SOURCE = {'.c', '.cc', '.cpp', '.cxx'}
HEADERS = {'.h', '.hh', '.hpp'}
MAX_FILES, MAX_BYTES, MAX_FILE_BYTES = 80, 8_000_000, 512_000


def _and(a, b):
    return False if a is False or b is False else None if a is None or b is None else True


def _or(a, b):
    return True if a is True or b is True else None if a is None or b is None else False


def _not(value):
    return None if value is None else not value


def _condition(expression, macros):
    """分别保存 defined 状态和值；#define FLAG 0 不能当成未定义。"""
    tokens = re.findall(r'defined\s*(?:\(\s*' + IDENT + r'\s*\)|\s+' + IDENT + r')|&&|\|\||!|\(|\)|\b\d+\b|\b' + IDENT + r'\b', expression)
    if len(tokens) > 128 or re.sub(r'\s+', '', ''.join(tokens)) != re.sub(r'\s+', '', expression):
        return None
    position = 0

    def atom():
        nonlocal position
        if position >= len(tokens):
            raise ValueError('incomplete condition')
        token = tokens[position]
        position += 1
        if token == '!':
            return _not(atom())
        if token == '(':
            value = either()
            if position >= len(tokens) or tokens[position] != ')':
                raise ValueError('unbalanced condition')
            position += 1
            return value
        if token.startswith('defined'):
            return macros.get(re.findall(IDENT, token)[-1], (None, None))[0]
        return bool(int(token)) if token.isdigit() else macros.get(token, (None, None))[1]

    def both():
        nonlocal position
        value = atom()
        while position < len(tokens) and tokens[position] == '&&':
            position += 1
            value = _and(value, atom())
        return value

    def either():
        nonlocal position
        value = both()
        while position < len(tokens) and tokens[position] == '||':
            position += 1
            value = _or(value, both())
        return value

    try:
        value = either()
        return value if position == len(tokens) else None
    except (ValueError, RecursionError):
        return None


def _make_view(text):
    """解释字面赋值与可证明的简单条件；未知分支只污染涉及的变量。

    条件值来自此位置之前的赋值，不执行 shell、Make 函数，也不读取宿主机。
    配置占位符必须先有独立的 Autotools 来源证明，否则条件保持未知。
    """
    if len(text) > 512_000 or len(text.splitlines()) > 5000:
        return {}, [1]
    raw, tainted, dynamic, immediate, unknown_include = {}, set(), [], set(), False
    conditions = []

    def expand_existing(value, stack=()):
        failed = False

        def replace(match):
            nonlocal failed
            name = match[1] or match[2]
            if name not in raw or name in tainted or name in stack or len(stack) >= 16:
                failed = True
                return ''
            result = expand_existing(raw[name], stack + (name,))
            failed |= result is None
            return result or ''

        result = VARIABLE.sub(replace, value)
        return None if failed or '$' in result or '@' in result or len(result) > 32_000 else result

    def condition(line):
        match = re.fullmatch(r'(ifeq|ifneq)\s*\(([^,]*),([^,]*)\)', line)
        if match:
            left, right = expand_existing(match[2]), expand_existing(match[3])
            value = None if left is None or right is None else left.strip() == right.strip()
            return _not(value) if match[1] == 'ifneq' else value
        match = re.fullmatch(r'(ifdef|ifndef)\s+(' + IDENT + r')', line)
        if match:
            value = expand_existing('$(' + match[2] + ')')
            value = None if value is None else bool(value.strip())
            return _not(value) if match[1] == 'ifndef' else value
        return None

    for number, recipe, line in logical_lines(text):
        if line is None or recipe:
            continue
        line = re.split(r'(?<!\\)#', line, maxsplit=1)[0].strip()
        if re.match(r'^(?:ifeq|ifneq|ifdef|ifndef)\b', line):
            if len(conditions) >= 64:
                return {}, [number]
            value = condition(line)
            conditions.append({'current': value, 'else': False})
            if value is None:
                dynamic.append(number)
            continue
        if re.match(r'^else\b', line):
            if conditions:
                frame = conditions[-1]
                frame['current'] = None if frame['else'] or line != 'else' else _not(frame['current'])
                frame['else'] = True
            else:
                unknown_include = True
            continue
        if re.match(r'^endif\b', line):
            if conditions:
                conditions.pop()
            else:
                unknown_include = True
            continue
        active = True
        for frame in conditions:
            active = _and(active, frame['current'])
        if active is False:
            continue
        if re.match(r'^(?:-?include|sinclude)\s', line):
            unknown_include = True
            continue
        match = ASSIGN.fullmatch(line)
        if not match:
            continue
        name, operator, value = match.groups()
        if active is None:
            tainted.add(name)
            continue
        if operator == '?=' and (name in raw or name in tainted):
            continue
        if operator == ':=' or operator == '+=' and name in immediate:
            expanded = expand_existing(value)
            if expanded is None:
                tainted.add(name)
                continue
            value = expanded
            immediate.add(name)
        elif operator != '+=':
            immediate.discard(name)
        if operator != '+=':
            tainted.discard(name)
        raw[name] = raw.get(name, '') + ' ' + value if operator == '+=' else value
    if unknown_include or conditions:
        tainted.update(raw)
    cache = {}

    def expand(name, stack=()):
        if name in cache:
            return cache[name]
        if name in tainted or name in stack or len(stack) >= 16 or name not in raw:
            return None
        value, unknown = raw[name], False

        def replace(match):
            nonlocal unknown
            result = expand(match[1] or match[2], stack + (name,))
            unknown |= result is None
            return result or ''

        value = VARIABLE.sub(replace, value)
        if unknown or '$' in value or '@' in value or len(value) > 32_000:
            return None
        cache[name] = value
        return value

    return {name: expand(name) for name in raw}, dynamic


def _autotools_template_view(config, template, arch, target_os, check_time):
    """复用 shell 字面视图；只扩展 canonical host 的保守 triplet 子集。

    平台元数据只证明 OS 家族，没有 vendor/libc 详情。因此只有 vendor 为 *、
    OS 覆盖整个已知家族的模式可确定；具体 ABI/vendor 模式不能猜测。
    """
    if max(len(config), len(template)) > 128_000 or max(len(config.splitlines()), len(template.splitlines())) > 5000:
        return None
    if not target_os or not re.search(r'(?m)^[ \t]*AC_CANONICAL_HOST[ \t]*(?:\([ \t]*\))?[ \t]*$', config):
        return None
    cpus = {'x86_64': ('x86_64',), 'aarch64': ('aarch64',),
            'x86': ('i386', 'i486', 'i586', 'i686'), 'riscv64': ('riscv64',),
            'riscv32': ('riscv32',), 's390x': ('s390x',),
            'ppc64le': ('powerpc64le',), 'ppc64': ('powerpc64',),
            'loongarch64': ('loongarch64',)}.get(arch)
    if not cpus or target_os not in {'linux', 'freebsd', 'openbsd', 'netbsd', 'darwin', 'solaris'}:
        return None
    output, host_case, depth, canonical = [], False, 0, False
    for raw in config.splitlines():
        check_time()
        clean = raw.strip()
        if re.fullmatch(r'AC_CANONICAL_HOST(?:\(\s*\))?', clean):
            canonical = True
        if re.fullmatch(r'case\s+["\']?\$\{?host\}?["\']?\s+in', clean):
            if not canonical:
                return None
            raw, host_case, depth = 'case "$host_cpu:$host_os" in', True, 1
        elif host_case:
            if clean.startswith('case '):
                depth += 1
            elif clean == 'esac':
                depth -= 1
                if not depth:
                    host_case = False
            elif depth == 1 and clean.endswith(')') and not clean.startswith(('AC_', 'AS_', 'm4_')):
                translated = []
                for pattern in clean[:-1].split('|'):
                    pattern = pattern.strip().strip('"\'')
                    if pattern == '*':
                        translated.append('*')
                        continue
                    match = re.fullmatch(r'([A-Za-z0-9_*?]+)-\*-([A-Za-z0-9_*?\-]+)', pattern)
                    if not match:
                        return None
                    os_pattern = match[2]
                    if os_pattern == 'linux-*':
                        os_pattern = 'linux'
                    elif not re.fullmatch(r'(?:linux|freebsd|openbsd|netbsd|darwin|solaris)\*', os_pattern):
                        return None
                    translated.append(match[1] + ':' + os_pattern)
                raw = ' | '.join(translated) + ')'
        output.append(raw)
    make = '\n'.join(line.split('#', 1)[0] for line in template.splitlines())
    slots = set(SLOT.findall(make))
    if len(slots) > 80:
        return None
    alternatives = [_autotools_view('\n'.join(output), slots, target_os, cpu, check_time) for cpu in cpus]
    def fill(match):
        name = match[1]
        observed = [values.get(name) if name in substitutes else None for values, substitutes, _ in alternatives]
        value = observed[0]
        return value if value is not None and all(other == value for other in observed) else match[0]
    return SLOT.sub(fill, template)


def _autoreconf_entry_proven(packaging):
    """只接受明确的 Debian 通用 dh 入口；注释、关闭参数或 override 不作证明。"""
    clean = '\n'.join(re.split(r'(?<!\\)#', line, maxsplit=1)[0] for line in packaging.splitlines())
    if re.search(r'(?m)^[ \t]*override_dh_autoreconf(?:[ \t]*:|[ \t]+)', clean):
        return False
    if re.search(r'--without(?:=|[ \t]+)[^\n]*\bautoreconf\b', clean):
        return False
    target, conditional, proven = '', 0, False
    for _, recipe, line in logical_lines(clean):
        if line is None:
            return False
        body = line.strip()
        if not recipe:
            if re.match(r'(?:ifeq|ifneq|ifdef|ifndef)\b', body):
                conditional += 1
            elif body == 'endif':
                conditional = max(0, conditional - 1)
            elif ':' in body and not ASSIGN.fullmatch(body):
                target = body.split(':', 1)[0].strip()
            continue
        if target != '%' or conditional:
            continue
        command = body.lstrip('@+-').strip()
        if re.search(r'[;&|`<>]|\$\(', command):
            continue
        try:
            words = shlex.split(command)
        except ValueError:
            continue
        if len(words) < 2 or words[:2] != ['dh', '$@']:
            continue
        # 其余变量可能注入 --without 或改变序列，不能把未知展开当作证明。
        if any('$' in word for word in words[2:]):
            continue
        for position, word in enumerate(words[2:], 2):
            value = words[position + 1] if word == '--with' and position + 1 < len(words) else word[7:] if word.startswith('--with=') else ''
            if 'autoreconf' in value.split(','):
                proven = True
    return proven


def literal_target_defines(text):
    """只返回未被条件重写、没有配置占位符的字面 -D/-U。"""
    values, _ = _make_view(text)
    result = {}
    for name in ('DEFS', 'CPPFLAGS', 'CFLAGS', 'AM_CPPFLAGS'):
        value = values.get(name)
        if value is None:
            continue
        for match in re.finditer(r'(?:^|\s)-([DU])(' + IDENT + r')(?:=([^\s]+))?(?=\s|$)', value):
            operation, symbol, literal = match.groups()
            if operation == 'U':
                result[symbol] = False
            elif literal in {None, '1'}:
                result[symbol] = True
            elif literal == '0':
                result[symbol] = 0
            # 复杂 -DNAME=expression 不能只依据文本存在就当作值为真。
    return result


def _local_include(root, source, name):
    """只解析仓库内部字面包含，不跟随链接，不猜测系统搜索路径。"""
    if not name or '\\' in name or PurePosixPath(name).is_absolute():
        return None
    parts = list(PurePosixPath(source).parent.parts)
    for part in PurePosixPath(name).parts:
        if part == '..':
            if not parts:
                return None
            parts.pop()
        elif part != '.':
            parts.append(part)
    try:
        return safe_path(root, '/'.join(parts))
    except ValueError:
        return None


class _Preprocessor:
    """每个翻译单元独立的顺序视图；本地宏只影响其实际包含之后的代码。"""
    def __init__(self, root, load, arch, defines, check_time, include_cache=None):
        self.root, self.load, self.check_time = root, load, check_time
        self.include_cache = {} if include_cache is None else include_cache
        self.macros = {name: (name in ARCH_MACROS.get(arch, set()), name in ARCH_MACROS.get(arch, set()))
                       for group in ARCH_MACROS.values() for name in group} if arch in ARCH_MACROS else {}
        for name, value in defines.items():
            if value is False:
                self.macros[name] = (False, False)
            elif value is None:
                self.macros[name] = (None, None)
            else:
                self.macros[name] = (True, bool(value))
        self.includes, self.references, self.unknown_references, self.definitions, self.files = [], [], [], {}, set()
        self.uncertain_include = False

    def visit(self, path, inherited=True, stack=()):
        self.check_time()
        if len(stack) >= 12 or path in stack or len(self.files) >= MAX_FILES:
            return
        text = self.load(path)
        if text is None:
            return
        self.files.add(path)
        commentless, code = source_views(text)
        code_lines = code.splitlines()
        # 条件结构本身不完整时，不从猜测的后续活动状态得出硬错误。额外的
        # 限深也避免恶意文本制造二次方级条件栈扫描。
        validation_stack, valid = [], True
        for line in commentless.splitlines():
            directive = re.match(r'\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b', line)
            if not directive:
                continue
            kind = directive[1]
            if kind in {'if', 'ifdef', 'ifndef'}:
                validation_stack.append(False)
                if len(validation_stack) > 64:
                    self.uncertain_include = True
                    return
            elif kind == 'endif':
                if validation_stack:
                    validation_stack.pop()
                else:
                    valid = False
            elif not validation_stack or validation_stack[-1]:
                valid = False
            elif kind == 'else':
                validation_stack[-1] = True
        if validation_stack or not valid:
            inherited = _and(inherited, None)
            self.uncertain_include = True
        significant = [line.strip() for line in commentless.splitlines() if line.strip()]
        # 仅首次遇到标准 include guard 时可知其尚未定义；普通外部宏保持未知。
        if len(significant) >= 2:
            guard = re.fullmatch(r'#\s*ifndef\s+(' + IDENT + r')', significant[0])
            if not guard:
                guard = re.fullmatch(r'#\s*if\s+!\s*defined\s*\(\s*(' + IDENT + r')\s*\)', significant[0])
            if guard and re.match(r'#\s*define\s+' + re.escape(guard[1]) + r'\b', significant[1]):
                self.macros.setdefault(guard[1], (False, False))
        conditions = []
        for number, _, line in logical_lines(commentless):
            self.check_time()
            if line is None:
                continue
            active = inherited
            for frame in conditions:
                active = _and(active, frame['current'])
            directive = re.match(r'\s*#\s*(if|ifdef|ifndef|elif|else|endif|define|undef|include)\b(.*)', line)
            if not directive:
                if active is not False and number <= len(code_lines):
                    for token in re.finditer(r'\b' + IDENT + r'\b', code_lines[number - 1]):
                        name = token[0]
                        destination = self.references if active is True else self.unknown_references
                        destination.append((path, number, name, self.macros.get(name, (False, False))[0]))
                continue
            kind, body = directive[1], directive[2].strip()
            if kind in {'if', 'ifdef', 'ifndef'}:
                value = _condition(body, self.macros) if kind == 'if' else self.macros.get(body, (None, None))[0]
                value = _not(value) if kind == 'ifndef' else value
                conditions.append({'taken': value, 'current': value})
            elif kind in {'elif', 'else'} and conditions:
                frame = conditions[-1]
                value = _condition(body, self.macros) if kind == 'elif' else True
                frame['current'] = _and(_not(frame['taken']), value)
                frame['taken'] = _or(frame['taken'], value)
            elif kind == 'endif' and conditions:
                conditions.pop()
            elif kind in {'define', 'undef'}:
                match = re.match(r'(' + IDENT + r')(.*)', body)
                if not match or active is False:
                    continue
                name, value = match.groups()
                if active is None:
                    self.macros[name] = (None, None)
                elif kind == 'undef':
                    self.macros[name] = (False, False)
                else:
                    literal = value.strip()
                    self.macros[name] = (True, _condition(literal, self.macros) if literal else True)
                    self.definitions.setdefault(name, set()).add(path)
            elif kind == 'include':
                match = re.fullmatch(r'"([^"\n]+)"', body)
                if not match:
                    # 系统头不是本地闭包的一部分；不假装能解析其中的宏定义。
                    continue
                include_key = path, match[1]
                if include_key not in self.include_cache:
                    self.include_cache[include_key] = _local_include(self.root, path, match[1])
                target = self.include_cache[include_key]
                if target is None:
                    continue
                self.includes.append((path, target, active, number))
                if active is not False:
                    self.uncertain_include |= active is None
                    self.visit(target, active, stack + (path,))


def _global_definitions(text, check_time):
    """只收集简单全局函数/变量定义；排除 static、extern 与函数内局部变量。"""
    _, code = source_views(text)
    definitions, truncated = _definitions(text, check_time)
    result = defaultdict(set)
    for item in definitions:
        if item['macro'] or item['name'] in {'main', 'wmain'}:
            continue
        prefix = re.split(r'[;{}#]', code[max(0, item['start'] - 200):item['start']])[-1]
        if not re.search(r'\bstatic\b', prefix):
            result[item['name']].add(item['line'])
    # 覆盖多行全局变量、结构体实例和数组定义。初始化器内的 &provider
    # 由翻译单元引用视图继续追踪；不能只检查函数调用表达式。
    plain = re.sub(r'(?m)^[ \t]*#.*$', lambda match: ' ' * len(match[0]), code)
    depths, depth = [0], 0
    for offset, character in enumerate(plain):
        if offset % 4096 == 0:
            check_time()
        depth = max(0, depth + (character == '{') - (character == '}'))
        depths.append(depth)
    variable = re.compile(r'(?m)^[ \t]*(?P<type>(?:' + IDENT + r'[ \t*]+){1,6})'
                          r'(?P<name>' + IDENT + r')\s*(?:\[[^\]\n]*\]\s*)*(?:=|;)')
    for match in variable.finditer(plain):
        check_time()
        if depths[match.start()] or re.search(r'\b(?:static|extern|typedef|return)\b', match['type']):
            continue
        result[match['name']].add(plain.count('\n', 0, match.start('name')) + 1)
    return result, truncated


def _declared_identifier(text, symbol):
    """发现合法同名声明即保守退出；不把“原来是宏”当成“现在也必须是宏”。"""
    _, code = source_views(text)
    escaped = re.escape(symbol)
    if re.search(r'\benum\b[^;{}]*\{[^}]{0,4096}\b' + escaped + r'\b\s*(?:=|,|})', code):
        return True
    if re.search(r'\btypedef\b[^;{}]{0,1024}\b' + escaped + r'\b[^;{}]*;', code):
        return True
    binding = re.compile(r'(?:^|[;{}(,])\s*(?P<type>(?:' + IDENT + r'[\s*]+){1,6})' + escaped + r'\s*(?:=|;|,|\)|\[|\()', re.M)
    return any(not re.search(r'\b(?:return|case|goto|throw)\b', match['type']) for match in binding.finditer(code))


def analyze_backend_dependencies(root, read, target_arch, *, modified_paths, before,
                                 extra_defines=None, target_os='', check_time=lambda: None):
    """核对累计修改，最多 80 个源码/头文件和 8 MB；不把未知结果称为通过。

    before 是首次写入前快照，bytes 表示原始文本，None 表示新增文件。缺少快照
    时不猜测原文。动态对象分支只提供 review_hints，确定的问题进入 issues。
    """
    root = Path(root).resolve()
    cache, sizes, limitations, issues, hints = {}, [0], [], [], []
    validated_paths, missing, view_cache, include_cache = {}, set(), {}, {}
    seen_limits, seen_issues = set(), set()
    arch = normalize_architecture(target_arch)

    def limit(reason, path=''):
        if (reason, path) not in seen_limits and len(limitations) < 24:
            seen_limits.add((reason, path))
            limitations.append({'reason': reason, **({'path': path} if path else {})})

    def load(path, original=False):
        check_time()
        try:
            # 单次检查期间仓库只读，同一路径安全验证与不存在探测只做一次；
            # 下次检查重新建缓存，不跨编辑复用。
            if path not in validated_paths:
                validated_paths[path] = safe_path(root, path)
            path = validated_paths[path]
            key = path, original
            if key in missing:
                return None
            if key in cache:
                return cache[key]
            if original and path in before:
                data = before[path]
                if data is None:
                    return None
                if not isinstance(data, bytes) or len(data) > MAX_FILE_BYTES:
                    limit('snapshot_limit', path)
                    return None
                text = data.decode('utf-8')
            else:
                candidate = root / path
                if not candidate.is_file():
                    missing.add(key)
                    return None
                if candidate.stat().st_size > MAX_FILE_BYTES:
                    limit('file_byte_limit', path)
                    return None
                text = read(path)
            byte_count = len(text.encode('utf-8'))
            if len({item[0] for item in cache}) >= MAX_FILES or byte_count > MAX_FILE_BYTES or sizes[0] + byte_count > MAX_BYTES:
                limit('dependency_scan_limit', path)
                return None
            sizes[0] += byte_count
            cache[key] = text
            return text
        except (OSError, ValueError, UnicodeError) as exc:
            limit(type(exc).__name__, str(path))
            return None

    names, inventory_complete = [], True
    try:
        for item in walk_files(root):
            check_time()
            if item.suffix.lower() in SOURCE | HEADERS:
                names.append(item.relative_to(root).as_posix())
                if len(names) >= MAX_FILES:
                    limit('source_inventory_limit')
                    inventory_complete = False
                    break
    except SourceCapabilityError:
        limit('source_inventory_incomplete')
        inventory_complete = False
    modified = sorted(set(safe_path(root, name) for name in modified_paths))
    builds = [name for name in modified if PurePosixPath(name).name.lower() in {'makefile', 'makefile.in', 'makefile.am'}]
    configured_cache = {}
    def configured_for_build(build, text, original=False):
        key = build, original
        if key in configured_cache:
            return configured_cache[key]
        configured_cache[key] = text
        if PurePosixPath(build).name.lower() != 'makefile.in' or '@' not in text:
            return text
        packaging = load('debian/rules', original)
        if not packaging or not _autoreconf_entry_proven(packaging):
            limit('autotools_regeneration_not_established', build)
            return text
        directory = PurePosixPath(build).parent
        configs = [(directory / candidate).as_posix() for candidate in ('configure.ac', 'configure.in')]
        present = [name for name in configs if load(name, original) is not None]
        if len(present) != 1:
            limit('autotools_source_not_unique', build)
            return text
        config = load(present[0], original)
        output = re.findall(r'(?m)^[ \t]*AC_(?:OUTPUT|CONFIG_FILES)\(\s*\[?([^\]\n()]*)\]?\s*\)', config)
        generated = PurePosixPath(build).with_suffix('').name
        if not any(generated in group.split() for group in output):
            limit('autotools_template_connection_not_established', build)
            return text
        interpreted = _autotools_template_view(config, text, arch, target_os, check_time)
        if interpreted is None:
            limit('autotools_target_selection_not_interpreted', present[0])
            return text
        configured_cache[key] = interpreted
        return interpreted
    # 在没有修改构建文件的情况下也读取邻近根 Makefile，用于已知 -D 宏；不据此
    # 假定其是实际构建入口。多个候选有冲突时，冲突宏保持未知。
    define_sets = []
    for name in sorted(set(builds + [p for p in ('Makefile', 'Makefile.in', 'Makefile.am') if (root / p).is_file()])):
        text = load(name)
        if text is not None:
            define_sets.append(literal_target_defines(configured_for_build(name, text)))
    defines = {}
    for values in define_sets:
        for name, value in values.items():
            defines[name] = value if name not in defines or defines[name] == value else None
    defines.update(extra_defines or {})

    def view(path, original=False):
        key = path, original
        if key not in view_cache:
            processor = _Preprocessor(root, lambda p: load(p, original), arch, defines, check_time, include_cache)
            processor.visit(path)
            view_cache[key] = processor
        return view_cache[key]

    def issue(kind, path, line, name, provider, hint):
        key = kind, path, name, provider
        if key not in seen_issues and len(issues) < 24:
            seen_issues.add(key)
            issues.append({'type': kind, 'path': path, 'line': line, 'name': name, 'symbol': name,
                           'provider': provider, 'hint': hint})

    # 只有修改过的翻译单元有明确的前后 include 差异，才检查其被排除的旧宏。
    # 宏在别的文件中碰巧同名，不会污染本翻译单元的目标条件；仅在 provider
    # 唯一性判断时保守跳过，避免把重新提供的定义误报为丢失。
    macro_providers, macros_complete = defaultdict(set), inventory_complete
    for name in names:
        if PurePosixPath(name).suffix.lower() in HEADERS:
            if name in before and before[name] is None:
                continue  # 已知新增文件在原始版本不存在，不是漏读或扫描失败。
            text = load(name, True)
            if text is not None:
                for match in re.finditer(r'(?m)^\s*#\s*define\s+(' + IDENT + r')\b', source_views(text)[0]):
                    macro_providers[match[1]].add(name)
            else:
                macros_complete = False
    for name in modified:
        if PurePosixPath(name).suffix.lower() not in SOURCE or name not in before or before[name] is None:
            continue
        old, current = view(name, True), view(name)
        old_headers = {target for _, target, active, _ in old.includes if active is True}
        live_headers = {target for _, target, active, _ in current.includes if active is not False}
        excluded = old_headers - live_headers
        for path, number, symbol, is_defined in current.references:
            providers = old.definitions.get(symbol, set()) & excluded
            if macros_complete and is_defined is False and len(providers) == 1 and len(macro_providers.get(symbol, set())) == 1:
                if any(_declared_identifier(load(unit) or '', symbol) for unit in current.files):
                    limit('replacement_identifier_requires_scope_analysis', path)
                    continue
                provider = next(iter(providers))
                issue('excluded_header_identifier', path, number, symbol, provider,
                      'An active reference remains after its original local macro header was excluded. Isolate the complete legacy implementation, or provide an evidence-based replacement.')

    # A header can remain included while its definitions disappear behind a new
    # target guard. Inspect all positively selected consumers, not only edited C.
    changed_headers = {name for name in modified if PurePosixPath(name).suffix.lower() in HEADERS
                       and name in before and before[name] is not None}
    selected_units, checked_units = set(), set()
    entries = list(builds)
    for parent in {PurePosixPath(name).parent for name in changed_headers} | {PurePosixPath('.')}:
        for candidate in ('Makefile', 'Makefile.in', 'Makefile.am'):
            entry = (parent / candidate).as_posix()
            if (root / entry).is_file() and entry not in entries:
                entries.append(entry)
                break
    for build in entries[:12] if changed_headers else []:
        text = load(build)
        if text is None:
            continue
        effective = configured_for_build(build, text)
        selection = inspect_partial_objects(effective, check_time=check_time)
        if not selection['consumer_lines']:
            if selection['known_objects']:
                limit('selected_object_consumer_not_established', build)
            continue
        if not selection['complete']:
            limit('selected_object_set_partially_known', build)
        unit_defines = {**defines, **literal_target_defines(effective)}
        for token in selection['known_objects'][:80]:
            check_time()
            base = PurePosixPath(build).parent / PurePosixPath(token).with_suffix('')
            candidates = [str(base) + suffix for suffix in sorted(SOURCE)]
            present = [path for path in candidates if load(path) is not None]
            if len(present) != 1:
                limit('selected_object_source_mapping_unknown', build)
                continue
            unit = present[0]
            selected_units.add(unit)
            current = _Preprocessor(root, lambda p: load(p), arch, unit_defines, check_time, include_cache)
            current.visit(unit)
            if not changed_headers & current.files:
                continue
            old = _Preprocessor(root, lambda p: load(p, True), arch, unit_defines, check_time, include_cache)
            old.visit(unit)
            checked_units.add(unit)
            for path, number, symbol, is_defined in current.references:
                providers = old.definitions.get(symbol, set()) & changed_headers
                if not macros_complete or is_defined is not False or len(providers) != 1 or len(macro_providers.get(symbol, set())) != 1:
                    continue
                provider = next(iter(providers))
                if any(_declared_identifier(load(source) or '', symbol) for source in current.files):
                    limit('replacement_identifier_requires_scope_analysis', path)
                    continue
                key = 'selected_header_definition_lost', path, symbol, provider
                if key in seen_issues or len(issues) >= 24:
                    continue
                seen_issues.add(key)
                queue, visited, chain = [(unit, [unit])], set(), []
                while queue:
                    node, route = queue.pop(0)
                    if node == provider:
                        chain = route
                        break
                    if node in visited:
                        continue
                    visited.add(node)
                    queue.extend((target, [*route, target]) for source, target, active, _ in current.includes
                                 if source == node and active is True and target not in visited)
                issues.append({'type': key[0], 'path': path, 'line': number, 'name': symbol, 'symbol': symbol,
                    'provider': provider, 'selected_source': unit, 'build_entry': build,
                    'include_chain': chain,
                    'hint': 'A positively selected translation unit still uses a macro whose original header definition is no longer active for the target. Select the target backend and isolate the complete legacy path, or supply an evidence-backed replacement; a runtime early return is not preprocessing isolation.'})

    # 对象删除必须建立在可完整解释的旧/新字面对象列表上。uname、Make 函数和
    # 配置占位符不按宿主机求值；保留调查提示，让模型追查目标选择的一致性。
    for build in builds:
        if build not in before or before[build] is None:
            continue
        old_text, new_text = load(build, True), load(build)
        if old_text is None or new_text is None:
            continue
        # 从配置源到模板的连接必须有打包入口的重新生成证据；否则修改过的
        # configure.in 可能不会生效，不能凭模型登记内容决定真实对象分支。
        def configured_template(text, original):
            return configured_for_build(build, text, original)

        old_values, _ = _make_view(configured_template(old_text, True))
        new_values, dynamic = _make_view(configured_template(new_text, False))
        old_objects, new_objects = old_values.get('OBJS'), new_values.get('OBJS')
        if old_objects is None or new_objects is None or not all(re.fullmatch(r'[A-Za-z0-9_./+\-\s]*', value) for value in (old_objects, new_objects)):
            limit('object_selection_not_interpreted', build)
            if dynamic:
                hints.append({'type': 'conditional_backend_objects_need_review', 'path': build, 'line': dynamic[0],
                              'hint': 'Check retained legacy translation units and providers in every selected backend branch; host uname is not proof of the package target.'})
            continue

        def sources(objects):
            result = set()
            for token in objects.split():
                if not token.endswith('.o'):
                    return None
                base = PurePosixPath(build).parent / PurePosixPath(token).with_suffix('')
                candidates = [str(base) + suffix for suffix in sorted(SOURCE)]
                present = [path for path in candidates if load(path) is not None]
                if len(present) != 1:
                    return None
                result.add(present[0])
            return result

        original_sources, selected = sources(old_objects), sources(new_objects)
        if original_sources is None or selected is None:
            limit('object_source_mapping_not_unique', build)
            continue
        removed = original_sources - selected
        if not removed:
            continue
        retained_views = {path: view(path) for path in selected}
        closure = set().union(*(item.files for item in retained_views.values()))
        # 新后端可以合法地重新提供同名公共接口。先核对当前实际包含闭包中的
        # 活动定义，再判断旧 provider 的移除；不能只看原始文件中的定义图。
        replacement_symbols, possible_replacements = set(), set()
        active_current = {(path, line, name) for item in retained_views.values()
                          for path, line, name, _ in item.references}
        unknown_current = {(path, line, name) for item in retained_views.values()
                           for path, line, name, _ in item.unknown_references}
        for path in closure:
            text = load(path)
            if text is None:
                continue
            symbols, _ = _global_definitions(text, check_time)
            for symbol, lines in symbols.items():
                if any((path, line, symbol) in active_current for line in lines):
                    replacement_symbols.add(symbol)
                elif any((path, line, symbol) in unknown_current for line in lines):
                    possible_replacements.add(symbol)
        providers, providers_complete = defaultdict(set), inventory_complete
        for path in names:
            if PurePosixPath(path).suffix.lower() in SOURCE:
                if path in before and before[path] is None:
                    continue
                text = load(path, True)
                if text is not None:
                    symbols, truncated = _global_definitions(text, check_time)
                    if truncated:
                        limit('definition_limit', path)
                        providers_complete = False
                    old_active = {(p, line, name) for p, line, name, _ in view(path, True).references}
                    for symbol, lines in symbols.items():
                        if any((path, line, symbol) in old_active for line in lines):
                            providers[symbol].add(path)
                else:
                    providers_complete = False
        # 声明也可能来自本地头文件，数组初始化器中的 &provider 同样会
        # 创建链接依赖。只接受所选闭包内的活动 extern 声明，不看任意仓库同名。
        closure_code = {path: source_views(load(path) or '')[1] for path in closure}
        externs = defaultdict(set)
        for path, code in closure_code.items():
            for declaration in re.finditer(r'\bextern\b[^;{}]{0,2048};', code):
                for token in re.finditer(r'\b' + IDENT + r'\b', declaration[0]):
                    number = code.count('\n', 0, declaration.start() + token.start()) + 1
                    if (path, number, token[0]) in active_current:
                        externs[token[0]].add(path)
        closure_lines = {path: code.splitlines() for path, code in closure_code.items()}
        for unit, current in retained_views.items():
            for path, number, symbol, _ in current.references:
                code = closure_code.get(path, '')
                lines = closure_lines.get(path, [])
                candidates = providers.get(symbol, set())
                if not providers_complete or symbol in replacement_symbols or len(candidates) != 1:
                    continue
                if symbol in possible_replacements:
                    limit('replacement_provider_activity_unknown', unit)
                    continue
                provider = next(iter(candidates))
                if provider not in removed or provider in closure:
                    continue
                line = lines[number - 1] if number <= len(lines) else ''
                # 函数原型和 extern 声明本身不制造链接引用；变量必须同时有
                # 明确 extern 声明和活动用法，避免把局部同名变量当成旧依赖。
                if re.search(r'\b(?:extern|typedef)\b', line) or re.match(r'\s*(?:' + IDENT + r'[\s*]+){1,6}' + re.escape(symbol) + r'\s*\([^;{}]*\)\s*;', line):
                    continue
                call = re.search(r'\b' + re.escape(symbol) + r'\s*\(', line)
                external_variable = bool(externs.get(symbol))
                # 同名局部绑定可能遮蔽外部变量或函数指针；不做完整作用域分析时
                # 宁可保留未知，也不能据一次文本同名就宣布链接缺失。
                binding = re.compile(r'(?:^|[;{}])\s*(?P<type>(?:' + IDENT + r'[\s*]+){1,6})' + re.escape(symbol) + r'\s*(?:=|;|,|\[)', re.M)
                if any(not re.search(r'\bextern\b', match['type']) and code[:match.start()].count('{') > code[:match.start()].count('}') for match in binding.finditer(code)):
                    limit('local_binding_requires_scope_analysis', unit)
                    continue
                if call or external_variable:
                    issue('excluded_object_provider', path, number, symbol, provider,
                          'A retained translation unit still references a unique local definition whose object was removed. Review the full legacy object dependency closure.')

    return {'scope': 'bounded_local_backend_dependencies',
            'status': 'issues_present' if issues else 'requires_review' if limitations or hints else 'no_issue_detected',
            'issues': issues, 'review_hints': hints[:12], 'limitations': limitations,
            'files_read': len({key[0] for key in cache}), 'bytes_read': sizes[0],
            'selected_source_count': len(selected_units), 'selected_sources': sorted(selected_units)[:32],
            'header_consumers_checked': sorted(checked_units)[:32],
            'known_target_defines': sorted(name for name, value in defines.items() if value is not None)}
