"""Bounded Rust cfg/module consistency, without Rust execution or crate parsing.

Only explicit top-level modules and self:: re-exports are checked. Features,
custom cfg, cfg_attr, proc macros and unsupported syntax remain unknown. A clean
report says nothing about exports inside a module, ABI, assembly, or compilation.
"""
from __future__ import annotations

from pathlib import Path
import re

from src.build.module_build import safe_path
from src.domains.portability.architecture import normalize_architecture

TOKEN = re.compile(r'\s*("[^"\\]*"|[A-Za-z_]\w*|[(),=])')


def cfg_value(expression, arch, os_name):
    """Three-valued evaluation of a small documented cfg predicate subset."""
    tokens, pos = [], 0
    while pos < len(expression.rstrip()):
        match = TOKEN.match(expression, pos)
        if not match:
            return None
        tokens.append(match[1]); pos = match.end()
    if len(tokens) > 128:
        return None
    cursor = 0

    def parse(depth=0):
        nonlocal cursor
        if depth > 12 or cursor >= len(tokens):
            raise ValueError('cfg_syntax')
        key = tokens[cursor]; cursor += 1
        if cursor < len(tokens) and tokens[cursor] == '=':
            cursor += 1
            if cursor >= len(tokens) or not tokens[cursor].startswith('"'):
                raise ValueError('cfg_value')
            value = tokens[cursor][1:-1]; cursor += 1
            known = {'target_arch': arch, 'target_os': os_name}.get(key)
            return known == value if known else None
        if cursor < len(tokens) and tokens[cursor] == '(':
            cursor += 1
            values = []
            while cursor < len(tokens) and tokens[cursor] != ')':
                values.append(parse(depth+1))
                if cursor < len(tokens) and tokens[cursor] == ',':
                    cursor += 1
                elif cursor >= len(tokens) or tokens[cursor] != ')':
                    raise ValueError('cfg_separator')
            if cursor >= len(tokens):
                raise ValueError('cfg_unclosed')
            cursor += 1
            if key == 'all':
                return False if False in values else None if None in values else True
            if key == 'any':
                return True if True in values else None if None in values else False
            if key == 'not' and len(values) == 1:
                return None if values[0] is None else not values[0]
            return None
        unix = {'linux', 'android', 'macos', 'ios', 'freebsd', 'openbsd', 'netbsd', 'dragonfly', 'solaris', 'illumos'}
        if key in {'unix', 'windows'} and os_name in unix | {'windows'}:
            return (os_name in unix) if key == 'unix' else os_name == 'windows'
        return None

    try:
        result = parse()
        return result if cursor == len(tokens) else None
    except ValueError:
        return None


def views(text):
    """Mask strings, raw strings and nested comments while keeping positions."""
    commentless, code = list(text), list(text)
    pos = 0
    def blank(buffer, start, end):
        for index in range(start, end):
            if buffer[index] != '\n': buffer[index] = ' '
    while pos < len(text):
        if text.startswith('//', pos):
            end = text.find('\n', pos)
            end = len(text) if end < 0 else end
            blank(commentless, pos, end); blank(code, pos, end); pos = end
        elif text.startswith('/*', pos):
            start, depth = pos, 1; pos += 2
            while pos < len(text) and depth:
                if text.startswith('/*', pos): depth += 1; pos += 2
                elif text.startswith('*/', pos): depth -= 1; pos += 2
                else: pos += 1
            if depth: raise ValueError('unclosed_comment')
            blank(commentless, start, pos); blank(code, start, pos)
        else:
            raw = re.match(r'(?:br|r)(#{0,16})"', text[pos:pos+20])
            if raw:
                end = text.find('"'+raw[1], pos+raw.end())
                if end < 0: raise ValueError('unclosed_raw_string')
                end += 1+len(raw[1]); blank(code, pos, end); pos = end
            elif text[pos] == '"':
                start = pos; pos += 1
                while pos < len(text) and text[pos] != '"':
                    pos += 2 if text[pos] == '\\' else 1
                if pos >= len(text): raise ValueError('unclosed_string')
                pos += 1; blank(code, start, pos)
            else:
                char = re.match(r"'(?:\\[^\n]|[^'\\\n])'", text[pos:pos+12])
                if char:
                    blank(code, pos, pos+char.end()); pos += char.end()
                else: pos += 1
    return ''.join(commentless), ''.join(code)


def ungated_qualified_uses(plain, code, name):
    """Qualified uses in an otherwise unconditional item suffix.

    Module declarations can carry cfg, but this deliberately declines a suffix
    with any further cfg/macro definition/name shadowing. It handles ordinary
    methods as well as top-level functions without assuming arbitrary cfg.
    """
    declarations = list(re.finditer(r'\bmod\s+'+re.escape(name)+r'\s*;', code))
    if not declarations:
        return []
    start = declarations[-1].end()
    tail = code[start:]
    conditional = re.search(r'#\s*!?\s*\[\s*cfg|\bmacro_rules\s*!', tail)
    if conditional:
        tail = tail[:conditional.start()]
    if (re.search(r'\b(?:as|mod|struct|enum|type)\s+'+re.escape(name)+r'\b', tail)
            or re.search(r'\buse\b[^;]*\b'+re.escape(name)+r'\b', tail)):
        return []
    return [code.count('\n', 0, start+m.start())+1
            for m in re.finditer(r'(?<![:\w])'+re.escape(name)+r'\s*::\s*\w+', tail)][:8]


def inspect_rust_modules(root: Path, read, path: str, target_arch, target_os='') -> dict:
    result = {'scope': 'rust_target_modules', 'path': path, 'status': 'supported',
              'target_arch': normalize_architecture(target_arch), 'target_os': target_os,
              'items': [], 'issues': [], 'unknown': [], 'target_build': 'not_run',
              'limitations': 'Top-level explicit modules/self imports only; no macro expansion, child exports, ABI or full crate check.'}
    try:
        safe_path(root, path)
        text = read(path)
        if not path.endswith('.rs') or len(text) > 128000:
            raise ValueError('unsupported_file_or_size')
        plain, code = views(text)
        depth, depths = 0, []
        for char in code:
            depths.append(depth)
            depth += (char == '{') - (char == '}')
            if depth < 0: raise ValueError('unbalanced_braces')
        if depth: raise ValueError('unbalanced_braces')
        attributes, end, modules, uses = [], 0, {}, []
        macro_unknown = any(depths[m.start()] == 0 for m in re.finditer(r'\b\w+\s*!\s*[({]', code))
        if macro_unknown: result['unknown'].append('top_level_macro_expansion')
        pattern = re.compile(r'#\s*!?\s*\[|(?:pub(?:\([^)]*\))?\s+)?(?:(?P<mod>mod)\s+(?P<name>\w+)\s*[;{]|use\s+self\s*::\s*(?P<use>\w+))')
        for match in pattern.finditer(code):
            if match.start() < end or depths[match.start()] != 0: continue
            if code[end:match.start()].strip(): attributes = []
            if match[0].startswith('#'):
                cursor, brackets = match.end(), 1
                while cursor < len(code) and brackets:
                    brackets += (code[cursor] == '[') - (code[cursor] == ']'); cursor += 1
                if brackets: raise ValueError('unclosed_attribute')
                attr = plain[match.start():cursor]
                if re.match(r'#\s*!', attr) and re.search(r'\bcfg', attr):
                    raise ValueError('file_level_cfg_not_evaluated')
                attributes.append(attr); end = cursor; continue
            active, explicit = True, None
            for attr in attributes:
                body = attr[attr.index('[')+1:-1].strip()
                cfg = re.fullmatch(r'cfg\s*\((.*)\)', body, re.S)
                if cfg:
                    value = cfg_value(cfg[1], result['target_arch'], target_os)
                    active = False if active is False or value is False else None if value is None or active is None else True
                elif re.fullmatch(r'path\s*=\s*"[^"\\]+"', body):
                    explicit = re.search(r'"(.*?)"', body)[1]
                elif not re.match(r'(?:allow|warn|deny|forbid|doc|rustfmt::skip)\b', body):
                    if active is not False: active = None
            line = text.count('\n', 0, match.start())+1
            name = match['name'] or match['use']
            item = {'kind': 'module' if match['mod'] else 'self_import', 'name': name,
                    'line': line, 'active': active}
            if active is None: result['unknown'].append({'line': line, 'reason': 'unknown_attribute_or_cfg'})
            if match['mod']:
                modules.setdefault(name, []).append(item)
                if active is True and match[0].endswith(';'):
                    parent = Path(path).parent
                    base = parent if Path(path).name in {'mod.rs', 'lib.rs', 'main.rs'} else parent / Path(path).stem
                    candidates = [parent / explicit] if explicit else [base / (name+'.rs'), base / name / 'mod.rs']
                    present = [p.as_posix() for p in candidates if safe_path(root, p.as_posix()).is_file()]
                    item['selected_files'] = present
                    if not present:
                        result['issues'].append({'path': path, 'line': line, 'type': 'rust_selected_module_file_missing', 'module': name})
                    elif len(present) > 1:
                        result['issues'].append({'path': path, 'line': line, 'type': 'rust_ambiguous_module_file', 'module': name})
            else: uses.append(item)
            result['items'].append(item); attributes = []; end = match.end()
        for use in uses:
            definitions = modules.get(use['name'], [])
            # No inference for imported aliases, proc macros or absent declarations.
            if (use['active'] is True and definitions and not macro_unknown
                    and all(item['active'] is False for item in definitions)):
                result['issues'].append({'path': path, 'line': use['line'], 'type': 'rust_import_module_configured_out', 'module': use['name']})
        for name, definitions in modules.items():
            if definitions and not macro_unknown and all(item['active'] is False for item in definitions):
                refs = ungated_qualified_uses(plain, code, name)
                if refs:
                    result['issues'].append({'path': path, 'line': refs[0], 'use_lines': refs,
                        'type': 'rust_qualified_module_configured_out', 'module': name,
                        'hint': 'Unconditional qualified calls remain, but every explicit declaration of this module is disabled for the target. Connect a compatible real provider; changing only a sibling backend gate is incomplete.'})
        if result['unknown']: result['status'] = 'unavailable'
    except (ValueError, OSError, UnicodeError) as exc:
        result.update(status='unavailable', reason=str(exc)[:180], issues=[])
    return result
