"""File-format static checker dispatch; never compilation or repository execution."""
import ast
import json
import re
from pathlib import PurePosixPath
from src.domains.symbols.format import is_symbols_path


def _raw_pkgconfig_splits(text):
    """Recognize direct raw-Cflags whitespace splitting, including nested calls.

    This is a narrow source check, not a Meson parser or an execution claim.
    A helper returning one decoded argument per line is deliberately excluded.
    """
    for match in re.finditer(r'\brun_command\s*\(', text):
        line_start = text.rfind('\n', 0, match.start()) + 1
        if text[line_start:match.start()].lstrip().startswith('#'):
            continue
        depth, quote, escaped, end = 1, None, False, match.end()
        while end < len(text) and depth:
            char = text[end]
            if quote:
                if escaped:
                    escaped = False
                elif char == '\\':
                    escaped = True
                elif char == quote:
                    quote = None
            elif char in ('"', "'"):
                quote = char
            elif char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
            end += 1
        if depth:
            continue
        args = text[match.end():end - 1]
        if '--cflags' not in args or not re.search(r'pkg-?config|pkgconf', args):
            continue
        if re.match(r'''\s*\.stdout\s*\(\s*\)\s*(?:\.strip\s*\(\s*\)\s*)?\.split\s*\(\s*(?:['"] ['"]\s*)?\)''', text[end:]):
            yield text.count('\n', 0, match.start()) + 1


def check_artifact(relative, read):
    suffix = PurePosixPath(relative).suffix.lower()
    symbols = is_symbols_path(relative)
    meson = PurePosixPath(relative).name == 'meson.build'
    result = {'handled': suffix in {'.py', '.json', '.rs'} or symbols or relative == 'debian/rules' or meson,
              'checked': [], 'issues': [], 'scopes': [], 'incomplete': False}
    if not result['handled']:
        return result
    try:
        text = read(relative)
        if suffix == '.rs':
            from src.analysis.rust_lexical import inspect_rust_lexical
            report = inspect_rust_lexical(relative, text)
            result['issues'].extend(report['issues'])
            result['scopes'].append({k:v for k,v in report.items() if k != 'issues'})
            result['incomplete'] = True
        elif meson:
            for number, line in enumerate(text.splitlines(), 1):
                if not line.lstrip().startswith('#') and re.search(r'\.get_compile_args\s*\(', line):
                    result['issues'].append({'path':relative, 'type':'meson_unsupported_dependency_api',
                        'line':number, 'hint':'Meson DSL has no dependency.get_compile_args(). Use a supported pkg-config extraction/parsing path and retain required dependency components.'})
            for number in _raw_pkgconfig_splits(text):
                result['issues'].append({'path':relative, 'type':'pkgconfig_raw_whitespace_split',
                    'line':number, 'hint':'Raw pkg-config --cflags is shell-escaped, not whitespace-delimited argv. Decode with shlex or an equivalent parser before filtering. Escaped angle brackets hide CMake expression tokens from contains($<); quoted/escaped include paths must remain intact. Return decoded arguments separately and retain dependency link/include components.'})
            result['scopes'].append({'path':relative, 'scope':'known_meson_interface_contracts_only',
                'status':'source_error' if result['issues'] else 'no_known_interface_error',
                'meson_setup':'not_run', 'target_build':'not_run'})
            result['incomplete'] = True
        elif relative == 'debian/rules':
            from src.domains.symbols.lto import inspect_maint_options
            for number, line in enumerate(text.splitlines(), 1):
                binding = re.match(r'^ *export +([\w]+)\s*=\s*(?:\$\((\w+)\)|\$\{(\w+)\})(?:\s|$)', line)
                if binding and binding[1] in binding.groups()[1:]:
                    result['issues'].append({'path':relative, 'type':'recursive_export_self_reference',
                        'line':number, 'hint':'This exported recursive Make assignment expands itself when passed to a recipe. Append with += or use a simply expanded assignment that captures the prior value.'})
            report = inspect_maint_options(text)
            result['scopes'].append({'path': relative, **report, 'library_symbols': 'not_checked'})
            result['incomplete'] = report['status'] == 'unavailable'
            if report['status'] == 'passed':
                result['checked'].append(relative)
        elif symbols:
            from src.domains.symbols.format import inspect_symbols
            report = inspect_symbols(text)
            result['scopes'].append({'path': relative, 'scope': report['scope'],
                                    'status': report['status'], 'library_symbols': 'not_checked',
                                    'unsupported_line_count': len(report['unsupported_lines'])})
            result['issues'].extend({'path': relative, 'type': item['code'],
                                     'line': item['line'], 'hint': item.get('hint', '')}
                                    for item in report['issues'])
            result['incomplete'] = report['status'] == 'unavailable'
            if report['status'] == 'passed':
                result['checked'].append(relative)
        else:
            ast.parse(text, filename=relative) if suffix == '.py' else json.loads(text)
            result['checked'].append(relative)
    except (SyntaxError, ValueError, UnicodeError) as error:
        result['issues'].append({'path': relative, 'type': type(error).__name__,
                                  'line': getattr(error, 'lineno', None)})
    return result
