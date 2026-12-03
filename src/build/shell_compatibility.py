"""只读检查明确声明 sh/dash 的脚本中的有限参数展开兼容问题。

不启动 shell、不执行源码；不是完整 Shell 语法检查器。只标记已识别的不兼容
展开，不猜测作者想写默认值还是子串，不自动增加 '-' 或切换解释器。
"""
from __future__ import annotations

import re

from src.build.make_configuration import safe_path

EXPANSION = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_]*):([^}\n]{1,120})\}')


def inspect_shell_compatibility(root, read, path: str) -> dict:
    path = safe_path(root, path)
    text = read(path)
    base = {'path': path, 'scope': 'limited_posix_shell_parameter_expansion',
            'target_build': 'not_run', 'commands_executed': False,
            'full_shell_syntax': 'not_checked'}
    if len(text.encode('utf-8')) > 128_000:
        return {**base, 'status': 'unavailable', 'reason': 'byte_limit', 'issues': []}
    first = text.splitlines()[0] if text else ''
    interpreter = re.fullmatch(r'#!\s*(?:/bin/|/usr/bin/)(sh|dash)\s*', first)
    if not interpreter:
        interpreter = re.fullmatch(r'#!\s*/usr/bin/env\s+(sh|dash)\s*', first)
    if not interpreter:
        return {**base, 'status': 'unavailable', 'reason': 'interpreter_not_explicit_posix_shell', 'issues': []}
    # 复杂表达式后的引号状态未知。仍可检查它之前完整、独立的简单语句，
    # 例如版本默认值出错在前，后面才调用 git；不把后续 heredoc 当成代码。
    complex_line = re.search(r'(?m)^.*(?:<<|`|\$\().*$', text)
    scan = text[:complex_line.start()] if complex_line else text
    base['scanned_lines'] = len(scan.splitlines())
    base['partial'] = complex_line is not None
    view, quote, comment, escaped = [], None, False, False
    for i, char in enumerate(scan):
        if char == '\n':
            comment = False
        if comment:
            view.append('\n' if char == '\n' else ' ')
            continue
        if escaped:
            view.append(' ')
            escaped = False
            continue
        if char == '\\' and quote != "'":
            escaped = True
            view.append(' ')
        elif char == "'" and quote != '"':
            quote = None if quote == "'" else "'"
            view.append(' ')
        elif quote == "'":
            view.append('\n' if char == '\n' else ' ')
        elif char == '"':
            quote = None if quote == '"' else '"'
            view.append(' ')
        elif char == '#' and quote is None and (i == 0 or text[i - 1].isspace() or text[i - 1] in ';|&('):
            comment = True
            view.append(' ')
        else:
            view.append(char)
    if quote:
        return {**base, 'status': 'unavailable', 'reason': 'unterminated_quote', 'issues': []}
    issues = []
    for match in EXPANSION.finditer(''.join(view)):
        if match[2][:1] in {'-', '+', '=', '?'}:
            continue
        issues.append({'path': path, 'line': text.count('\n', 0, match.start()) + 1,
                       'type': 'non_posix_parameter_expansion', 'variable': match[1],
                       'hint': 'Confirm intended default-value or substring semantics; do not automatically insert a dash.'})
        if len(issues) >= 16:
            break
    return {**base, 'interpreter': interpreter[1],
            'status': 'source_error' if issues else 'unavailable' if complex_line else 'passed',
            'reason': 'remaining_complex_shell_not_evaluated' if complex_line else None,
            'issues': issues, 'limited_check_only': True}
