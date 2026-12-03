"""Check conditional-directive structure without evaluating macros or compiling C."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from pathlib import Path
import re

from src.analysis.c_lexical import C_SUFFIXES
from src.analysis.c_lexical import MAX_BYTES
from src.analysis.c_lexical import MAX_ISSUES
from src.analysis.c_lexical import RAW

NEXT_TOKEN = re.compile(r'["\'/RuUL]')


def conditional_structure(text, check_time=lambda: None):
    # Translation phase 2 precedes comments. Map logical offsets to physical lines.
    parts, splices, position, size, removed = [], [], 0, 0, 0
    for match in re.finditer(r'\\\r?\n', text):
        parts.append(text[position:match.start()])
        size += match.start() - position
        removed += match.end() - match.start()
        splices.append((size, removed))
        position = match.end()
    parts.append(text[position:])
    logical = ''.join(parts)
    offsets = [item[0] for item in splices]
    newlines = [m.start() for m in re.finditer('\n', text)]

    def line_at(offset):
        slot = bisect_right(offsets, offset) - 1
        return bisect_left(newlines, offset + (splices[slot][1] if slot >= 0 else 0)) + 1

    # Comments become whitespace; literals remain non-whitespace tokens, including
    # raw strings. A # embedded in either must never become a directive.
    visible, index = [], 0
    limitations = []
    while index < len(logical):
        check_time()
        raw = RAW.match(logical, index)
        is_raw = raw and (index == 0 or not (logical[index - 1].isalnum() or logical[index - 1] == '_'))
        if is_raw:
            stop = logical.find(')' + raw[1] + '"', raw.end())
            if stop < 0:
                limitations.append({'line': line_at(index), 'reason': 'preprocessor_raw_string_unknown'})
                break
            stop += len(raw[1]) + 2
            visible.append(re.sub(r'[^\n]', 'x', logical[index:stop]))
        elif logical.startswith(('/*', '//'), index):
            block = logical.startswith('/*', index)
            stop = logical.find('*/' if block else '\n', index + 2)
            if stop < 0:
                if block:
                    limitations.append({'line': line_at(index), 'reason': 'preprocessor_comment_unknown'})
                stop = len(logical)
            elif block:
                stop += 2
            visible.append(re.sub(r'[^\n]', ' ', logical[index:stop]))
        elif logical[index] in {'"', "'"}:
            # Apostrophes inside C++ numeric tokens are digit separators.
            if logical[index] == "'" and index and index + 1 < len(logical) and logical[index + 1].isalnum() and re.search(r"\b(?:0[xX][0-9A-Fa-f']+|0[bB][01']+|[0-9][0-9A-Za-z.']*)$", logical[max(0, index - 100):index]):
                visible.append(logical[index])
                index += 1
                continue
            quote, stop = logical[index], index + 1
            while stop < len(logical) and logical[stop] != quote and logical[stop] != '\n':
                stop += 2 if logical[stop] == '\\' else 1
            if stop >= len(logical) or logical[stop] != quote:
                limitations.append({'line': line_at(index), 'reason': 'preprocessor_literal_unknown'})
                break
            stop += 1
            visible.append(re.sub(r'[^\n]', 'x', logical[index:stop]))
        else:
            # Consume ordinary text in chunks instead of checking time per byte.
            match = NEXT_TOKEN.search(logical, index + 1)
            stop = match.start() if match else len(logical)
            visible.append(logical[index:stop])
        index = stop
    code = ''.join(visible)
    issues, stack = [], []
    for match in re.finditer(r'(?m)^[ \t\f\v]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b', code):
        check_time()
        directive, line = match[1], line_at(match.start())
        if directive in {'if', 'ifdef', 'ifndef'}:
            stack.append([line, False])
        elif directive == 'endif':
            if stack:
                stack.pop()
            else:
                issues.append({'type': 'c-preprocessor-unmatched-endif', 'line': line,
                               'hint': 'Remove the extra #endif or restore its opening conditional.'})
        elif not stack or stack[-1][1]:
            issues.append({'type': 'c-preprocessor-invalid-branch', 'line': line,
                           'hint': '#else/#elif needs an open conditional and cannot follow #else.'})
        elif directive == 'else':
            stack[-1][1] = True
    # Unknown lexical boundaries can hide a closing directive. Do not invent an
    # unclosed-conditional error from an incomplete view.
    if not limitations:
        issues.extend({'type': 'c-preprocessor-unclosed-if', 'line': line,
                       'hint': 'Add the matching #endif at the intended branch boundary; preserve both implementations.'}
                      for line, _ in stack)
    return issues[:MAX_ISSUES], limitations


def review_c_preprocessor(changes, *, check_time=lambda: None):
    issues, limitations, checked, used = [], [], [], 0
    for change in changes:
        if Path(change.path).suffix.lower() not in C_SUFFIXES:
            continue
        used += len(change.after.encode('utf-8'))
        if used > MAX_BYTES:
            limitations.append({'path': change.path, 'reason': 'preprocessor_byte_limit'})
            continue
        current, unknown = conditional_structure(change.after, check_time)
        issues.extend({'path': change.path, **item} for item in current)
        limitations.extend({'path': change.path, **item} for item in unknown)
        checked.append(change.path)
    return {'scope': 'bounded_c_preprocessor_structure',
            'status': 'source_error' if issues else 'unavailable' if limitations else 'observed',
            'checked': checked, 'issues': issues[:MAX_ISSUES], 'limitations': limitations[:MAX_ISSUES],
            'full_c_syntax': 'not_checked'}
