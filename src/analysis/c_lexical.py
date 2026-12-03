"""有界的 C/C++ 注释边界检查，不调用编译器，也不声称完整语法验证。

字符串、字符常量、C++ 原始字符串和续行会先按词法边界跳过。确定活动的
源码中游离的 */ 才成为错误；未支持的条件/字面量只保留限制说明。
"""
from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path
import re

from src.domains.portability.policy import target_line_activity

C_SUFFIXES = {'.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh'}
MAX_BYTES = 8_000_000
MAX_ISSUES = 24
RAW = re.compile(r'(?:u8|u|U|L)?R"([^\s()\\]{0,16})\(')


def _scan(text, arch, defines, check_time):
    # C 先删除反斜杠续行再识别注释；保留偏移，仍反馈原文件的行号。
    chunks, splices, position, removed, size = [], [], 0, 0, 0
    for match in re.finditer(r'\\\r?\n', text):
        chunk = text[position:match.start()]
        chunks.append(chunk)
        size += len(chunk)
        removed += match.end() - match.start()
        splices.append((size, removed))
        position = match.end()
    chunks.append(text[position:])
    logical = ''.join(chunks)
    newlines = array('I', (m.start() for m in re.finditer('\n', text)))
    offsets = [item[0] for item in splices]

    def line_at(index):
        slot = bisect_right(offsets, index) - 1
        original = index + (splices[slot][1] if slot >= 0 else 0)
        return bisect_left(newlines, original) + 1

    # 这些状态只用于过滤被排除/未知的游离终止符。块注释在预处理前解析，
    # 因而未闭合块注释即使出现在 #if 0 中也不能当作正常代码接受。
    activities = list(target_line_activity(text, arch, check_time, defines or {}))
    starts = [number for number, _, _ in activities]

    def active(line):
        slot = bisect_right(starts, line) - 1
        return activities[slot][2] if slot >= 0 else True

    issues, limitations, index, previous_close = [], [], 0, None
    while index < len(logical):
        if index % 4096 == 0:
            check_time()
        if len(issues) >= MAX_ISSUES:
            limitations.append({'reason': 'c_comment_issue_limit'})
            break
        raw = RAW.match(logical, index)
        if raw and (index == 0 or not (logical[index - 1].isalnum() or logical[index - 1] == '_')):
            stop = logical.find(')' + raw[1] + '"', raw.end())
            if stop < 0:
                limitations.append({'line': line_at(index), 'reason': 'c_raw_string_unterminated'})
                break
            index = stop + len(raw[1]) + 2
            continue
        if logical.startswith('//', index):
            stop = logical.find('\n', index + 2)
            index = len(logical) if stop < 0 else stop + 1
            continue
        if logical.startswith('/*', index):
            stop = logical.find('*/', index + 2)
            if stop < 0:
                issues.append({'type': 'c-block-comment-unclosed', 'line': line_at(index),
                               'hint': 'Close the C block comment; comment delimiters inside ordinary comment text are still active.'})
                break
            previous_close = line_at(stop)
            index = stop + 2
            continue
        if logical[index] in {'"', "'"}:
            # C++ 数字分隔符不开始字符常量。
            if logical[index] == "'" and index and index + 1 < len(logical) and logical[index + 1].isalnum() and re.search(r"\b(?:0[xX][0-9A-Fa-f']+|0[bB][01']+|[0-9][0-9A-Za-z.']*)$", logical[max(0, index - 100):index]):
                index += 1
                continue
            quote, start = logical[index], index
            index += 1
            while index < len(logical):
                if index % 4096 == 0:
                    check_time()
                if logical[index] == '\\':
                    index += 2
                elif logical[index] == quote:
                    index += 1
                    break
                elif logical[index] == '\n':
                    limitations.append({'line': line_at(start), 'reason': 'c_literal_boundary_unknown'})
                    break
                else:
                    index += 1
            continue
        if logical.startswith('*/', index):
            line = line_at(index)
            # 未展开的宏替换列表可以包含任意预处理 token，不能当作 C 语句诊断。
            beginning = logical.rfind('\n', 0, index) + 1
            directive = logical[beginning:index].lstrip().startswith('#')
            if not directive and active(line) is True:
                note = f' The previous block comment ended at line {previous_close}.' if previous_close else ''
                issues.append({'type': 'c-block-comment-stray-close', 'line': line,
                    'hint': 'Unexpected */ outside a block comment.' + note +
                            ' Check whether a wildcard path or example text accidentally ended the earlier comment; rewrite the text, not program behavior.'})
            elif not directive and active(line) is None:
                limitations.append({'line': line, 'reason': 'c_comment_target_condition_unknown'})
            index += 2
            continue
        index += 1
    return issues, limitations


def review_c_comments(changes, target_arch, *, extra_defines=None, check_time=lambda: None):
    """只比较本次累计 C/C++ 改动；不把移动的既有问题重复归因于新修改。"""
    issues, limitations, checked, used = [], [], [], 0
    for change in changes:
        if Path(change.path).suffix.lower() not in C_SUFFIXES:
            continue
        check_time()
        used += len(change.after.encode('utf-8')) + len((change.before or '').encode('utf-8'))
        if used > MAX_BYTES:
            limitations.append({'path': change.path, 'reason': 'c_comment_byte_limit'})
            continue
        old, _ = _scan(change.before or '', target_arch, extra_defines, check_time)
        current, partial = _scan(change.after, target_arch, extra_defines, check_time)
        prior = Counter(item['type'] for item in old)
        for item in current:
            if prior[item['type']]:
                prior[item['type']] -= 1
            else:
                issues.append({'path': change.path, **item})
        limitations.extend({'path': change.path, **item} for item in partial)
        checked.append(change.path)
    return {'scope': 'bounded_c_comment_boundaries', 'status': 'source_error' if issues else 'unavailable' if limitations else 'observed',
            'checked': checked, 'issues': issues[:MAX_ISSUES], 'limitations': limitations[:MAX_ISSUES],
            'full_c_syntax': 'not_checked'}
