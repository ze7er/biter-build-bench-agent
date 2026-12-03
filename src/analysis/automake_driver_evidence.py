"""Bounded literal Automake driver/configuration evidence, never M4 evaluation.

An assignment or macro-looking source line does not prove the active harness,
variable consumption, test execution, or validity of a custom driver.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath
import re

MAX_SOURCE_CHARS = 200_000
MAX_CONFIG_CHARS = 64_000
MAX_REPORT_CHARS = 2600
MAX_CONFIG_READS = 8
MAX_CONFIG_FILES = 4
MAX_SPAN_LINES = 6
DRIVER = re.compile(r'^[ ]*(?P<name>(?:AM_)?TESTS_ENVIRONMENT|(?:AM_)?LOG_(?:COMPILER|FLAGS|DRIVER|DRIVER_FLAGS)|'
                    r'[A-Za-z_][A-Za-z0-9_]*_LOG_(?:COMPILER|FLAGS|DRIVER|DRIVER_FLAGS))\s*(?::=|\+=|\?=|=)')
AUTOMAKE = re.compile(r'^\s*AM_INIT_AUTOMAKE\s*\(')


def _text(value):
    return value.decode('utf-8') if isinstance(value, bytes) else value or ''


def _assignments(text, check_time):
    rows = text.splitlines()
    values = {}
    for index, line in enumerate(rows):
        check_time()
        match = DRIVER.match(line)
        if not match:
            continue
        end = index + 1
        while end < min(len(rows), index+MAX_SPAN_LINES) and rows[end-1].rstrip().endswith('\\'):
            end += 1
        values.setdefault(match['name'], []).append((index, end, rows[index:end]))
    return values


def _span(path, side, start, rows):
    return {'path': path, 'side': side, 'start_line': start+1, 'end_line': start+len(rows),
            'lines': [{'number': start+i+1, 'text': row[:300],
                       **({'line_truncated': True} if len(row) > 300 else {})}
                      for i, row in enumerate(rows)]}


def inspect_automake_driver_evidence(changes, *, read=None, check_time=lambda: None):
    """Return unknown/observations only; never a deterministic repair finding."""
    changed = []
    gaps = []
    for change in changes:
        check_time()
        path = PurePosixPath(change.path)
        if path.name != 'Makefile.am' or path.is_absolute() or '..' in path.parts:
            continue
        before, after = _text(change.before), _text(change.after)
        if len(before)+len(after) > MAX_SOURCE_CHARS:
            gaps.append({'path': change.path, 'reason': 'automake_driver_source_size_limit'})
            continue
        old, new = _assignments(before, check_time), _assignments(after, check_time)
        names = [name for name in sorted(old.keys() | new.keys())
                 if [r[2] for r in old.get(name, [])] != [r[2] for r in new.get(name, [])]]
        if names:
            changed.append((change.path, names, old, new))
    if not changed:
        return gaps, []
    note = {'type': 'automake_driver_configuration_evidence', 'assignments': [], 'configuration_sources': [],
            'semantics': 'Literal source only. M4 expansion, conditions, active harness and custom variable consumption are not evaluated.',
            'omitted_items': 0, 'configuration_reads': 0}

    def append(key, value):
        note[key].append(value)
        limit = 1100 if key == 'assignments' else MAX_REPORT_CHARS-100
        if len(json.dumps(note, ensure_ascii=False)) > limit:
            note[key].pop()
            note['omitted_items'] += 1
            return False
        return True

    # Keep a compact current assignment first; before-source remains visible in
    # the ordinary paired diff. Evidence spans never imply an active Make rule.
    for path, names, old, new in changed[:4]:
        for name in names[:8]:
            for side, values in [('after', new), ('before', old)]:
                for start, end, rows in values.get(name, [])[:2]:
                    append('assignments', dict(variable=name, **_span(path, side, start, rows)))
        if len(names) > 8:
            note['omitted_items'] += len(names)-8
    if len(changed) > 4:
        note['omitted_items'] += len(changed)-4
    # Prefer nearby configure inputs; multiple candidates remain explicitly
    # unresolved, and no search escapes the source root or follows M4 includes.
    candidates = []
    for path, *_ in changed[:4]:
        directory = PurePosixPath(path).parent
        for _ in range(4):
            for filename in ('configure.ac', 'configure.in'):
                candidate = (directory / filename).as_posix()
                if candidate not in candidates:
                    candidates.append(candidate)
            if directory == PurePosixPath('.'):
                break
            directory = directory.parent
    by_path = {c.path: c for c in changes}
    for path in candidates[:MAX_CONFIG_READS]:
        check_time()
        note['configuration_reads'] += 1
        try:
            text = _text(by_path[path].after) if path in by_path else read(path) if read else None
        except (OSError, ValueError, UnicodeError, KeyError):
            continue
        if not isinstance(text, str) or len(text) > MAX_CONFIG_CHARS:
            continue
        rows = text.splitlines()
        for index, line in enumerate(rows):
            check_time()
            if not AUTOMAKE.match(line):
                continue
            end = index+1
            while end < min(len(rows), index+MAX_SPAN_LINES) and ')' not in rows[end-1]:
                end += 1
            span = _span(path, 'after', index, rows[index:end])
            span['file_version'] = hashlib.sha256(text.encode('utf-8')).hexdigest()
            span['role'] = 'literal_macro_invocation_candidate_not_evaluated'
            append('configuration_sources', span)
            if len(note['configuration_sources']) >= MAX_CONFIG_FILES:
                break
        if len(note['configuration_sources']) >= MAX_CONFIG_FILES:
            break
    gaps.insert(0, {'reason': 'automake_driver_consumption_not_resolved',
                    'paths': [p for p, *_ in changed[:4]],
                    'configuration_literal_found': bool(note['configuration_sources']),
                    'note': 'Inspect the actual configuration and driver consumer; assignments and macro-looking text alone do not prove effectiveness.'})
    return gaps, [note]


def driver_configuration_ranges(obligations):
    """Bounded, current-source ranges that the reviewer may independently read."""
    result = []
    for note in (obligations or {}).get('observations', []):
        if note.get('type') != 'automake_driver_configuration_evidence':
            continue
        for span in note.get('configuration_sources', []):
            path = PurePosixPath(span.get('path', ''))
            start, end = span.get('start_line'), span.get('end_line')
            if (path.name not in {'configure.ac', 'configure.in'} or path.is_absolute()
                    or '..' in path.parts or not isinstance(start, int) or not isinstance(end, int)
                    or not 1 <= start <= end < start+MAX_SPAN_LINES):
                continue
            item = (path.as_posix(), start, end)
            if item not in result:
                result.append(item)
            if len(result) >= MAX_CONFIG_FILES:
                return result
    return result
