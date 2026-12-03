"""Bounded control fields for changed literal dh hooks, without Make evaluation."""
from __future__ import annotations

import hashlib
import json
import re

MAX_RULE_CHARS = 200_000
MAX_CONTROL_CHARS = 64_000
MAX_REPORT_CHARS = 3600
MAX_FIELD_SPANS = 12
MAX_SPAN_LINES = 3
HOOK = re.compile(r'^[ ]*(?P<name>(?:override|execute_(?:before|after))_dh_[A-Za-z0-9_-]+)[ ]*:(?!=)')
FIELD = re.compile(r'^(?P<name>Package|Architecture):', re.IGNORECASE)


def _text(value):
    return value.decode('utf-8') if isinstance(value, bytes) else value or ''


def _hooks(text, check_time):
    values, active = {}, None
    for line in text.splitlines():
        check_time()
        match = HOOK.match(line)
        if match:
            active = values.setdefault(match['name'], [])
            active.append(line)
        elif line.startswith('\t') and active is not None:
            active.append(line)
        elif line.strip() and not line.lstrip().startswith('#'):
            active = None
    return values


def inspect_debhelper_control_evidence(changes, *, read=None, check_time=lambda: None):
    """Return only observations/unknown; fields do not prove package selection."""
    rules = next((change for change in changes if change.path == 'debian/rules'), None)
    if rules is None:
        return [], []
    before, after = _text(rules.before), _text(rules.after)
    if len(before) + len(after) > MAX_RULE_CHARS:
        return [{'path': 'debian/rules', 'reason': 'debhelper_hook_source_size_limit'}], []
    old, new = _hooks(before, check_time), _hooks(after, check_time)
    changed = [name for name in sorted(old.keys() | new.keys()) if old.get(name) != new.get(name)]
    if not changed:
        return [], []
    note = {'type': 'debhelper_package_selection_evidence', 'changed_hooks': [name[:160] for name in changed[:8]],
            'hook_names_truncated': any(len(name) > 160 for name in changed[:8]),
            'configuration_sources': [], 'omitted_items': max(0, len(changed)-8),
            'semantics': 'Literal control fields only. Make variables, hook activation, package selection and producer/consumer execution are not evaluated.'}
    gap = {'reason': 'debhelper_package_selection_not_resolved', 'path': 'debian/rules',
           'control_literal_found': False,
           'note': 'Map every affected package and its producers/consumers to control Architecture and the actual build phase; no sequence-specific exception is assumed.'}
    try:
        control = next((change for change in changes if change.path == 'debian/control'), None)
        text = _text(control.after) if control is not None else read('debian/control') if read else None
    except (OSError, ValueError, UnicodeError, KeyError):
        gap['control_evidence_gap'] = 'unavailable'
        return [gap], [note]
    if not isinstance(text, str) or len(text) > MAX_CONTROL_CHARS:
        gap['control_evidence_gap'] = 'unavailable_or_size_limit'
        return [gap], [note]
    version = hashlib.sha256(text.encode('utf-8')).hexdigest()
    rows = text.splitlines()
    stanzas, start = [], 0
    for index in range(len(rows)+1):
        check_time()
        if index == len(rows) or not rows[index].strip():
            if start < index:
                stanzas.append((start, index))
            start = index+1
    for start, stop in stanzas:
        check_time()
        fields = [(i, FIELD.match(rows[i])) for i in range(start, stop) if FIELD.match(rows[i])]
        if not any(match['name'].lower() == 'package' for _, match in fields):
            continue
        for index, match in fields:
            check_time()
            end = index+1
            while end < min(stop, index+MAX_SPAN_LINES) and rows[end].startswith((' ', '\t')):
                end += 1
            span = {'path': 'debian/control', 'side': 'after', 'start_line': index+1, 'end_line': end,
                    'file_version': version, 'stanza_start_line': start+1,
                    'role': 'literal_' + match['name'].lower() + '_field_not_evaluated',
                    'lines': [{'number': i+1, 'text': rows[i][:300],
                               **({'line_truncated': True} if len(rows[i]) > 300 else {})}
                              for i in range(index, end)]}
            if end < stop and rows[end].startswith((' ', '\t')):
                span['continuation_truncated'] = True
            note['configuration_sources'].append(span)
            if (len(note['configuration_sources']) > MAX_FIELD_SPANS
                    or len(json.dumps(note, ensure_ascii=False)) > MAX_REPORT_CHARS-100):
                note['configuration_sources'].pop()
                note['omitted_items'] += 1
    gap['control_literal_found'] = bool(note['configuration_sources'])
    return [gap], [note]


def debhelper_control_ranges(obligations):
    """Return bounded actual source ranges, independently re-read by reviewer."""
    result = []
    for note in (obligations or {}).get('observations', []):
        if note.get('type') != 'debhelper_package_selection_evidence':
            continue
        for span in note.get('configuration_sources', []):
            start, end = span.get('start_line'), span.get('end_line')
            if (span.get('path') != 'debian/control' or span.get('side') != 'after'
                    or type(start) is not int or type(end) is not int
                    or not 1 <= start <= end < start+MAX_SPAN_LINES):
                continue
            item = ('debian/control', start, end)
            if item not in result:
                result.append(item)
            if len(result) >= MAX_FIELD_SPANS:
                return result
    return result
