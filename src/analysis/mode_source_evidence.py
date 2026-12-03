"""Bounded source windows for changed Boolean defaults, never a mode verdict.

Complete here describes a requested lexical source span, not admitted packet
coverage or evaluated control flow. The packet owner must record admission.
"""
from __future__ import annotations

import re
from bisect import bisect_right

from src.analysis.local_boolean_guards import DECL, MAX_CHARS, _functions, _plain

MAX_VARIABLES = 8
MAX_SCOPE_LINES = 200
MAX_SCOPE_CHARS = 12_000
MAX_TOTAL_CHARS = 18_000
MAX_RANGES = 24
MAX_BLOCK_LINES = 60
MAX_OCCURRENCES = 256
MAX_OBSERVATIONS = 16
MAX_MERGED_WINDOW_LINES = 16


def _line(text, position):
    return text.count('\n', 0, position) + 1


def _values(text):
    values = {}
    for match in DECL.finditer(text):
        values.setdefault(match['name'], []).append(match['value'])
    return values


def collect_changed_mode_evidence(before, after, *, check_time=lambda: None):
    """Return zero-based half-open ranges plus explicit requested coverage data.

    Does not read other files, resolve constructors, interpret options, remove
    unknown guards, or infer that a missing excerpt means no enabling path.
    """
    before, after = before or '', after or ''
    if isinstance(before, bytes): before = before.decode('utf-8')
    if isinstance(after, bytes): after = after.decode('utf-8')
    result = {'scope': 'bounded_changed_boolean_source', 'ranges': [], 'range_details': [],
              'fallback_ranges': [], 'fallback_range_details': [], 'fallback_omitted_ranges': 0,
              'observations': [], 'omitted_ranges': 0, 'lexical_gaps': [],
              'omitted_observations': 0, 'omitted_identifier_occurrences': 0,
              'semantics': 'Requested literal source only; packet admission and completeness must be checked separately. No option, path reachability or absence of enabling writes is proven.'}
    if len(before) > MAX_CHARS or len(after) > MAX_CHARS:
        result['lexical_gaps'].append('mode_source_size_limit')
        return result
    old, old_gap = _plain(before)
    current, gap = _plain(after)
    result['lexical_gaps'] = sorted(set(reason for reason in (old_gap, gap) if reason))
    old_values, new_values = _values(old if old is not None else before), _values(current if current is not None else after)
    changed = [name for name in sorted(old_values.keys() & new_values.keys()) if old_values[name] != new_values[name]]
    if not changed:
        return result
    if len(changed) > MAX_VARIABLES:
        result['lexical_gaps'].append('changed_boolean_variable_limit')
    names = [name for name in changed[:MAX_VARIABLES] if len(name) <= 128]
    if len(names) != min(len(changed), MAX_VARIABLES):
        result['lexical_gaps'].append('boolean_identifier_length_limit')
    functions, structure_gap = _functions(current, check_time) if current is not None else ([], None)
    if structure_gap:
        result['lexical_gaps'].append(structure_gap)
    rows = after.splitlines()
    offsets, position = [], 0
    for line in after.splitlines(keepends=True):
        offsets.append(position)
        position += len(line)
    candidates, covered_scopes = [], set()
    scan = current if current is not None else after

    # A complete small scope exposes every parser branch and every consumer,
    # including siblings which do not mention the changed flag at all.
    for function in functions:
        check_time()
        variables = sorted({match['name'] for match in DECL.finditer(scan, function['open']+1, function['end'])
                            if match['name'] in names})
        if not variables:
            continue
        lo, hi = _line(after, function['start'])-1, _line(after, function['end'])
        fits = hi-lo <= MAX_SCOPE_LINES and len(after[function['start']:function['end']+1]) <= MAX_SCOPE_CHARS
        if fits:
            candidates.append((lo, hi, 'complete_enclosing_function', variables,
                               {'function': function['name'], 'complete_enclosing_scope_requested': True}))
            covered_scopes.add((function['open'], function['end']))
        else:
            result['observations'].append({'function': function['name'], 'variables': variables,
                'scope_start_line': lo+1, 'scope_end_line': hi, 'complete_enclosing_scope_requested': False,
                'reason': 'enclosing_function_size_limit'})

    occurrences, fallback, seen_occurrences = [], [], 0
    for name in names:
        check_time()
        for match in re.finditer(r'\b' + re.escape(name) + r'\b', scan):
            check_time()
            seen_occurrences += 1
            if seen_occurrences > MAX_OCCURRENCES:
                result['omitted_identifier_occurrences'] += 1
                continue
            covered = any(lo < match.start() < hi for lo, hi in covered_scopes)
            if not covered:
                occurrences.append((name, match.start()))
            number = bisect_right(offsets, match.start())
            lo, hi = max(0, number-4), min(len(rows), number+3)
            # Expand to a small complete enclosing block where available. This
            # is only brace-boundary evidence, not a parser/control-flow model.
            blocks = []
            for function in functions:
                if not function['open'] < match.start() < function['end']:
                    continue
                for opening, closing in function['pairs'].items():
                    if function['open'] < opening < match.start() < closing < function['end']:
                        start, end = bisect_right(offsets, opening)-1, bisect_right(offsets, closing)
                        if end-start <= MAX_BLOCK_LINES:
                            blocks.append((max(0, start-1), end))
            if blocks:
                block_lo, block_hi = max(blocks, key=lambda item: item[1]-item[0])
                lo, hi = min(lo, block_lo), max(hi, block_hi)
            item = (lo, hi, 'identifier_and_enclosing_block_window', [name],
                    {'complete_enclosing_scope_requested': False,
                     'assignment_candidate': bool(re.match(r'\s*=(?!=)', scan[match.end():]))})
            fallback.append(item)
            if not covered:
                candidates.append(item)
    if occurrences:
        result['observations'].append({'variables': names, 'complete_enclosing_scope_requested': False,
            'reason': 'bounded_identifier_windows_only', 'identifier_occurrences': len(occurrences),
            'lexical_scan_available': not result['lexical_gaps']})

    # Complete scopes are first and atomic. Deduplicate/merge only fallback
    # windows; clipping a complete scope would conceal the omitted branches.
    complete = [item for item in candidates if item[2] == 'complete_enclosing_function']
    def merge(windows):
        merged = []
        for lo, hi, role, variables, meta in sorted(windows, key=lambda item: (item[0], item[1])):
            if merged and lo <= merged[-1][1] and max(merged[-1][1], hi)-merged[-1][0] <= MAX_MERGED_WINDOW_LINES:
                prior = merged[-1]
                merged[-1] = (prior[0], max(prior[1], hi), role, sorted(set(prior[3]+variables)),
                              {**meta, 'assignment_candidate': prior[4]['assignment_candidate'] or meta['assignment_candidate']})
            elif not merged or (lo, hi) != merged[-1][:2]:
                merged.append((lo, hi, role, variables, meta))
        return merged

    def admit(items, ranges_key, details_key, omitted_key):
        used = 0
        for lo, hi, role, variables, meta in items:
            check_time()
            size = sum(len(row)+1 for row in rows[lo:hi])
            if len(result[ranges_key]) >= MAX_RANGES or used+size > MAX_TOTAL_CHARS:
                result[omitted_key] += 1
                if ranges_key == 'ranges':
                    result['observations'].append({'start_line': lo+1, 'end_line': hi, 'variables': variables,
                        'complete_enclosing_scope_requested': False, 'reason': 'mode_evidence_range_budget'})
                continue
            used += size
            result[ranges_key].append((lo, hi))
            result[details_key].append(dict(start_line=lo+1, end_line=hi, role=role, variables=variables, **meta))

    admit(complete+merge(item for item in candidates if item[2] != 'complete_enclosing_function'),
          'ranges', 'range_details', 'omitted_ranges')
    admit(sorted(merge(fallback), key=lambda item: (not item[4]['assignment_candidate'], item[0])),
          'fallback_ranges', 'fallback_range_details', 'fallback_omitted_ranges')
    result['omitted_observations'] = max(0, len(result['observations'])-MAX_OBSERVATIONS)
    result['observations'] = result['observations'][:MAX_OBSERVATIONS]
    return result
