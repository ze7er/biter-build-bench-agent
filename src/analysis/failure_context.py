"""Bounded observations from this invocation's original log for source review.

These are observations with exact source locations, not a chosen root cause.
No repository code, commands, historical outputs or reference repairs are used.
"""
from __future__ import annotations

from collections import deque
import heapq
import re

from src.analysis.diagnostics import WarningTraceContext, is_command_echo, normalize_log_line


def build_sequence_role(row):
    """Recognize bounded command observations, never shell semantics or a DAG."""
    if row.get('text_truncated') or row.get('text_start_column', 1) != 1:
        return None
    text = re.sub(r'^(?:\+|\$)\s+', '', normalize_log_line(row['text']))
    entry = re.match(r'^(?:fakeroot\s+)?(?:(?:\./)?debian/rules|(?:\S*/)?g?make)(?:\s+|$)(.*)', text)
    if entry:
        if re.search(r'(?:^|\s)(?:clean|distclean|maintainer-clean|mostlyclean(?:-am)?)(?:\s|$)', entry[1]):
            return 'cleanup_entry_observation'
        return 'build_entry_observation'
    if re.match(r'^(?:\S*/)?(?:dh_clean|rm|unlink)\s+\S', text):
        return 'artifact_removal_command_observation'
    if re.match(r'^\./[^\s]+(?:\s|$)', text):
        return 'local_program_command_observation'
    return None


def collect_failure_context(original_log):
    """Scan the fixed original log once; retain diagnostics and their context.

    Memory is bounded. Missing-symbol rows are kept independently of diagnostic
    ranking, since a long packaging diff can otherwise lose its actual items.
    Truncation is explicit and never implies that omitted failures are resolved.
    """
    if original_log is None:
        return {'status': 'unavailable', 'rows': [], 'omitted_rows': 0}
    context = WarningTraceContext()
    previous = deque(maxlen=3)
    diagnostics, missing, success, warning_headers = [], [], deque(maxlen=3), deque(maxlen=2)
    exits = deque(maxlen=4)
    completed_tests, timeout_rows, negative_probes = deque(maxlen=32), deque(maxlen=4), deque(maxlen=12)
    completed_test_count = timeout_row_count = negative_probe_count = 0
    seen_diagnostics = set()
    diagnostic_count = missing_count = 0
    # Keep one latest anchor per kind (two removals), independently of noisy make/configure
    # output. A later wrapper failure snapshots these plus its local context.
    # They show log order only: parallel branches, conditional commands and
    # missing/omitted output still need current-source reasoning.
    sequence_anchors, sequence_counts, failure_sequence = {}, {}, []
    retained_sequence_anchors = 0
    for raw in original_log.iter_line_excerpts():
        row = dict(raw)
        row.pop('matched', None)
        text = normalize_log_line(row['text'])
        sequence_role = build_sequence_role(row)
        if sequence_role:
            anchors = sequence_anchors.setdefault(sequence_role, deque(
                maxlen=2 if sequence_role == 'artifact_removal_command_observation' else 1))
            anchors.append({**row, 'role': sequence_role})
            sequence_counts[sequence_role] = sequence_counts.get(sequence_role, 0) + 1
        if re.match(r'^PASS:\s+\S', text):
            completed_test_count += 1
            completed_tests.append({**row, 'role': 'completed_test_observation'})
        if (re.search(r'\b(?:inactivity|timed out|time limit exceeded|Build killed)\b', text, re.I)
                or re.match(r'^(?:[A-Z]+:\s*)?timeout(?:[: ]|$)', text, re.I)):
            timeout_row_count += 1
            timeout_rows.append({**row, 'role': 'timeout_observation'})
        if re.match(r'^checking\b.*\.\.\.\s*(?:no|not found|disabled|none)\s*$', text, re.I):
            negative_probe_count += 1
            negative_probes.append({**row, 'role': 'negative_configuration_probe'})
        if '#MISSING:' in text:
            missing_count += 1
            if len(missing) < 128:
                missing.append({**row, 'role': 'missing_symbol_observation'})
        if re.match(r'^build succeeded\b|^100% tests passed,\s*0 tests failed', text, re.I):
            success.append({**row, 'role': 'reported_step_success_not_whole_build'})
        if re.search(r'\bWARNING:.*(?:following exception|exception was raised)', text):
            warning_headers.append({**row, 'role': 'warning_wrapper'})
        classification = context.classify(row['text'])
        if classification and text not in seen_diagnostics:
            diagnostic_count += 1
            # Keep the set bounded as well as the ranked snippets.
            if len(seen_diagnostics) < 1024:
                seen_diagnostics.add(text)
            category, severity, score = classification
            observation = {**row, 'role': 'wrapper_exit' if category == 'build-wrapper' else 'diagnostic',
                           'category': category, 'severity': severity}
            if category == 'build-wrapper':
                exits.append(observation)
                if 'build_entry_observation' in sequence_anchors:
                    anchors = [r for retained in sequence_anchors.values() for r in retained]
                    selected = [*anchors,
                                *[{**r, 'role': 'failure_step_context'} for r in previous], observation]
                    failure_sequence = sorted({r['number']: r for r in selected}.values(),
                                              key=lambda r: r['number'])
                    retained_sequence_anchors = len(anchors)
            neighbors = [{**r, 'role': 'nearby_command' if is_command_echo(r['text']) else 'nearby_output'}
                         for r in previous]
            item = (score, row['number'], observation, neighbors)
            if len(diagnostics) < 12:
                heapq.heappush(diagnostics, item)
            elif item[:2] > diagnostics[0][:2]:
                heapq.heapreplace(diagnostics, item)
        previous.append(row)
    # Required evidence comes before contextual lines. The caller applies its
    # byte budget and reports any additional omissions.
    # CMake's header names a location; the actual error and offending path are
    # in subsequent indented lines. Deliver these to review as exact log rows,
    # independently of whether the repairer happened to read them.
    cmake_headers={item[2]['number'] for item in diagnostics
                   if re.match(r'^CMake Error (?:at|in) ',normalize_log_line(item[2]['text']))}
    cmake_bodies={number:[] for number in cmake_headers}
    active=None
    if cmake_headers:
        for raw in original_log.iter_line_excerpts():
            if raw['number'] in cmake_headers:
                active=raw['number']
                continue
            if active is None:
                continue
            text=normalize_log_line(raw['text'])
            if len(cmake_bodies[active])>=8 or (text and not raw['text'][:1].isspace()):
                active=None
                continue
            cmake_bodies[active].append({**raw,'role':'cmake_diagnostic_body'})
    ordered = list(failure_sequence)
    for item in sorted(diagnostics,reverse=True):
        ordered.append(item[2])
        ordered.extend(cmake_bodies.get(item[2]['number'],[]))
    # A timeout does not identify the unfinished test. Retain bounded exact
    # completion/probe evidence so a reviewer can check the actual enabled test
    # set without guessing from similar names or assuming parallel-log order.
    if timeout_rows:
        ordered += list(timeout_rows) + list(completed_tests) + list(negative_probes)
    ordered += missing + list(exits) + list(success) + list(warning_headers)
    ordered += [row for item in sorted(diagnostics, reverse=True) for row in item[3]]
    rows, included = [], set()
    for row in ordered:
        if row['number'] not in included:
            rows.append(row)
            included.add(row['number'])
    return {'status': 'observed', **original_log.metadata(), 'rows': rows,
            'missing_symbol_rows_total': missing_count,
            'missing_symbol_rows_omitted': max(0, missing_count - len(missing)),
            'completed_test_rows_total': completed_test_count,
            'completed_test_rows_omitted': max(0, completed_test_count - len(completed_tests)) if timeout_rows else completed_test_count,
            'timeout_rows_total': timeout_row_count,
            'timeout_rows_omitted': max(0, timeout_row_count - len(timeout_rows)),
            'negative_probe_rows_total': negative_probe_count,
            'negative_probe_rows_omitted': max(0, negative_probe_count - len(negative_probes)) if timeout_rows else negative_probe_count,
            'build_sequence_command_counts': sequence_counts,
            'build_sequence_rows_retained': len(failure_sequence),
            'build_sequence_commands_omitted': max(0, sum(sequence_counts.values()) - retained_sequence_anchors),
            'omitted_rows': max(0, diagnostic_count - len(diagnostics)) + max(0, missing_count - len(missing)),
            'semantics': 'Independent observations; log order and proximity do not establish causality, '
                         'a complete execution trace, or target reachability in parallel/conditional builds.'}
