"""Literal build-path evidence for a log-deleted local program; never Make evaluation."""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import re
import shlex

from src.analysis.diagnostics import normalize_log_line

MAX_LOG_ROWS = 20_000
MAX_LOG_CHARS = 2_000_000
MAX_RULE_CHARS = 200_000
MAX_REPORT_CHARS = 5000
MAX_DEPTH = 4
MAX_RANGES = 8
MAX_SPAN_LINES = 8
LITERAL = re.compile(r'[A-Za-z0-9_./+-]+\Z')
ENTRY = re.compile(r'^(?:fakeroot\s+)?(?:\./)?debian/rules\s+([A-Za-z0-9_./+-]+)\s*$')
CONSUMER = re.compile(r'^\./([A-Za-z0-9_./+-]+)(?:\s|$)')
EXIT = re.compile(r'^g?make(?:\[\d+\])?: \*\*\* \[debian/rules:(\d+): ([A-Za-z0-9_./+-]+)\] Error\b')
ASSIGNMENT = re.compile(r'^(?:export\s+|override\s+)?[A-Za-z_][A-Za-z0-9_]*\s*(?::=|\?=|\+=|=)')


def _safe(value):
    if not LITERAL.fullmatch(value) or value.startswith('/') or '\\' in value:
        return False
    return all(part not in {'', '.', '..'} for part in value.split('/'))


def _matching_log(original_log, check_time):
    if original_log is None:
        return None
    clean, entry, consumer, matched = None, None, None, None
    removals = OrderedDict()
    scanned = 0
    complete = True
    truncated = 0
    for raw in original_log.iter_line_excerpts():
        check_time()
        scanned += len(raw['text'])
        if raw['number'] > MAX_LOG_ROWS or scanned > MAX_LOG_CHARS:
            complete = False
            break
        if raw.get('text_truncated') or raw.get('text_start_column', 1) != 1:
            truncated += 1
            continue  # A partial shell command never proves an exact match.
        text = re.sub(r'^(?:\+|\$)\s+', '', normalize_log_line(raw['text']))
        row = {'line': raw['number'], 'text': raw['text']}
        start = ENTRY.fullmatch(text)
        if start and _safe(start[1]):
            consumer = None
            if start[1] in {'clean', 'distclean'}:
                clean, entry = row, None
                removals.clear()
            else:
                entry = {**row, 'target': start[1]}
            continue
        if clean is not None and entry is None and re.match(r'^(?:/usr/bin/)?dh_clean\s+', text):
            try:
                arguments = shlex.split(text)[1:]
            except ValueError:
                continue
            # Options, expansions, compound commands and path normalization are
            # intentionally outside this literal-operand observation.
            if not arguments or not all(_safe(value) and not value.startswith('-') for value in arguments):
                continue
            for value in arguments:
                removals[value] = row
                removals.move_to_end(value)
                if len(removals) > 64:
                    removals.popitem(last=False)
        call = CONSUMER.match(text)
        if entry is not None and call and _safe(call[1]) and call[1] in removals:
            consumer = {**row, 'program': call[1]}
        failure = EXIT.match(text)
        if (failure and consumer is not None and 0 < row['line']-consumer['line'] <= 4
                and _safe(failure[2])):
            matched = {'clean': clean, 'removal': removals[consumer['program']],
                       'entry': entry, 'consumer': consumer,
                       'failure': {**row, 'source_line': int(failure[1]), 'target': failure[2]}}
    if matched:
        matched.update(original_log.metadata(), scan_completed=complete,
                       truncated_lines_not_used=truncated,
                       semantics='Exact literal command observations; deletion success and all intervening side effects are not proved.')
    return matched


def _rules(text, check_time):
    """Extract explicit literal declarations, without expanding any Make value."""
    nodes, hazards, macros, patterns = {}, [], [], []
    rows = text.splitlines()
    active = None
    define_depth = 0
    continuation = False
    for index, line in enumerate(rows, 1):
        check_time()
        stripped = line.strip()
        if re.search(r'\$\((?:shell|file|eval)\b|\$\{(?:shell|file|eval)\b', line) and len(macros) < 3:
            macros.append(index)
        if define_depth:
            if re.match(r'^(?:override\s+)?define\b', stripped):define_depth += 1
            if stripped == 'endef':define_depth -= 1
            continue
        if re.match(r'^(?:override\s+)?define\b', stripped):
            define_depth = 1;active = None;continue
        if continuation:
            continuation = line.rstrip().endswith('\\')
            continue
        if line.startswith('\t'):
            if active is not None:active['recipe'].append({'line': index, 'text': line})
            continue
        if not stripped or stripped.startswith('#'):
            continue
        active = None
        if re.match(r'^(?:-?include|sinclude|ifeq|ifneq|ifdef|ifndef|else|endif)\b', stripped):
            hazards.append({'line': index, 'reason': 'include_or_conditional_not_evaluated'});continue
        if stripped.startswith(('.SECONDEXPANSION:', '.RECIPEPREFIX', '.ONESHELL:', '.DEFAULT:')):
            hazards.append({'line': index, 'reason': 'special_make_semantics_not_evaluated'});continue
        if ASSIGNMENT.match(stripped):
            continuation = line.rstrip().endswith('\\')
            continue
        if re.match(r'^(?:export|unexport)\s+[A-Za-z_][A-Za-z0-9_]*\s*$', stripped):
            continue
        if stripped.startswith('.PHONY:'):
            continue
        if '%' in stripped.split(':', 1)[0] and ':' in stripped:
            if len(patterns) < 2:patterns.append(index)
            continue  # A fallback pattern is not an explicit dependency edge.
        if ':' not in stripped:
            hazards.append({'line': index, 'reason': 'unparsed_make_statement'});continue
        target, remainder = stripped.split(':', 1)
        if not _safe(target) or remainder.startswith(':') or any(c in remainder for c in '$;|\\='):
            hazards.append({'line': index, 'reason': 'nonliteral_target_or_dependencies'});continue
        dependencies = remainder.split('#', 1)[0].split()
        if not all(_safe(value) for value in dependencies):
            hazards.append({'line': index, 'reason': 'nonliteral_target_or_dependencies'});continue
        active = {'target': target, 'line': index, 'dependencies': dependencies, 'recipe': []}
        nodes.setdefault(target, []).append(active)
    if define_depth or continuation:
        hazards.append({'line': len(rows), 'reason': 'incomplete_make_block'})
    return rows, nodes, hazards, macros, patterns


def inspect_build_producer_evidence(changes, *, read=None, original_log=None, check_time=lambda: None):
    """Return unknown/observations only; never a missing-producer hard issue."""
    if not changes:
        return [], []
    matched = _matching_log(original_log, check_time)
    if matched is None:
        return [], []
    gap = {'path': 'debian/rules', 'reason': 'build_producer_execution_not_resolved',
           'note': 'Trace the exact entry dependency path before its local consumer; macro side effects and execution are not evaluated.'}
    try:
        changed = next((c for c in changes if c.path == 'debian/rules'), None)
        text = changed.after if changed is not None else read('debian/rules') if read else None
        if isinstance(text, bytes):text = text.decode('utf-8')
    except (OSError, ValueError, UnicodeError, KeyError):
        text = None
    if not isinstance(text, str) or len(text) > MAX_RULE_CHARS:
        gap['reason'] = 'build_producer_rules_unavailable_or_size_limit'
        return [gap], []
    version = hashlib.sha256(text.encode('utf-8')).hexdigest()
    rows, nodes, hazards, macros, patterns = _rules(text, check_time)
    note = {'type': 'build_producer_path_evidence', 'original_log': matched,
            'literal_chain': [], 'literal_chain_complete': False, 'actions_before_consumer': [],
            'outside_literal_chain': [], 'source_ranges': [], 'omitted_items': 0,
            'semantics': 'Explicit literal dependencies only, not evaluated Make. Parent recipes follow prerequisites; separate targets and fallback patterns do not establish a producer before this consumer. Macro, shell and environment side effects remain unknown.'}

    def span(start, end, role):
        end = min(end, start+MAX_SPAN_LINES-1, len(rows))
        value = {'path': 'debian/rules', 'side': 'after', 'start_line': start, 'end_line': end,
                 'file_version': version, 'role': role}
        if 1 <= start <= end and value not in note['source_ranges']:
            if len(note['source_ranges']) < MAX_RANGES:note['source_ranges'].append(value)
            else:note['omitted_items'] += 1

    target = matched['entry']['target']
    chain, seen, leaf = [], set(), None
    if hazards:
        gap['structure_unknown'] = hazards[:3]
        for hazard in hazards[:2]:span(hazard['line'], hazard['line'], 'unsupported_make_structure')
    else:
        for _ in range(MAX_DEPTH):
            check_time()
            if target in seen:
                gap['structure_unknown'] = 'dependency_cycle';break
            seen.add(target)
            options = nodes.get(target, [])
            if len(options) != 1:
                gap['structure_unknown'] = 'missing_or_duplicate_explicit_target';break
            node = options[0]
            span(node['line'], node['line'], 'literal_target_declaration')
            chain.append({'target': target, 'dependencies': node['dependencies'], 'line': node['line']})
            if target == matched['failure']['target']:
                if node['dependencies']:
                    gap['structure_unknown'] = 'consumer_target_has_prerequisites'
                else:
                    leaf = node
                break
            if len(node['dependencies']) != 1:
                gap['structure_unknown'] = 'not_a_single_literal_dependency';break
            target = node['dependencies'][0]
        else:
            gap['structure_unknown'] = 'dependency_depth_limit'
    if leaf is not None:
        note['literal_chain'] = chain
        note['literal_chain_complete'] = True
        if any(row['text'].rstrip().endswith('\\') for row in leaf['recipe']):
            gap['consumer_unknown'] = 'recipe_continuation_not_evaluated'
            leaf = None
    if leaf is not None:
        for index, action in enumerate(leaf['recipe']):
            command = action['text'].lstrip('\t').lstrip('@').strip()
            call = CONSUMER.match(command)
            if call and call[1] == matched['consumer']['program']:
                note['consumer'] = {**action, 'program': call[1], 'target': leaf['target']}
                before = leaf['recipe'][:index]
                note['actions_before_consumer'] = [{**row, 'text': row['text'][:300],
                    **({'line_truncated': True} if len(row['text']) > 300 else {})} for row in before[:8]]
                note['omitted_items'] += max(0, len(before)-8)
                span(max(leaf['line'], action['line']-6), action['line']+1, 'current_consumer_and_preceding_recipe')
                break
        else:
            gap['consumer_unknown'] = 'matching_local_consumer_not_found_in_current_target'
    # These definitions are explicitly labeled outside the admitted literal
    # chain. They are never silently inserted as before-consumer producers.
    if note['literal_chain_complete']:
        for name in sorted(nodes):
            if name.startswith('build-') and name not in seen and len(nodes[name]) == 1:
                node = nodes[name][0]
                if len(note['outside_literal_chain']) < 3:
                    note['outside_literal_chain'].append({'target': name, 'line': node['line']})
                    span(node['line'], node['line']+2, 'separate_target_not_in_literal_chain')
                else:note['omitted_items'] += 1
    for index in macros[:2]:span(index, index+1, 'make_function_side_effects_not_evaluated')
    for index in patterns[:1]:span(index, index+1, 'fallback_pattern_not_a_dependency_edge')
    gap['macro_shell_environment_effects_evaluated'] = False
    if not matched['scan_completed']:gap['original_log_scan_incomplete'] = True
    # All truncation is explicit. Preserve trigger and chain before optional
    # source ranges; packet integration independently re-reads admitted ranges.
    while len(json.dumps(note, ensure_ascii=False)) > MAX_REPORT_CHARS and note['source_ranges']:
        note['source_ranges'].pop();note['omitted_items'] += 1
    if len(json.dumps(note, ensure_ascii=False)) > MAX_REPORT_CHARS:
        return [{**gap, 'reason': 'build_producer_evidence_size_limit'}], []
    return [gap], [note]


def build_producer_ranges(obligations):
    result = []
    for note in (obligations or {}).get('observations', []):
        if note.get('type') != 'build_producer_path_evidence':continue
        for row in note.get('source_ranges', []):
            start, end = row.get('start_line'), row.get('end_line')
            if (row.get('path') != 'debian/rules' or row.get('side') != 'after'
                    or type(start) is not int or type(end) is not int
                    or not 1 <= start <= end < start+MAX_SPAN_LINES):continue
            value = ('debian/rules', start, end)
            if value not in result:result.append(value)
            if len(result) >= MAX_RANGES:return result
    return result
