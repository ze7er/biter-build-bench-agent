"""Narrow checks of current candidate effects; never an execution certificate.

Only original-log obligations and before/after source are used. Unsupported
Make semantics and alternative export-producing edits are explicitly unknown.
No case names, reference repairs, model conclusions, or source execution.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
import re
from types import SimpleNamespace

from src.domains.symbols.format import (is_symbols_path, normalize_architecture,
                                       parse_entry, symbol_architecture_scope)
from src.analysis.local_boolean_guards import inspect_boolean_defaults
from src.analysis.automake_driver_evidence import inspect_automake_driver_evidence
from src.analysis.debhelper_control_evidence import inspect_debhelper_control_evidence
from src.analysis.build_producer_evidence import inspect_build_producer_evidence
from src.analysis.patch_metadata_effect import inspect_patch_metadata_effect
from src.analysis.metadata_scope import inspect_present_export_relaxation, inspect_all_package_arch_hook

MAX_ITEMS = 16
MAX_SOURCE_CHARS = 2_000_000
# These dpkg interfaces define architecture/tool/build-option variables, not
# package-specific task groups. Other includes may supply target definitions.
DPKG_VARIABLE_INCLUDES = frozenset({
    'include /usr/share/dpkg/architecture.mk',
    'include /usr/share/dpkg/buildtools.mk',
    'include /usr/share/dpkg/buildopts.mk',
})


def _text(value):
    return value.decode('utf-8') if isinstance(value, bytes) else (value or '')


def _outside(text, delimiter):
    """Find punctuation outside balanced Make variable references."""
    stack = []
    for index, char in enumerate(text):
        if index and text[index - 1] == '$' and char in '({':
            stack.append(')' if char == '(' else '}')
        elif stack and char == stack[-1]:
            stack.pop()
        elif not stack and char == delimiter:
            return index
    return -1


def _words(text):
    result, token, stack = [], [], []
    for index, char in enumerate(text):
        if index and text[index - 1] == '$' and char in '({':
            stack.append(')' if char == '(' else '}')
        elif stack and char == stack[-1]:
            stack.pop()
        if char.isspace() and not stack:
            if token:
                result.append(''.join(token)); token = []
        else:
            token.append(char)
    if stack:
        return None
    if token:
        result.append(''.join(token))
    return result


def _logical_lines(text):
    pending, start = '', 0
    for number, line in enumerate(text.splitlines(), 1):
        if not pending:
            start = number
        pending += line
        if pending.endswith('\\'):
            pending = pending[:-1] + ' '
            continue
        yield start, pending
        pending = ''
    if pending:
        yield start, pending


def _make_graph(text, check_time):
    rules = defaultdict(lambda: {'deps': [], 'recipe': [], 'line': 0, 'uncertain': False})
    phony, uncertain, includes, assignments = set(), [], [], []
    active, depth = [], 0
    for number, raw in _logical_lines(text):
        check_time()
        if raw.startswith('\t'):
            for name in active:
                rules[name]['recipe'].append(raw)
            continue
        active = []
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if re.match(r'^(?:ifeq|ifneq|ifdef|ifndef)\b', line):
            depth += 1; continue
        if re.match(r'^endif\b', line):
            depth = max(0, depth - 1); continue
        if re.match(r'^else\b', line):
            continue
        if re.match(r'^(?:-?include|sinclude)\s+', line):
            includes.append((number, line)); continue
        if re.match(r'^(?:define|endef|undefine)\b', line) or '$(eval' in line or '${eval' in line:
            uncertain.append({'line': number, 'reason': 'dynamic_make_rules'}); continue
        if re.match(r'^(?:(?:export|override|private)\s+)*[\w.-]+\s*(?:::?=|[?+!]?=)', line):
            assignments.append(line)
            continue
        comment = _outside(line, '#')
        if comment >= 0:
            line = line[:comment].rstrip()
        colon = _outside(line, ':')
        if colon < 0:
            uncertain.append({'line': number, 'reason': 'unsupported_make_statement'}); continue
        left, right = line[:colon], line[colon + 1:]
        targets = _words(left)
        if not targets or any(not re.fullmatch(r'[\w./+%-]+', t) for t in targets):
            uncertain.append({'line': number, 'reason': 'expanded_rule_target'}); continue
        semicolon = _outside(right, ';')
        recipe = right[semicolon + 1:] if semicolon >= 0 else None
        deps_text = right[:semicolon] if semicolon >= 0 else right
        deps = _words(deps_text)
        # Double-colon, static-pattern and target-specific assignments are not
        # interpreted as ordinary prerequisite lists.
        unsupported = (deps is None or right.startswith(':') or _outside(deps_text, ':') >= 0
                       or _outside(deps_text, '=') >= 0)
        if targets == ['.PHONY']:
            if depth or unsupported:
                uncertain.append({'line': number, 'reason': 'conditional_phony_declaration'})
            if not unsupported:
                phony.update(deps)
            continue
        for target in targets:
            rule = rules[target]
            rule['line'] = rule['line'] or number
            rule['deps'].extend(t for t in (deps or []) if t not in {'|', '.WAIT'})
            rule['uncertain'] |= bool(depth or unsupported)
            if recipe is not None:
                rule['recipe'].append(recipe)
        active = targets
    return {'rules': dict(rules), 'phony': phony, 'unknown': uncertain,
            'includes': includes, 'assignments': assignments}


def _reachable(graph, start):
    seen, todo = set(), [start]
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        todo.extend(graph.get(current, {}).get('deps', []))
    return seen


def _make_obligations(change, check_time):
    before, after = _text(change.before), _text(change.after)
    old, new = _make_graph(before, check_time), _make_graph(after, check_time)
    issues, unknown = [], []
    new_groups = new['phony'] - old['phony'] - set(old['rules'])
    empty = {name for name in new_groups if not new['rules'].get(name, {}).get('deps')
             and not new['rules'].get(name, {}).get('recipe')}
    for parent in sorted(set(old['rules']) & set(new['rules'])):
        check_time()
        a, b = old['rules'][parent], new['rules'][parent]
        added = set(b['deps']) - set(a['deps'])
        groups = added & empty
        lost = sorted(set(a['deps']) - _reachable(new['rules'], parent))
        if not groups or not lost:
            continue
        reason = None
        if a['uncertain'] or b['uncertain'] or old['unknown'] or new['unknown']:
            reason = 'unsupported_or_conditional_make_rules'
        elif ([s for _, s in old['includes']] != [s for _, s in new['includes']]
              or any(s not in DPKG_VARIABLE_INCLUDES for _, s in new['includes'])):
            reason = 'included_make_rules_not_resolved'
        elif old['assignments'] != new['assignments']:
            reason = 'variable_assignments_changed'
        elif a['recipe'] != b['recipe']:
            reason = 'parent_recipe_changed_may_preserve_tasks'
        elif any(new['rules'].get(g, {}).get('uncertain') for g in groups):
            reason = 'conditional_group_definition'
        if reason:
            unknown.append({'path': change.path, 'line': b['line'], 'reason': reason,
                            'parent': parent, 'groups': sorted(groups)})
            continue
        issues.append({'type': 'make_empty_group_disconnected_prerequisites',
                       'path': change.path, 'line': b['line'],
                       'message': ('A newly introduced empty .PHONY group replaced existing prerequisites, '
                                   'but does not depend on them. Restore the required task relationships '
                                   'or establish a concrete alternative; declaring .PHONY does not run tasks.'),
                       'evidence': {'parent': parent, 'empty_groups': sorted(groups),
                                    'disconnected_prerequisites': lost,
                                    'before_line': a['line'], 'after_line': b['line'],
                                    'parent_recipe_unchanged': True,
                                    'unchanged_variable_includes': [s for _, s in new['includes']]}})
    return issues, unknown


def _symbol_obligations(changes, records, target_arch, read, check_time):
    issues, unknown, observations = [], [], []
    if not records or not changes:
        return issues, unknown, observations
    by_path = {c.path: c for c in changes}
    if not any(is_symbols_path(c.path) for c in changes):
        return issues, unknown, observations
    alternative = [c.path for c in changes if not is_symbols_path(c.path)]
    if alternative:
        unknown.append({'reason': 'source_or_build_edits_may_restore_exports',
                        'paths': alternative[:MAX_ITEMS], 'path_count': len(alternative)})
        return issues, unknown, observations
    target = normalize_architecture(target_arch)
    cache = {}
    for record in records:
        check_time()
        path, symbol = record.get('path'), record.get('symbol')
        if not record.get('supported') or not path or not is_symbols_path(path) or not symbol:
            unknown.append({'reason': 'unsupported_original_missing_symbol', 'id': record.get('id')})
            continue
        if path not in cache:
            try:
                cache[path] = by_path[path].after if path in by_path else read(path) if read else None
            except (OSError, ValueError, UnicodeError):
                cache[path] = None
        text = cache[path]
        if not isinstance(text, str) or len(text) > MAX_SOURCE_CHARS:
            unknown.append({'path': path, 'reason': 'current_symbol_file_unavailable'}); continue
        if re.search(r'^\s*#include\b', text, re.M):
            unknown.append({'path': path, 'reason': 'symbol_include_not_resolved'}); continue
        original = _text(by_path[path].before) if path in by_path else text
        original_entries = [entry for raw in original.splitlines()
                            if (entry := parse_entry(raw)) and entry.symbol == symbol]
        if len(original_entries) != 1:
            unknown.append({'path': path, 'symbol': symbol, 'reason': 'original_entry_ambiguous'}); continue
        original_entry = original_entries[0]
        if original_entry.version != record.get('version'):
            unknown.append({'path': path, 'symbol': symbol, 'reason': 'original_version_differs_from_log'}); continue
        if any(t.partition('=')[0] == 'optional' for t in original_entry.tags):
            continue  # Original optional disappearances are not fatal obligations.
        original_scope = symbol_architecture_scope(original, symbol, target)
        if original_scope['status'] != 'known' or original_scope['required'] is not True:
            unknown.append({'path': path, 'symbol': symbol, 'reason': 'original_requirement_unknown_or_excluded'}); continue
        entries = [(n, entry) for n, line in enumerate(text.splitlines(), 1)
                   if (entry := parse_entry(line)) and entry.symbol == symbol]
        if len(entries) != 1:
            unknown.append({'path': path, 'symbol': symbol,
                            'reason': 'symbol_entry_absent_or_ambiguous'}); continue
        line, entry = entries[0]
        tags = {t.partition('=')[0] for t in entry.tags}
        if tags & {'optional', 'regex', 'c++', 'symver'}:
            observations.append({'path': path, 'symbol': symbol, 'status': 'candidate_metadata_changed'})
            continue
        scope = symbol_architecture_scope(text, symbol, target)
        if scope['status'] != 'known':
            unknown.append({'path': path, 'symbol': symbol, 'reason': 'symbol_architecture_unknown'}); continue
        if scope['required'] is False:
            observations.append({'path': path, 'symbol': symbol, 'status': 'target_excluded_by_metadata'})
            continue
        # The file must still require the same versioned symbol from the log.
        # A changed/missing/pattern entry is left to the existing format/review
        # checks, not interpreted as proof of repair by this checker.
        if entry.version != record.get('version'):
            unknown.append({'path': path, 'symbol': symbol, 'reason': 'symbol_version_changed'}); continue
        issues.append({'type': 'original_missing_symbol_still_required', 'path': path,
                       'line': line,
                       'message': ('The original log reports this exact required symbol missing. '
                                   'This candidate edits only symbols metadata and still requires it. '
                                   'Investigate and address the remaining original failure; optional '
                                   'tags require source/API justification and are not the only repair.'),
                       'evidence': {'id': record.get('id'), 'symbol': symbol,
                                    'version': entry.version, 'log_file': record.get('log_file'),
                                    'log_line': record.get('log_line'), 'source_build_changes': []}})
    return issues, unknown, observations


def _symbol_relaxation_observations(changes, records, check_time):
    """Compare exact newly optional entries with parsed log names; never veto.

    An unreported name can be a parser omission or independently justified.
    This observation only prevents adjacent diff context being called missing.
    """
    names = {(r.get('path'), r.get('symbol')) for r in records if r.get('supported')}
    notes = []
    for change in changes:
        if not is_symbols_path(change.path):
            continue
        before, after = _text(change.before), _text(change.after)
        if len(before)+len(after) > MAX_SOURCE_CHARS:
            continue
        old = defaultdict(list)
        for raw in before.splitlines():
            check_time()
            entry = parse_entry(raw)
            if entry:
                old[entry.symbol].append(entry)
        for line, raw in enumerate(after.splitlines(), 1):
            check_time()
            entry = parse_entry(raw)
            if not entry or len(old[entry.symbol]) != 1:
                continue
            original = old[entry.symbol][0]
            optional = lambda e: any(t.partition('=')[0] == 'optional' for t in e.tags)
            if optional(entry) and not optional(original) and (change.path, entry.symbol) not in names:
                notes.append({'type': 'new_optional_not_in_parsed_missing_set', 'path': change.path,
                    'line': line, 'symbol': entry.symbol[:500],
                    'symbol_truncated': len(entry.symbol)>500,
                    'semantics': 'Not reported by the bounded original-log parser, not proof of presence or a defect. Check the exact log prefix and independent source/API justification; adjacent context and shared namespace are not missing evidence.'})
                if len(notes) >= MAX_ITEMS:
                    return notes
    return notes


def inspect_candidate_obligations(changes, *, symbol_records=(), target_arch=None,
                                  read=None, original_log=None, check_time=lambda: None):
    """Return bounded, concrete contradictions in an already-applied candidate.

    ``changes`` have path/before/after attributes (ProposedFileChange). ``read``
    optionally reads unchanged symbols files. ``symbol_records`` come only from
    SymbolLedger's original-log parser; model-assigned status is not trusted.
    No finding certifies an export, task execution, build, or test result.
    """
    changes = [c for c in changes if _text(c.before) != _text(c.after)]
    issues, unknown, observations = [], [], []
    observations.extend(_symbol_relaxation_observations(changes, symbol_records, check_time))
    issues.extend(inspect_present_export_relaxation(changes, symbol_records, observations,
        original_log=original_log,target_arch=target_arch,check_time=check_time))
    issues.extend(inspect_all_package_arch_hook(changes,read=read,
        original_log=original_log,check_time=check_time))
    found, gaps, notes = inspect_patch_metadata_effect(changes, original_log=original_log, check_time=check_time)
    issues.extend(found); unknown.extend(gaps); observations.extend(notes)
    driver_gaps, driver_notes = inspect_automake_driver_evidence(changes, read=read, check_time=check_time)
    unknown.extend(driver_gaps); observations.extend(driver_notes)
    control_gaps, control_notes = inspect_debhelper_control_evidence(changes, read=read, check_time=check_time)
    unknown.extend(control_gaps); observations.extend(control_notes)
    producer_gaps, producer_notes = inspect_build_producer_evidence(
        changes, read=read, original_log=original_log, check_time=check_time)
    unknown.extend(producer_gaps); observations.extend(producer_notes)
    for change in changes:
        check_time()
        found, gaps, notes = inspect_boolean_defaults(change, read=read, check_time=check_time)
        issues.extend(found); unknown.extend(gaps); observations.extend(notes)
        name = PurePosixPath(change.path).name.lower()
        if name not in {'makefile', 'gnumakefile', 'rules', 'makefile.am'} and not name.endswith('.mk'):
            continue
        if len(_text(change.before)) + len(_text(change.after)) > MAX_SOURCE_CHARS:
            unknown.append({'path': change.path, 'reason': 'make_source_size_limit'}); continue
        found, gaps = _make_obligations(change, check_time)
        issues.extend(found); unknown.extend(gaps)
    found, gaps, notes = _symbol_obligations(changes, symbol_records, target_arch, read, check_time)
    issues.extend(found); unknown.extend(gaps); observations.extend(notes)
    return {'scope': 'current_candidate_obligations',
            'status': 'repair_incomplete' if issues else 'unknown' if unknown else 'no_contradiction_found',
            'issues': issues[:MAX_ITEMS], 'issue_count': len(issues),
            'unknown': unknown[:MAX_ITEMS], 'unknown_count': len(unknown),
            'observations': observations[:MAX_ITEMS], 'observation_count': len(observations),
            'truncated': any(len(items) > MAX_ITEMS for items in (issues, unknown, observations)),
            'target_build': 'not_run', 'repository_code_executed': False}


def check_candidate_obligations(before, read, modified_paths, *, symbol_records=(),
                                target_arch=None, original_log=None, check_time=lambda: None):
    """Adapter for Toolbox before snapshots (UTF-8 bytes or str)."""
    changes = [SimpleNamespace(path=p, before=_text(before.get(p)), after=read(p))
               for p in modified_paths]
    return inspect_candidate_obligations(changes, symbol_records=symbol_records,
        target_arch=target_arch, read=read, original_log=original_log, check_time=check_time)
