"""Exact log evidence and conservative edit checks, without executing a build.

The ledger retains observations, not a model-selected root cause. Only a narrow,
literal contradiction is blocking. Unknown expansions require review, not guesses.
"""
from __future__ import annotations

from collections import OrderedDict
import difflib
import hashlib
import re

OPTION_ERROR = re.compile(
    r"(?:unrecognized command[- ]line option|unknown argument|unsupported (?:command[- ]line )?option)"
    r"\s*:?\s*['‘`\"](?P<option>--?[A-Za-z][^\s'’`\";]+)", re.I)
OPTION = re.compile(r'--?[A-Za-z][A-Za-z0-9_=+.,:/-]*')
ASSIGNMENT = re.compile(r'^\s*(?:export\s+)?(?P<name>DEB_\w+_MAINT_(?:STRIP|APPEND))\s*(?:\+=|:=|\?=|=)\s*(?P<value>.*?)\s*$')


def evidence_id(version, row):
    raw = f"{version}:{row.get('number', row.get('line'))}:{row.get('text_start_column', 1)}:{row['text']}"
    return 'log-' + hashlib.sha256(raw.encode()).hexdigest()[:20]


class FailureEvidence:
    def __init__(self):
        self.rows = OrderedDict()

    def observe(self, observation):
        rows = observation.get('lines', observation.get('matches', []))
        for row in rows:
            if 'evidence_id' not in row:
                continue
            text = row['text']
            priority = 3 if OPTION_ERROR.search(text) else 2 if re.search(r'error:|cannot create executables', text, re.I) else 1 if re.search(r'conftest|version|dpkg-dev', text, re.I) else 0
            self.rows[row['evidence_id']] = {
                'evidence_id': row['evidence_id'], 'line': row.get('number', row.get('line')),
                'text': text, 'text_start_column': row.get('text_start_column', 1),
                'text_truncated': row.get('text_truncated', False),
                'log_version': observation['log_version'],
                'log_file': observation.get('log_file') or 'provided-log', 'priority': priority}
            self.rows.move_to_end(row['evidence_id'])
        while len(self.rows) > 192:
            minimum = min(r['priority'] for r in self.rows.values())
            key = next(k for k, v in self.rows.items() if v['priority'] == minimum)
            del self.rows[key]

    def validate(self, identity, quote):
        from src.tools.errors import ToolFailure
        row = self.rows.get(identity)
        if row is None or not quote or quote not in row['text']:
            raise ToolFailure('failure_citation_mismatch', 'Failure quotation must match a retained log excerpt exactly.',
                details={'field': 'failure_quote', 'evidence_id': identity},
                hint='Use evidence_id and exact displayed text from read_log/search_log; keep inference separate from quotations.')
        return row

    def excerpts(self, limit=18):
        # Include neighbors from retained reads, not just error strings. This
        # preserves failed commands as well as the surrounding probe result.
        anchors = sorted(self.rows.values(), key=lambda r: (-r['priority'], -r['line']))[:6]
        chosen = {r['evidence_id']: r for r in anchors}
        for anchor in anchors:
            for row in self.rows.values():
                if abs(row['line'] - anchor['line']) <= 2 and len(chosen) < limit:
                    chosen[row['evidence_id']] = row
        return sorted(chosen.values(), key=lambda r: r['line'])[:limit]


def family(option):
    # Only establishes spelling similarity, never compiler support/equivalence.
    base = option.split('=', 1)[0]
    return '-f' + base[5:] if base.startswith('-fno-') else base


def delta(change):
    before, after = (change.before or '').splitlines(), change.after.splitlines()
    for tag, a, b, c, d in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        if tag != 'equal':
            yield tag, a, b, c, d, before, after


def alignment(changes, evidence):
    issues, observations = [], []
    diagnostics = [(r, OPTION_ERROR.search(r['text'])) for r in evidence.rows.values()]
    diagnostics = [(r, m.group('option')) for r, m in diagnostics if m]
    for change in changes:
        if change.path != 'debian/rules':
            continue
        added, removed = [], []
        for _, a, b, c, d, old, new in delta(change):
            added += [(i + 1, new[i]) for i in range(c, d) if new[i].strip() and not new[i].lstrip().startswith('#')]
            removed += [s for s in old[a:b] if s.strip() and not s.lstrip().startswith('#')]
        # A one-statement STRIP-only proposal has an unambiguous literal target.
        # Do not reject partial batches, conditional rewiring or complex Make.
        if len(added) != 1 or removed:
            continue
        line, text = added[0]
        match = ASSIGNMENT.fullmatch(text)
        if not match or not match['name'].endswith('_STRIP') or re.search(r'[$\\#]', match['value']):
            continue
        stripped = match['value'].split()
        for row, bad in diagnostics:
            wrong = [s for s in stripped if s != bad and family(s) == family(bad)]
            if wrong and bad not in stripped:
                issues.append({'type': 'failure_option_mismatch', 'path': change.path, 'line': line,
                    'evidence_id': row['evidence_id'], 'log_line': row['line'],
                    'diagnostic_option': bad, 'strip_options': stripped,
                    'hint': 'This STRIP-only change targets a different literal spelling from the observed diagnostic. Recheck the source, exact option and complete repair; similar names are not equivalent.'})
            observations.append({'path': change.path, 'line': line, 'diagnostic_option': bad,
                'evidence_id': row['evidence_id'], 'scope': 'literal_strip_target_only'})
    return {'scope': 'failure_edit_alignment', 'status': 'contradiction' if issues else 'no_literal_contradiction',
            'issues': issues, 'observations': observations[:8],
            'semantic_relation': 'requires_model_review', 'target_build': 'not_run'}


def changed_coverage(changes, checked_files=()):
    items = []
    for change in changes:
        for _, a, b, c, d, old, new in delta(change):
            for index in range(c, d):
                text = new[index]
                if not text.strip() or text.lstrip().startswith('#'):
                    continue
                item = {'path': change.path, 'line': index + 1, 'side': 'after',
                        'status': 'not_checked', 'scope': 'no_statement_checker',
                        'behavior': 'not_checked'}
                if change.path in checked_files and change.path.endswith(('.py', '.json')):
                    item.update(status='checked', scope='whole_file_syntax_only')
                match = ASSIGNMENT.fullmatch(text) if change.path == 'debian/rules' else None
                if match:
                    item['name'] = match['name']
                    literal = not re.search(r'[$\\#]', match['value'])
                    tokens = match['value'].split()
                    if literal and all(OPTION.fullmatch(t) for t in tokens):
                        item.update(status='checked', scope='literal_maint_assignment_shape_only')
                    else:
                        item.update(status='unsupported', scope='make_expansion_not_evaluated')
                items.append(item)
            if any(s.strip() and not s.lstrip().startswith('#') for s in old[a:b]):
                items.append({'path': change.path, 'start_line': a + 1, 'end_line': b,
                              'side': 'before', 'status': 'checked' if change.path in checked_files and change.path.endswith(('.py', '.json')) else 'not_checked',
                              'scope': 'candidate_syntax_only_removal_effects_unchecked', 'behavior': 'not_checked'})
    total = len(items)
    counts = {status: sum(i['status'] == status for i in items) for status in ('checked', 'unsupported', 'not_checked')}
    return {'scope': 'changed_statement_coverage', 'status': 'partial' if counts['unsupported'] or counts['not_checked'] else 'supported_shapes_checked' if total else 'not_applicable',
            'counts': counts, 'total': total, 'items': items[:80], 'omitted': max(0, total - 80),
            'compiler_option_validity': 'not_checked', 'expanded_flags': 'not_checked',
            'target_build': 'not_run'}
