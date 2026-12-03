"""Read-only general repair proposals and model decisions on their exact diffs."""
from dataclasses import dataclass
from difflib import unified_diff
import hashlib
import json
import re
from typing import Annotated, Literal

from pydantic import Field

from src.analysis.failure_contracts import original_lines
from src.analysis.setup_clean_candidate import cleanup_source
from src.domains.symbols.format import parse_entry
from src.domains.symbols.lto import inspect_maint_options
from src.tools.errors import ToolFailure


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Candidate:
    path: str
    before: str
    after: str
    kind: str
    evidence: dict

    def packet(self):
        lines = unified_diff(self.before.splitlines(True), self.after.splitlines(True),
                             fromfile='a/' + self.path, tofile='b/' + self.path)
        diff = ''.join(line if line.endswith('\n') else line + '\n\\ No newline at end of file\n' for line in lines)
        packet = dict(status='awaiting_model_review', kind=self.kind, path=self.path,
                      source_sha256=sha(self.before.encode()), result_sha256=sha(self.after.encode()),
                      diff=diff, evidence=self.evidence)
        packet['candidate_id'] = sha(json.dumps(packet, sort_keys=True).encode())
        return packet


def lto_candidate(box, original):
    if not original['symbol_failure'] or not re.search(
            r'dpkg-gensymbols: error: .*disappeared', original['text'], re.I):
        return None
    box.ensure_symbol_evidence()
    links = box.lto_evidence['shared_links']
    records = [r for r in box.symbol_ledger.records if r['supported'] and r['status'] == 'pending'
               and r['library'] in links and r.get('path') and r['symbol'].startswith('_Z')]
    if not records or not box.path('debian/rules').is_file():
        return None
    # Confirm an ordinary, still-required entry under its own SONAME in the actual file.
    for path in dict.fromkeys(r['path'] for r in records):
        if not box.path(path).is_file():
            continue
        missing = {(r['library'], r['symbol']): r for r in records if r['path'] == path}
        library = ''
        match = None
        for number, line in enumerate(box.read(path).splitlines(), 1):
            if line and not line[0].isspace():
                library = line.split()[0] if '#MINVER#' in line else library
            entry = parse_entry(line)
            if entry and not entry.tags and (library, entry.symbol) in missing:
                record = missing[library, entry.symbol]
                if record['version'] == entry.version:
                    match = dict(soname=library, shared_link=links[library], symbols_path=path,
                                 symbols_line=number, missing_log_line=record['log_line'], symbol=entry.symbol)
                    break
        if match:
            break
    else:
        return None
    rules = box.read('debian/rules')
    options = inspect_maint_options(rules)
    if options['status'] != 'passed' or options['setting'] == 'disabled':
        return None
    lines = rules.splitlines(keepends=True)
    if not lines or not re.fullmatch(r'#!\s*/usr/bin/(?:env\s+)?make\s+-f\s*', lines[0]):
        return None
    index = options['assignment_lines'][-1] if options['assignment_lines'] else 1
    newline = '\r\n' if lines[0].endswith('\r\n') else '\n'
    if not lines[index - 1].endswith('\n'):
        return None
    lines.insert(index, 'export DEB_BUILD_MAINT_OPTIONS += optimize=-lto' + newline)
    after = ''.join(lines)
    if inspect_maint_options(after)['setting'] != 'disabled':
        return None
    return Candidate('debian/rules', rules, after, 'debian_lto_missing_exports',
                     dict(**match, limitation='LTO is a producer-side hypothesis. Check option propagation and other causes. Required symbols and ABI checks stay intact.'))


def setup_candidate(box, original):
    log = original['text']
    if 'setup.py clean' not in log or 'ImportError:' not in log or not box.path('setup.py').is_file():
        return None
    before = box.read('setup.py')
    if len(before) > 120_000:
        return None
    after = cleanup_source(log, before)
    if not after:
        return None
    line = next(i for i, text in enumerate(original['lines'], 1) if 'setup.py clean' in text)
    return Candidate('setup.py', before, after, 'setuptools_clean_eager_import',
                     dict(command_log_line=line, scope='Exact clean invocation; setup still runs.',
                          limitation='Review custom cleanup hooks, eager expressions and all normal build command paths.'))


def objcopy_candidate(box, original):
    if 'objcopy' not in original['text'] or 'file format not recognized' not in original['text']:
        return None
    report = box.build_failure_contracts()
    for issue in report['issues']:
        if issue.get('code') != 'objcopy_rejected_input_target_retained':
            continue
        path, line = issue['path'], issue['line']
        before = box.read(path)
        selector, target = issue['selector'], issue['target_expression']
        rows = before.splitlines(keepends=True)
        if not (0 < line <= len(rows) and before.count(selector) == 1 and selector in rows[line-1]):
            continue
        rows[line-1] = rows[line-1].replace(selector, '--output-target=' + target, 1)
        return Candidate(path, before, ''.join(rows), 'objcopy_rejected_input_format',
                         dict(source_line=line, rejected_input=issue['rejected_input'],
                              producer_log_line=issue['producer_log_line'], consumer_log_line=issue['consumer_log_line'],
                              limitation='Check the required output format and other consumers of the same Make variable.'))


RULES = (lto_candidate, setup_candidate, objcopy_candidate)


class CandidateReview:
    def __init__(self):
        self.pending = None
        self.packet = None
        self.preview_revision = None
        self.delivered = False
        self.rule = None
        self.rejected = set()
        self.previewed_edits = set()

    def preview(self, box):
        self.pending = self.packet = None
        self.delivered = False
        original = original_lines(box)
        if original['incomplete']:
            return {'status': 'no_candidate', 'reason': 'original diagnostic coverage incomplete'}
        for rule in RULES:
            try:
                candidate = rule(box, original)
            except (OSError, ValueError, SyntaxError):
                continue
            if candidate is None:
                continue
            packet = candidate.packet()
            if packet['candidate_id'] in self.rejected or len(json.dumps(packet, ensure_ascii=False)) > 8000:
                continue
            self.pending, self.packet, self.rule = candidate, packet, rule
            self.preview_revision = box.edit_revision
            self.previewed_edits.add((candidate.path, packet['source_sha256'], packet['result_sha256']))
            box.trace.append(dict(event='general_candidate_preview', kind=candidate.kind, path=candidate.path,
                                  candidate_id=packet['candidate_id'], revision=box.edit_revision))
            return packet
        return {'status': 'no_candidate', 'next_action': 'Investigate the failure and author a supported edit.'}

    def observe_request(self, messages):
        """Only a complete preview in the request that elicited the decision counts."""
        self.delivered = False
        if self.packet is None:
            return
        for message in reversed(messages):
            if getattr(message, 'type', None) != 'tool' or message.name != 'preview_repair_candidate':
                continue
            try:
                self.delivered = json.loads(message.content) == self.packet
            except (TypeError, ValueError):
                pass
            return

    def check_text_edit(self, tool, path, before, after):
        if (self.previewed_edits and before is not None and tool != 'review_repair_candidate'
                and (path, sha(before), sha(after)) in self.previewed_edits):
            raise ToolFailure('candidate_review_required', 'Use an explicit review decision for the exact previewed change.')

    def decide(self, box, path, candidate_id, decision, reason):
        candidate, packet = self.pending, self.packet
        if (box.active_edit != 'review_repair_candidate' or not self.delivered or not packet
                or candidate_id != packet['candidate_id'] or path != candidate.path):
            raise ToolFailure('candidate_not_reviewed', 'Obtain the current full preview and decide on its exact ID and path.')
        if len(reason.strip()) < 20:
            raise ToolFailure('review_reason_required', 'Explain why the evidence supports your decision.')
        self.pending = self.packet = None
        self.delivered = False
        if box.edit_revision != self.preview_revision or box.read(path) != candidate.before:
            raise ToolFailure('stale_candidate', 'Worktree changed after preview; inspect a fresh candidate.')
        if decision == 'accept':
            fresh = self.rule(box, original_lines(box))
            if fresh is None or fresh.packet() != packet:
                raise ToolFailure('stale_candidate', 'The supporting source evidence changed; request a fresh preview.')
            box.write(path, candidate.after, expected_source_sha256=packet['source_sha256'])
        elif decision == 'reject':
            self.rejected.add(candidate_id)
        box.trace.append(dict(event='general_candidate_decision', kind=candidate.kind, path=path,
                              candidate_id=candidate_id, decision=decision, reason=reason))
        return dict(decision=decision, applied=decision == 'accept', path=path,
                    candidate_id=candidate_id, file_version=sha(box.read(path).encode())[:20], target_build='not_run')


def build_tools(box):
    def preview_repair_candidate() -> dict:
        """Classify current failure evidence and preview one complete general-rule diff without writing files."""
        return box.candidate_review.preview(box)

    def review_repair_candidate(path: str, candidate_id: Annotated[str, Field(pattern='^[0-9a-f]{64}$')],
                                decision: Literal['accept', 'reject', 'need_evidence'],
                                reason: Annotated[str, Field(min_length=20, max_length=600)]) -> dict:
        """Review the exact preview. Explain applicability and remaining risks, or specify missing evidence.
        Submit this decision as a single tool call. Only accept applies the displayed diff. For more evidence investigate and preview again."""
        return box.candidate_review.decide(box, path, candidate_id, decision, reason)

    return {f.__name__: f for f in (preview_repair_candidate, review_repair_candidate)}
