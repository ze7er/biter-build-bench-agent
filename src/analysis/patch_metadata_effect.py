"""Prove a narrow metadata-only no-op against original runtime failure evidence.

No patch or package code executes. Ambiguous boundaries and metadata diagnostics
remain unknown; a narrative statement never substitutes for changed diff bytes.
"""
from __future__ import annotations
import hashlib
from pathlib import PurePosixPath
import re
from src.analysis.build_evidence import ANSI

ISSUE_TYPE = 'maintenance_patch_preamble_only_runtime_repair_incomplete'
MAX_PATCHES = 8
MAX_PATCH_BYTES = 500_000
MAX_LOG_ROWS = 20_000
MAX_LOG_CHARS = 2_000_000
MAX_LOG_LINE_CHARS = 65_536
HUNK = re.compile(rb'^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@')
TIMEOUT = re.compile(r'(?i)(?:\b(?:build|test(?: suite)?|command|process)\b.*\b(?:timed out|timeout (?:expired|exceeded)|exceeded (?:the )?time limit)\b|'
                     r'\bbuild killed with signal\b.*\b(?:inactivity|time limit)\b)')
TEST_FAILURE = re.compile(r'^\s*FAIL:\s+\S|^\s*not ok\s+\d+\b')
TEST_PHASE = re.compile(r'(?i)(?:\bdh_auto_test\b|\bmake(?:\[\d+\])?\b.*\bcheck(?:-TESTS)?\b|'
                        r'^\s*(?:ctest|pytest)\b|\brunning \d+ tests?\b)')
RUNTIME_FAILURE = re.compile(r'(?i)(?:\bAssertionError\b|\bassertion\b.*\bfailed\b|\bsegmentation fault\b|^\s*ERROR:\s+\S)')
DIAGNOSTIC = re.compile(r'(?i)(?:^\s*(?:E:|ERROR:|FAIL:)|\b(?:error|failed|invalid|missing|required|malformed)\b)')
METADATA = re.compile(r'(?i)(?:\bdep[-_ ]?3\b|\bpatch(?:es)?[-_ ](?:headers?|metadata|description)\b|'
                      r'\b(?:quilt-)?patch[-_ ]missing[-_ ](?:description|author|dep3)\b)')
_METADATA_PROGRAM = r'(?:lintian|dep3[-_\w]*|check[-_]patch[-_]headers?)'
METADATA_COMMAND = re.compile(r'^\s*(?:(?:[+>$]\s*)?(?:\S*/)?'+_METADATA_PROGRAM+
                              r'\s+(?:--?[A-Za-z]|\S+\.(?:changes|dsc|deb|patch)\b)|'
                              r'(?:[+>$]\s*(?:\S*/)?|\S*/)'+_METADATA_PROGRAM+r'\s*$)')


def _raw(value):
    if isinstance(value, bytes):
        return value
    return value.encode('utf-8') if isinstance(value, str) else None


def patch_payload(value):
    """Locate ordinary unified/Git diff payload without normalizing any bytes."""
    raw = _raw(value)
    if raw is None or len(raw) > MAX_PATCH_BYTES or b'\0' in raw:
        return None
    rows = raw.splitlines(keepends=True)
    candidates = []
    for index, row in enumerate(rows):
        if row.startswith(b'diff --git ') or row.startswith(b'Index: '):
            candidates.append(index)
        elif row.startswith(b'--- ') and index+1 < len(rows) and rows[index+1].startswith(b'+++ '):
            candidates.append(index)
    if not candidates:
        return None
    start = min(candidates)
    preamble_rows = [row for row in rows[:start] if row.strip()]
    if preamble_rows and not re.match(rb'^(?:Description|From|Subject|Author|Origin|Bug(?:-[A-Za-z]+)?|Forwarded|Date|Last-Update|Applied-Upstream):',preamble_rows[0]):
        return None
    if any(row.startswith(b'#!') for row in rows[:start]):
        return None
    # Old context diffs, binary patches and other edit-bearing envelopes must
    # not be mistaken for an inert preamble preceding a later unified diff.
    if any(row.startswith((b'diff ', b'*** ', b'GIT binary patch', b'Binary files ',
                           b'old mode ', b'new mode ', b'rename ', b'copy ')) for row in rows[:start]):
        return None
    pair = next((i for i in range(start,len(rows)-1)
                 if rows[i].startswith(b'--- ') and rows[i+1].startswith(b'+++ ')), None)
    if pair is None or not any(HUNK.match(row) for row in rows[pair+2:]):
        return None
    offset = sum(len(row) for row in rows[:start])
    return raw[:offset], raw[offset:]


def runtime_failure_evidence(original_log, check_time):
    result = {'scope': 'fixed_original_log', 'runtime_failures': [], 'metadata_diagnostics': [],
              'complete_scan': False}
    if original_log is None:
        result['reason'] = 'original_log_unavailable'
        return result
    chars = 0
    test_phase = metadata_command = False
    try:
        # The public excerpt iterator clips each line. A complete negative
        # metadata scan must instead read the fixed source without that clip.
        # Oversized lines/logs remain unknown rather than asserting absence.
        with original_log._open() as stream:
            index = 0
            while True:
                check_time()
                text = stream.readline(MAX_LOG_LINE_CHARS+1)
                if not text:
                    break
                index += 1
                chars += len(text)
                if len(text) > MAX_LOG_LINE_CHARS or index > MAX_LOG_ROWS or chars > MAX_LOG_CHARS:
                    result['reason'] = 'original_log_scan_limit'
                    return result
                # Match the same visible diagnostics as OriginalLog excerpts;
                # bounds above still count raw input, never normalized text.
                text = ANSI.sub('',text)
                test_phase |= bool(TEST_PHASE.search(text))
                metadata_command |= bool(METADATA_COMMAND.match(text))
                diagnostic = bool(DIAGNOSTIC.search(text))
                if diagnostic and (METADATA.search(text) or metadata_command and
                                   re.search(r'^\s*(?:E:|ERROR:)|\*\*\*.*\bError\b',text)):
                    if len(result['metadata_diagnostics']) < 2:
                        result['metadata_diagnostics'].append({'line':index,'text':text[:300]})
                test_failed = TEST_FAILURE.search(text) and not re.search(r'#\s*(?:TODO|SKIP)\b',text,re.I)
                if TIMEOUT.search(text) or test_failed or test_phase and RUNTIME_FAILURE.search(text):
                    if len(result['runtime_failures']) < 2:
                        result['runtime_failures'].append({'line':index,'text':text[:300]})
        result['complete_scan'] = True
        result['log_version'] = original_log.version
    except (OSError, ValueError, UnicodeError, KeyError):
        result['reason'] = 'original_log_unavailable'
    return result


def inspect_patch_metadata_effect(changes, *, original_log=None, check_time=lambda: None):
    """Only all-preamble candidates with an actual runtime failure are blocked."""
    if not changes or len(changes) > MAX_PATCHES:
        return [], [], []
    records = []
    for change in changes:
        check_time()
        path = PurePosixPath(change.path)
        if (path.is_absolute() or '..' in path.parts or path.parts[:2] != ('debian','patches')
                or path.name == 'series'):
            return [], [], []
        before, after = patch_payload(change.before), patch_payload(change.after)
        if before is None or after is None:
            return [], [{'path':change.path,'reason':'maintenance_patch_payload_boundary_not_proven'}], []
        if before[1] != after[1] or before[0] == after[0]:
            return [], [], []
        records.append({'path':change.path,'payload_sha256':hashlib.sha256(before[1]).hexdigest(),
                        'payload_bytes':len(before[1]),'payload_bytes_unchanged':True})
    evidence = runtime_failure_evidence(original_log,check_time)
    if not evidence['complete_scan'] or not evidence['runtime_failures'] or evidence['metadata_diagnostics']:
        reason = ('original_metadata_diagnostic_may_require_preamble_edit' if evidence['metadata_diagnostics'] else
                  'original_runtime_failure_not_established' if evidence['complete_scan'] else evidence.get('reason','original_log_unavailable'))
        return [], [{'reason':reason,'paths':[record['path'] for record in records]}], []
    issue = {'path':records[0]['path'],'type':ISSUE_TYPE,'classification':'repair_incomplete',
             'reason':'only_patch_preamble_changed_while_all_diff_payload_bytes_are_identical',
             'hint':'The original log reports a runtime/test failure, but only maintenance-patch narrative changed. '
                    'Apply a supported effective source/configuration or real diff change, or report the concrete blocker as unresolved. '
                    'A description of a repair does not implement it.',
             'evidence':{'original_failure':evidence,'changed_patches':records}}
    return [issue], [], []
