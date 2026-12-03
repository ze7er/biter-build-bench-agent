"""Bounded static questions about zero-test processes and the actual patch.

No compiler, preprocessor, build or repository code is executed. Recognizing a
literal TEST/TEST_F body is a lexical clue, never binary equivalence or a veto.
"""
from __future__ import annotations
from bisect import bisect_right
from itertools import accumulate
import difflib
import hashlib
import json
from pathlib import PurePosixPath
import re
import shlex

from src.analysis.c_lexical import RAW, C_SUFFIXES

TEST = re.compile(r'\b(TEST|TEST_F)\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\)\s*\{')
ACTION = ('The original process ran zero internal tests, while the cumulative edits are inside literal test bodies. '
          'An invocation in an unexecuted body does not explain this process failure. Reconcile the patch with these '
          'log lines: identify any supported initialization, shutdown, registration or linkage effect; otherwise '
          'reconsider the causal path. Use source and the original log only; no target run is available this round.')


def visible_code(text):
    """Preserve offsets; reject unsupported lexical boundaries rather than guess."""
    if len(text) > 512_000 or re.search(r'\\\r?\n', text):
        raise ValueError('source_size_or_line_splice_unsupported')
    out, i = [], 0
    while i < len(text):
        start = i
        raw = RAW.match(text, i)
        if raw and (i == 0 or not (text[i-1].isalnum() or text[i-1] == '_')):
            end = text.find(')' + raw[1] + '"', raw.end())
            if end < 0: raise ValueError('raw_string_boundary_unknown')
            i = end + len(raw[1]) + 2
            fill = 'x'
        elif text.startswith(('//', '/*'), i):
            block = text.startswith('/*', i)
            end = text.find('*/' if block else '\n', i+2)
            if end < 0 and block: raise ValueError('comment_boundary_unknown')
            i = len(text) if end < 0 else end + (2 if block else 0)
            fill = ' '
        elif text[i] in {'"', "'"}:
            # Numeric apostrophes are deliberately unsupported by this small aid.
            if text[i] == "'" and i and text[i-1].isalnum():
                raise ValueError('numeric_separator_unsupported')
            quote = text[i]; i += 1
            while i < len(text) and text[i] != quote and text[i] != '\n':
                i += 2 if text[i] == '\\' else 1
            if i >= len(text) or text[i] != quote: raise ValueError('literal_boundary_unknown')
            i += 1; fill = 'x'
        else:
            out.append(text[i]); i += 1; continue
        out.append(re.sub(r'[^\n]', fill, text[start:i]))
    return ''.join(out)


def bodies(text):
    code = visible_code(text)
    if re.search(r'^\s*#\s*(?:define|undef)\s+TEST(?:_F)?\b', code, re.M):
        raise ValueError('test_macro_redefined')
    # Exclude preprocessing directives from body recognition and brace matching.
    masked = re.sub(r'(?m)^[ \t]*#[^\n]*', lambda m: ' ' * len(m[0]), code)
    starts = [0] + [m.end() for m in re.finditer('\n', code)]
    rows = []
    for m in TEST.finditer(masked):
        opening = m.end()-1; depth = 1; end = opening+1
        while end < len(masked) and depth:
            depth += (masked[end] == '{') - (masked[end] == '}'); end += 1
        if depth: raise ValueError('test_body_boundary_unknown')
        if re.search(r'(?m)^\s*#', code[opening+1:end-1]):
            raise ValueError('directives_inside_test_body_unsupported')
        guards = []
        for number, line in enumerate(code[:m.start()].splitlines(), 1):
            directive = re.match(r'\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)', line)
            if not directive: continue
            op = directive[1]
            if op in {'if', 'ifdef', 'ifndef'}: guards.append((number, line.strip()[:120]))
            elif op == 'endif':
                if guards: guards.pop()
            elif guards: guards[-1] = (number, line.strip()[:120])
        rows.append(dict(start=opening+1, end=end-1, test=m[2]+'.'+m[3],
                         declaration_line=bisect_right(starts, m.start()),
                         guard=guards[-1] if guards else None))
    return rows


def changed_regions(before, after):
    old, new = bodies(before), bodies(after)
    a, b = before.splitlines(True), after.splitlines(True)
    offsets = lambda rows: [0] + list(accumulate(map(len, rows)))
    aa, bb = offsets(a), offsets(b)
    edits = [x for x in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if x[0] != 'equal']
    if len(edits) > 24: raise ValueError('edit_count_limit')
    result = []
    for _, lo, hi, start, end in edits:
        # Require both sides, including insertion/deletion anchors, inside the
        # same literal test body. Whole-test removal/registration stays unknown.
        left = next((r for r in old if r['start'] <= aa[lo] <= aa[hi] <= r['end']), None)
        right = next((r for r in new if r['start'] <= bb[start] <= bb[end] <= r['end']), None)
        if not left or not right or left['test'] != right['test']:
            raise ValueError('change_outside_supported_test_body')
        item = dict(test=left['test'], before_lines=[lo+1, hi] if hi>lo else None,
                           after_lines=[start+1, end] if end>start else None,
                           declaration_line=left['declaration_line'], guard=left['guard'],
                           conditional_activity='not_evaluated')
        if hi == lo: item['before_anchor_line'] = lo+1
        if end == start: item['after_anchor_line'] = start+1
        result.append(item)
    return result


def literal_owner(toolbox, path):
    """A direct CMake declaration is a clue, not a fully evaluated target graph."""
    source = PurePosixPath(path); matches = []
    for parent in list(source.parents)[:6]:
        cmake = (parent / 'CMakeLists.txt').as_posix()
        if not toolbox.path(cmake).is_file(): continue
        text = toolbox.read(cmake)
        if len(text) > 100_000 or re.search(r'#\[=*\[', text): continue
        text = re.sub(r'(?m)#[^\n]*', lambda m: ' '*len(m[0]), text)
        for match in re.finditer(r'(?im)^\s*add_executable\s*\(\s*([A-Za-z_]\w*)\s+([^()]{1,4096})\)', text):
            # No variable expansion, quoted/bracket arguments or generated paths.
            if re.search(r'[$"{}\[\]\\]', match[2]): continue
            names = match[2].split()
            if source.relative_to(parent).as_posix() in names:
                matches.append(dict(target=match[1], cmake=cmake,
                                    line=text.count('\n', 0, match.start(1))+1))
    return dict(status='literal_declaration' if len(matches)==1 else 'unknown',
                declarations=matches[:2], semantics='not_evaluated_build_graph')


def review_test_edits(toolbox, modified, max_chars=2600):
    result = dict(scope='static_zero_test_patch_relation', status='not_applicable',
                  blocking=False, failures=[], edits=[], limitations=[], omitted=0,
                  target_build='not_run', semantics='source_question_not_execution_or_equivalence_proof')
    failures = getattr(toolbox, 'original_test_failures', {}).get('failures', [])
    zeros = [f for f in failures if f.get('format') == 'ctest'
             and (f.get('internal_started') or {}).get('count') == 0]
    if not zeros or not modified: return result
    result['status'] = 'unknown'
    for f in zeros[:4]:
        try: executable = PurePosixPath(shlex.split(f.get('command', ''))[0]).name
        except (ValueError, IndexError): executable = None
        result['failures'].append(dict(number=f['number'], run=f.get('run'), executable=executable,
            command_line=f.get('command_line'), started=f['internal_started'],
            passed=f.get('internal_passed'), outcome_line=f['log_line'],
            diagnostic_line=(f.get('runtime_diagnostic') or {}).get('line')))
    result['omitted'] = max(0, len(zeros)-4)
    all_bodies = len(modified) <= 8
    for path in modified[:8]:
        toolbox.budget.check_time()
        try:
            if PurePosixPath(path).suffix not in C_SUFFIXES: raise ValueError('non_test_source_change')
            raw = toolbox.before.get(path)
            if raw is None: raise ValueError('original_source_unavailable')
            regions = changed_regions(raw.decode('utf-8'), toolbox.read(path))
            if not regions: raise ValueError('no_changed_body')
            result['edits'].append(dict(path=path, regions=regions[:2], omitted_regions=max(0,len(regions)-2),
                                        ownership=literal_owner(toolbox, path)))
        except (OSError, ValueError, UnicodeError) as exc:
            all_bodies = False
            # Exception text may include file contents; only fixed categories.
            reason = str(exc) if type(exc) is ValueError and re.fullmatch('[a-z_]+',str(exc)) else type(exc).__name__
            result['limitations'].append(dict(path=path, reason=reason))
    if all_bodies and result['edits']:
        result.update(status='needs_source_review', question=ACTION,
            ownership_note='A different executable declaration is not evidence of a shared runtime effect. Check shared dependencies; declarations and guards above are not evaluated.')
    result['omitted'] += max(0,len(modified)-8)
    while len(json.dumps(result, ensure_ascii=False)) > max_chars:
        if result['limitations']: result['limitations'].pop()
        elif len(result['edits']) > 1: result['edits'].pop()
        elif len(result['failures']) > 1: result['failures'].pop()
        elif result['edits']: result['edits'].pop()
        else: break
        result['omitted'] += 1
    return result


def record_test_edit_delivery(messages, trace, *, model_call):
    """Record actual final handler ToolMessage payloads, not just calculation."""
    for message in reversed(messages):
        if getattr(message, 'type', None) != 'tool' or getattr(message, 'name', None) != 'run_check': continue
        try: report = json.loads(message.content)['current_failure_review']['test_edit_coverage']
        except (TypeError, ValueError, KeyError): continue
        trace.append(dict(event='test_edit_coverage_delivery', model_call=model_call,
            tool_call_id=getattr(message, 'tool_call_id', None), status=report['status'],
            payload_sha256=hashlib.sha256(json.dumps(report,ensure_ascii=False,sort_keys=True).encode()).hexdigest(),
            failures=[f['number'] for f in report['failures']],
            edited_paths=[e['path'] for e in report['edits']], omitted=report['omitted'],
            question_present=bool(report.get('question')), semantics='included_in_handler_request_not_proof_of_model_use'))
        break
