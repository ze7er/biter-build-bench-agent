"""Bounded advisory evidence for the current failure; never execute repository code.

No heuristic here proves a behavioral fix. Give the model the original diagnostic
and a before/after excerpt together so it can look for an unchanged failing branch.
"""
from __future__ import annotations
import difflib
import itertools
import json
import re
from collections import Counter
from src.analysis.relative_modules import relative_module_paths
from src.analysis.runtime_evidence import runtime_context
from src.analysis.runtime_branch_review import review_runtime_branches
from src.analysis.test_failure_evidence import test_failure_context

def source_code_clues(lines):
    """Mask ordinary comments outside single/double quotes; lexical aid only.

    This is not a parser for every language or template quoting construct. The
    returned strings select ranges; excerpts always retain exact original text.
    """
    masked=[];block=False;pod=False
    for line in lines:
        if re.match(r'^=(?:pod|head\d|over|item|begin)\b',line):pod=True
        if pod:
            if re.match(r'^=cut\b',line):pod=False
            masked.append('');continue
        out=[];quote=None;i=0
        while i<len(line):
            if block:
                end=line.find('*/',i)
                if end<0:break
                block=False;i=end+2;continue
            char=line[i]
            if quote:
                out.append(char)
                if char=='\\' and i+1<len(line):
                    out.append(line[i+1]);i+=2;continue
                if char==quote:quote=None
                i+=1;continue
            if char in "'\"":quote=char;out.append(char);i+=1;continue
            if line.startswith('/*',i):block=True;i+=2;continue
            if char=='#':
                # Keep C/C++ directives and Rust attributes as possible code.
                # Ambiguous language constructs remain clues, not parsed facts.
                directive=re.match(r'#\s*(?:if|ifdef|ifndef|elif|else|endif|define|include|undef|pragma|error|warning|line)\b|#\s*!?\[',line[i:])
                if not ''.join(out).strip() and directive:
                    out.append(char);i+=1;continue
                break
            if line.startswith('//',i):break
            out.append(char);i+=1
        masked.append(''.join(out))
    return masked

def causal_source_context(toolbox, modified, max_chars=2000):
    """Line-numbered lexical clues only; never evaluate source or infer a fix."""
    result = {'scope': 'bounded_current_source_clues', 'status': 'not_established',
              'excerpts': [], 'omitted': 0, 'truncated': False,
              'limitations': 'Selected by edit proximity and previously read ranges. Not a complete call chain or execution proof; read omitted source as needed.'}
    cache = {};code_cache={}
    def read(path):
        if path not in cache:
            cache[path] = toolbox.read(path).splitlines()
        return cache[path]
    per_excerpt=max(0,min(780,(max_chars-len(json.dumps(result,ensure_ascii=False))-80)//2))
    def excerpt(path, lines, anchor, lo, hi, reason):
        if not lo<=anchor<hi:return
        wanted_start=max(lo,anchor-3);wanted_end=min(hi,anchor+7)
        def build(start,end):
            rows=[{'number':i+1,'text':lines[i][:240]} for i in range(start,end)]
            return {'path':path,'start_line':start+1,'end_line':end,'anchor_line':anchor+1,
                    'reason':reason,'lines':rows,
                    'omitted_before':start-wanted_start,'omitted_after':wanted_end-end,
                    'truncated':start>wanted_start or end<wanted_end or any(len(lines[i])>240 for i in range(start,end))}
        # Start at the hit, never discard it to make room for preceding comments.
        start=anchor;end=anchor+1;item=build(start,end)
        if len(json.dumps(item,ensure_ascii=False))>per_excerpt:
            result['omitted']+=1;result['truncated']=True;return
        left_open=True;right_open=True
        for distance in range(1,10):
            for side in ('left','right'):
                if side=='left':
                    if not left_open or start<=wanted_start:continue
                    trial=build(start-1,end)
                else:
                    if not right_open or end>=wanted_end:continue
                    trial=build(start,end+1)
                if len(json.dumps(trial,ensure_ascii=False))<=per_excerpt:
                    item=trial;start=item['start_line']-1;end=item['end_line']
                elif side=='left':left_open=False
                else:right_open=False
        result['excerpts'].append(item)
    identifiers=set()
    for path in modified[:1]:
        try:
            lines=read(path);raw=toolbox.before.get(path)
            before=raw.decode('utf-8',errors='replace').splitlines() if raw is not None else []
        except (OSError,ValueError,UnicodeError):
            continue
        edits=[x for x in difflib.SequenceMatcher(None,before,lines,autojunk=False).get_opcodes() if x[0]!='equal']
        if not edits:continue
        _,a,b,c,d=edits[0]
        old_ids=Counter(re.findall(r'\b[A-Za-z_]\w{2,}\b','\n'.join(before[a:b])))
        new_ids=Counter(re.findall(r'\b[A-Za-z_]\w{2,}\b','\n'.join(lines[c:d])))
        changed_ids={name for name in old_ids.keys()|new_ids.keys() if old_ids[name]!=new_ids[name]}
        identifiers.update(changed_ids or old_ids.keys()|new_ids.keys())
        excerpt(path,lines,min(c,max(0,len(lines)-1)),0,len(lines),'edit_neighborhood')
    identifiers -= {'const','char','signed','unsigned','return','true','false','int','double','float','canonicalize'}
    identifiers=set(sorted(identifiers)[:16])
    suites=[str(f.get('suite') or '') for f in getattr(toolbox,'original_test_failures',{}).get('failures',[])]
    candidates=[]
    for (path,start,count),info in getattr(toolbox,'recent_reads',{}).items():
        is_test=any(s and (path==s or path.endswith('/'+s)) for s in suites)
        if not is_test and path not in modified:continue
        try:lines=read(path)
        except (OSError,ValueError,UnicodeError):continue
        if path not in code_cache:code_cache[path]=source_code_clues(lines)
        code=code_cache[path]
        lo=max(0,start-1);hi=min(len(lines),info.get('next_line',start+count)-1)
        if hi<=lo:continue
        anchors=[]
        for i in range(lo,hi):
            line=code[i]
            if not line.strip():continue
            if is_test:
                if re.match(r'\s*(?:use|import|from)\b',line):continue
                if re.search(r'\b(?:pdl|array|vector)\s*\(|\[\s*-?\d',line,re.I):
                    anchors.append((4,i))
                elif re.search(r'\b(?:input|data)\b.*=',line,re.I):anchors.append((2,i))
            else:
                names=[name for name in identifiers if re.search(r'\b'+re.escape(name)+r'\b',line)]
                if not names:continue
                assignment=any(re.search(r'\b'+re.escape(name)+r'\s*(?:=(?!=)|[+*/&|^-]=)',line) for name in names)
                score=4 if assignment else 2 if re.search(r'\b(?:if|else|for|while|return)\b',line) else 1
                anchors.append((score,i))
        if anchors:
            score,anchor=max(anchors,key=lambda x:(x[0],-x[1]))
            candidates.append((is_test,score,path,anchor,lo,hi))
    # One input clue and one implementation clue; do not scan unread repositories.
    for is_test in (True,False):
        options=[c for c in candidates if c[0]==is_test]
        if options:
            _,_,path,anchor,lo,hi=max(options,key=lambda x:(x[1],-x[3]))
            excerpt(path,read(path),anchor,lo,hi,'previously_read_test_input' if is_test else 'previously_read_implementation')
    if len(result['excerpts'])>2:
        result['excerpts'].pop(0);result['omitted']+=1;result['truncated']=True
    while len(json.dumps(result,ensure_ascii=False))>max_chars and result['excerpts']:
        result['excerpts'].pop();result['omitted']+=1;result['truncated']=True
    result['truncated'] |= any(item['truncated'] for item in result['excerpts'])
    return result

def current_failure_review(toolbox, modified: list[str]) -> dict:
    failures = []
    for item in getattr(toolbox, 'current_failure_evidence', [])[:3]:
        failures.append({key: (str(value)[:240] if isinstance(value, str) else value)
                         for key, value in item.items() if key in {'category', 'path', 'source_line', 'text'}})
    changes = []
    for relative in modified[:4]:
        before = toolbox.before.get(relative)
        try:
            after = toolbox.read(relative)
        except (OSError, ValueError, UnicodeError):
            changes.append({'path': relative, 'excerpt_status': 'unavailable'})
            continue
        original = before.decode('utf-8', errors='replace') if before is not None else ''
        delta = difflib.unified_diff(original.splitlines(), after.splitlines(),
                                    fromfile='before/'+relative, tofile='after/'+relative, n=2)
        lines = list(itertools.islice(delta, 25))
        excerpt = '\n'.join(lines[:24])
        changes.append({'path': relative, 'diff_excerpt': excerpt[:600],
                        'truncated': len(lines)>24 or len(excerpt)>600})
    related = []
    paths = [str(f.get('path', '')) for f in failures] + modified[:4]
    for path in dict.fromkeys(paths):
        if not path:
            continue
        try:
            modules = relative_module_paths(toolbox.root, path, toolbox.read(path))
        except (OSError, ValueError, UnicodeError):
            continue
        if modules:
            related.append({'path': path, 'local_import_clues': modules[:4]})
    branch_check = review_runtime_branches(toolbox, modified)
    result = {'scope': 'current_invocation_failure', 'status': branch_check['status'] if branch_check['status']!='unknown' else 'not_established',
            'runtime_values': runtime_context(toolbox.build_evidence, max_chars=1600),
            'branch_check': branch_check,
            'semantics': 'source_review_aid_not_behavioral_verification',
            'reported_failures': failures,
            'original_test_failures': test_failure_context(getattr(toolbox, 'original_test_failures', {})),
            'causal_source_context': causal_source_context(toolbox, modified),
            'candidate_claims': [{'id': item['id'], 'description': item['description'][:300]}
                for item in list(toolbox.repair_progress.records.values())[:3]],
            'identity_review': 'Compare candidate claims with original test names/numbers and log lines. Correct contradictions. A different edited function requires source evidence of its call/shared implementation relationship; names alone do not prove success or failure.',
            'log_excerpt_if_unclassified': toolbox.log[-500:] if not failures else '',
            'changed_file_count': len(modified), 'changes': changes,
            'changes_omitted': max(0, len(modified)-len(changes)),
            'related_sources': related[:4],
            'review_action': 'Trace the reported assertion/error through the called dispatcher and controlling condition. Compare the SAME failing inputs before/after your edit, including their actual types and conversion/operation order. Identify the first value or predicate that changes the failing output; an unchanged erroneous value does not establish a repair. Verify claimed next operations and sibling behavior against source lines. Source clues may be incomplete; read missing ranges. Distinguish execution inputs from display values and cleanup timing. Continue or report unresolved when the mechanism is unsupported. No required ledger or extra audit.',
            'target_build': 'not_run', 'target_tests': 'not_run'}
    from src.analysis.scalar_paths import comparison_summary
    result['scalar_path_comparison'] = comparison_summary(toolbox)
    from src.core.source_model_review import review_summary
    result['source_model_review'] = review_summary(toolbox)
    from src.analysis.test_edit_coverage import review_test_edits
    result['test_edit_coverage'] = review_test_edits(toolbox, modified)
    result['truncated'] = False
    while len(json.dumps(result, ensure_ascii=False)) > 6000:
        result['truncated'] = True
        if result['related_sources']:
            result['related_sources'].pop()
        elif result['reported_failures']:
            result['reported_failures'].pop()
        elif result['candidate_claims']:
            result['candidate_claims'].pop()
        elif result['changes']:
            result['changes'].pop()
            result['changes_omitted'] += 1
        elif result['causal_source_context']['excerpts']:
            result['causal_source_context']['excerpts'].pop()
            result['causal_source_context']['omitted']+=1
            result['causal_source_context']['truncated']=True
        elif result['original_test_failures'].get('failures'):
            result['original_test_failures']['failures'].pop()
            result['original_test_failures']['omitted'] = result['original_test_failures'].get('omitted', 0) + 1
            result['original_test_failures']['truncated'] = True
        else:
            result['runtime_values']['logs'] = []
            break
    return result
