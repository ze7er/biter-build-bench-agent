"""Versioned accounting of original diagnostics and same-cause source facts.

States describe source evidence only. Changed text does not prove compilation.
"""
from collections import Counter, defaultdict
import hashlib, json, re


def identity(row):
    keys=('code','path','line','symbol','parameter')
    return hashlib.sha256(json.dumps({k:row.get(k) for k in keys},sort_keys=True).encode()).hexdigest()[:16]


def ledger(box, sites, report):
    initial=getattr(box,'_interface_ledger_initial',None)
    if initial is None:
        initial={identity(s):dict(s,origin='original_diagnostic') for s in sites}
        box._interface_ledger_initial=initial
    for row in report['related_signatures']:
        # Do not let disappearing differences disappear from the account.
        key=identity({**row,'line':0})
        initial.setdefault(key,dict(row,origin='same_build_signature'))
    by_path=defaultdict(list)
    for issue in report['issues']:by_path[issue['path']].append(issue)
    differences={(r['path'],r['symbol'],r['parameter']) for r in report['related_signatures']}
    lines={p:box.read(p).splitlines() for p in {v['path'] for v in initial.values()} if box.path(p).is_file()}
    rows=[]
    for key,old in initial.items():
        current=lines.get(old['path'],[])
        if old['origin']=='same_build_signature':
            remaining=(old['path'],old['symbol'],old['parameter']) in differences
            state='signature_difference_remaining' if remaining else 'signature_difference_removed'
        elif old.get('code')=='E0600':
            symbol=re.search(r'pub const (\w+)',old.get('original_line',''))
            remaining=any(i.get('symbol')==(symbol[1] if symbol else None) for i in by_path[old['path']])
            state='known_error_remaining' if remaining else 'original_negation_removed'
        else:
            unchanged=old.get('original_line','').strip() in {line.strip() for line in current}
            state='unchanged_site_needs_contract_review' if unchanged else 'source_changed_needs_review'
        rows.append(dict(id=key,path=old['path'],original_line=old['line'],code=old.get('code'),
            symbol=old.get('symbol'),parameter=old.get('parameter'),state=state,
            source_excerpt=old.get('original_line','') if isinstance(old.get('original_line'),str) else '',
            origin=old['origin']))
    per_file=[]
    for path in sorted(lines):
        group=[r for r in rows if r['path']==path]
        per_file.append(dict(path=path,total=len(group),states=dict(Counter(r['state'] for r in group)),
            currently_modified=path in box.modified_paths(),
            literal_i8_pointer_lines=sum(bool(re.search(r'\*(?:const|mut)\s+i8\b',line)) for line in lines[path]),
            known_errors=len(by_path[path]),file_version=hashlib.sha256('\n'.join(lines[path]).encode()).hexdigest()[:20]))
    snapshot=hashlib.sha256(json.dumps(per_file,sort_keys=True).encode()).hexdigest()[:20]
    return dict(total=len(rows),known_error_count=len(report['issues']),files=per_file,items=rows,snapshot=snapshot,
        instruction='Account for ALL files, not the first displayed errors. Signature differences require build-selection evidence. Changed or unchanged call text alone is not proof of repair; verify the producer/consumer contract. Negative-constant removal is source evidence, not target execution.')
