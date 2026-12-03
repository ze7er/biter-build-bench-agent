"""Explicit, versioned review of unchanged original pointer diagnostic sites.

A review gap is not a new compiler diagnosis. Model decisions remain labelled.
"""
import hashlib,re
from src.tools.errors import ToolFailure


def current_review(box,path,line):
    record=getattr(box,'_interface_boundary_reviews',{}).get((path,line))
    if not record:return None
    for p,h in record['versions'].items():
        if not box.path(p).is_file() or hashlib.sha256(box.read(p).encode()).hexdigest()!=h:return None
    return record


def family_candidates(box,sites):
    paths={s['path'] for s in sites if s['code']=='E0308' and s.get('original_pointer_sign_mismatch')}
    rows=[]
    for path in sorted(paths):
        for n,text in enumerate(box.read(path).splitlines(),1):
            if text.lstrip().startswith('//') or not re.search(r'\*(?:const|mut)\s+i8\b',text):continue
            rows.append(dict(path=path,line=n,code='E0308',text=text[:400],
                original_pointer_sign_mismatch=True,origin='same_file_pointer_family_not_individual_diagnostic'))
    return rows


def gaps(box,unchanged):
    from src.analysis.interface_coverage import original_sites
    candidates={(r['path'],r['line']):r for r in family_candidates(box,original_sites(box))}
    candidates.update({(r['path'],r['line']):r for r in unchanged if r.get('original_pointer_sign_mismatch')})
    return [dict(r,type='original_pointer_boundary_unreviewed',
        hint='This original diagnostic file still has a fixed i8 pointer in its same-cause interface family. This line may be a declaration/callback/output variable rather than the emitted argument location. Trace its current receiver and C type; repair the mismatch or record_interface_boundary_review with source evidence of legitimate signed-byte use or an intermediate cast. Literal matches are review gaps, NOT proof every i8 pointer is wrong. Preserve true int8_t buffers, ownership, length and constness.')
        for r in candidates.values() if r['code']=='E0308' and r.get('original_pointer_sign_mismatch') and re.search(r'\*(?:const|mut)\s+i8\b',r['text'])
        and not current_review(box,r['path'],r['line'])]


def record_review(box,path,lines,reason,evidence):
    from src.analysis.interface_coverage import original_sites,unchanged_sites
    path=box.path(path).relative_to(box.root).as_posix()
    rows=unchanged_sites(box,original_sites(box))+family_candidates(box,original_sites(box))
    candidates={r['line'] for r in rows
        if r['path']==path and r['code']=='E0308' and re.search(r'\*(?:const|mut)\s+i8\b',r['text'])}
    if not lines or len(lines)>20 or not set(lines)<=candidates or not 40<=len(reason)<=1400:
        raise ValueError('Identify actual remaining original pointer lines and explain their current receiver compatibility.')
    if not 1<=len(evidence)<=4:raise ValueError('Cite 1..4 current argument and receiver source ranges.')
    versions={};citations=[];covered=set()
    for raw in evidence:
        row=raw.model_dump() if hasattr(raw,'model_dump') else raw
        p=box.path(row['path']).relative_to(box.root).as_posix();text=box.read(p)
        start,end=row['start_line'],row['end_line'];h=hashlib.sha256(text.encode()).hexdigest()
        if not 1<=start<=end<=len(text.splitlines()) or end-start>=120:raise ValueError('Invalid source range.')
        if not any(k[0]==p and v['version']==h[:20] and k[1]<=start and v.get('next_line',k[1])>end for k,v in box.recent_reads.items()):
            raise ToolFailure('interface_boundary_source_not_read','Read these exact current source ranges first.',details={'path':p})
        versions[p]=h;citations.append(dict(path=p,start_line=start,end_line=end))
        if p==path:covered.update(n for n in lines if start<=n<=end)
    if covered!=set(lines):raise ValueError('Evidence must include every reviewed argument line as well as receiver reasoning.')
    record=dict(reason=reason,evidence=citations,versions=versions,provenance='model_contract_assessment_not_compiler_proof')
    records=getattr(box,'_interface_boundary_reviews',{})
    for n in lines:records[path,n]=record
    box._interface_boundary_reviews=records
    return dict(path=path,lines=lines,**record,target_build='not_run')
