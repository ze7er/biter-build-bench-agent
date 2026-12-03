"""Current-log interface locations and narrow source counterexamples.

Only source/log facts; no package identities, repair templates or compiler run.
"""
from collections import Counter
from pathlib import PurePosixPath
import hashlib,re
from src.analysis.original_log import OriginalLog

def original_sites(box):
    cached=getattr(box,'_interface_sites',None)
    if cached is not None:return cached
    source=box.original_log or OriginalLog.from_text(box.log,box.budget.check_time)
    sites=[];pending=None;array=False;recent=[];seen_locations=set();diagnostics={}
    for row in source.iter_line_excerpts():
        text=row['text'];number=row['number']
        code=re.search(r'error\[(E0308|E0599|E0600)\]',text)
        if code:pending=(code[1],number);recent=[]
        elif re.match(r'error(?:\[|:)',text):pending=None
        if pending and pending[0] in {'E0308','E0599'} and number-pending[1]<80:
            diagnostics.setdefault(pending[1],[]).append(text[:500])
        array |= '-Werror=array-parameter' in text
        if re.search(r'error:.*(?:incompatible.pointer|invalid operands.*binary)',text):
            loc=re.search(r'([^\s:]+\.[ch]):(\d+)(?::\d+)?:',text)
            if loc:
                key=('c-pointer',loc[1],int(loc[2]))
                if key not in seen_locations:
                    sites.append(dict(code=key[0],path=key[1],line=key[2],log_line=number));seen_locations.add(key)
        location=re.search(r'-->\s+([^:\s]+\.rs):(\d+)',text)
        secondary=bool(pending and pending[0]=='E0308' and any('note: expected' in t for t in recent[-2:]))
        if pending and location and (number-pending[1]<7 or secondary):
            key=(pending[0],location[1],int(location[2]))
            if key not in seen_locations:
                sites.append(dict(code=pending[0],path=location[1],line=int(location[2]),log_line=pending[1]));seen_locations.add(key)
        recent.append(text);recent=recent[-3:]
        if '-Werror=array-parameter' in text:
            loc=re.search(r'([^\s:]+\.[ch]):(\d+)',text)
            if loc:sites.append(dict(code='array-parameter',path=loc[1],line=int(loc[2]),log_line=number))
        if len(sites)>=1000:break
    result=[]
    for site in sites:
        # Absolute build paths may contain a package prefix: suffix resolution
        # is confined to actual repository files and never reads host headers.
        parts=PurePosixPath(site['path']).parts
        for i in range(len(parts)):
            relative='/'.join(parts[i:])
            try:
                if box.path(relative).is_file():
                    row=dict(site,path=relative);text=box.read(relative)
                    diagnostic='\n'.join(diagnostics.get(site['log_line'],[]))
                    missing=re.search(r'no method named `([^`]+)`',diagnostic)
                    row['original_missing_method']=missing[1] if missing and site['code']=='E0599' else None
                    row['original_pointer_sign_mismatch']=bool(re.search(r'expected[^`]*`\*(?:const|mut) u8`[\s\S]{0,150}found[^`]*`\*(?:const|mut) i8`',diagnostic))
                    lines=text.splitlines();row['original_line']=lines[site['line']-1] if site['line']<=len(lines) else ''
                    result.append(row);break
            except (ValueError,OSError):continue
    box._interface_sites=result
    return result

def _c_signatures(text):
    signatures={}
    text=re.sub(r'/\*.*?\*/|//[^\n]*',lambda m:'\n'*m[0].count('\n'),text,flags=re.S)
    for m in re.finditer(r'(?m)^\s*(?:void|int|unsigned|size_t|u?int\d+_t)\s+(\w+)\s*\(([^{};()]*)\)\s*([;{])',text):
        params=[]
        for p in m[2].split(','):
            p=p.strip()
            a=re.fullmatch(r'((?:const\s+)?\w+)\s+(\w+)\s*\[\s*([^\[\]]+)\s*\]',p)
            b=re.fullmatch(r'((?:const\s+)?\w+)\s*\*\s*(\w+)',p)
            params.append((a[1],a[3].strip(),'array') if a else (b[1],None,'pointer') if b else None)
        signatures[m[1]]=dict(params=params,line=text.count('\n',0,m.start()+len(m[0])-len(m[0].lstrip()))+1,kind=m[3])
    return signatures

def active_cmake_membership(box, path):
    """Literal OBJECT membership in a target actually present in the original log."""
    source=box.original_log or OriginalLog.from_text(box.log,box.budget.check_time)
    targets=getattr(box,'_original_cmake_targets',None)
    if targets is None:
        targets=set()
        for row in source.iter_line_excerpts():
            targets.update(re.findall(r'CMakeFiles/([A-Za-z0-9_.+-]+)\.dir/',row['text']))
        box._original_cmake_targets=targets
    current=box.path(path).parent
    for _ in range(8):
        cmake=current/'CMakeLists.txt'
        if cmake.is_file():
            name=cmake.relative_to(box.root).as_posix();text=box.read(name)
            for m in re.finditer(r'add_library\s*\(\s*([\w.+-]+)\s+OBJECT\s+([^()]*)\)',text,re.I):
                if m[1] not in targets:continue
                for token in m[2].split():
                    if '$' in token or token.startswith('#'):continue
                    if (current/token).resolve()==box.path(path).resolve():
                        return dict(path=name,line=text.count('\n',0,m.start())+1,target=m[1],basis='literal OBJECT member; target observed in original log')
        if current==box.root:break
        current=current.parent
    return None

def unconditional(text,line,header=False):
    """Conservative preprocessing: only one conventional header guard ignored."""
    guard=re.match(r'\s*#\s*ifndef\s+(\w+)\s*\n\s*#\s*define\s+\1\b',text) if header else None
    depth=0
    for n,row in enumerate(text.splitlines(),1):
        if n>=line:break
        if re.match(r'\s*#\s*(if|ifdef|ifndef)\b',row):depth+=1
        elif re.match(r'\s*#\s*endif\b',row):depth-=1
    return depth==(1 if guard else 0)

def sibling_directories(box,sites):
    """Candidates in the same literal build family, with no enabled-state claim."""
    result={}
    for site in sites:
        if site['code']!='array-parameter':continue
        member=active_cmake_membership(box,site['path'])
        if not member:continue
        base=box.path(member['path']).parent;text=box.read(member['path'])
        for m in re.finditer(r'add_library\s*\(\s*([\w.+-]+)\s+OBJECT\s+([^()]*)\)',text,re.I):
            for token in m[2].split():
                if '$' in token or not token.endswith('.c'):continue
                try:
                    candidate=(base/token).resolve().relative_to(box.root).as_posix()
                    if not box.path(candidate).is_file():continue
                except (ValueError,OSError):continue
                directory=str(PurePosixPath(candidate).parent)
                if directory not in result and len(result)<120:
                    result[directory]=dict(cmake=member['path'],line=text.count('\n',0,m.start())+1,target=m[1],
                        enabled='unknown; inspect configuration and original configure options',
                        condition_variable=(re.search(r'^\s*if\(\s*(\w+)\s*\)\s*$',text[:m.start()].rstrip().split('\n')[-1]).group(1)
                            if re.search(r'^\s*if\(\s*(\w+)\s*\)\s*$',text[:m.start()].rstrip().split('\n')[-1]) else None))
    return result

def family_options(box,siblings):
    """Read-only literal option definitions and surrounding conditions, no evaluator."""
    variables={v['condition_variable'] for v in siblings.values() if v.get('condition_variable')}
    if not variables:return []
    from src.analysis.source_adapter import walk_files
    definitions={}
    for path in walk_files(box.root):
        if path.name!='CMakeLists.txt' and path.suffix!='.cmake':continue
        box.budget.check_time();name=path.relative_to(box.root).as_posix();text=box.read(name)
        for m in re.finditer(r'(?im)^\s*(?:option|cmake_dependent_option)\s*\(\s*(\w+)\s+([^\n]*)',text):
            definitions.setdefault(m[1],[]).append((name,text.count('\n',0,m.start()+len(m[0])-len(m[0].lstrip()))+1,m[2]))
    selected=[];seen=set()
    for _ in range(4):
        more=set()
        for var in sorted(variables-seen):
            seen.add(var)
            for path,line,body in definitions.get(var,[]):
                selected.append(dict(path=path,line=line,variable=var))
                more.update(re.findall(r'"([A-Za-z_]\w*)"',body))
        variables|=more
    grouped={}
    for row in selected:
        grouped.setdefault(row['path'],[]).append(row)
    result=[];remaining=10000
    for path,rows in sorted(grouped.items()):
        lines=box.read(path).splitlines();ranges=[]
        for row in sorted(rows,key=lambda r:r['line']):
            start=max(1,row['line']-8);end=min(len(lines),row['line']+4)
            if ranges and start<=ranges[-1][1]+1:ranges[-1][1]=max(end,ranges[-1][1])
            else:ranges.append([start,end])
        for start,end in ranges:
            text='\n'.join(lines[start-1:end])
            if len(text)>remaining:continue
            remaining-=len(text);result.append(dict(path=path,start_line=start,end_line=end,text=text,
                semantics='Original repository option declarations and guards; inspect dependencies and original -D overrides before deciding enablement.'))
    return result

def unchanged_sites(box,sites):
    """Original diagnostic statements still present; not proof of an error."""
    rows=[];seen=set()
    for site in sites:
        if site['code'] not in {'E0308','E0599','c-pointer'}:continue
        old=site['original_line'].strip()
        if len(old)<8:continue
        for n,line in enumerate(box.read(site['path']).splitlines(),1):
            if line.strip()!=old or (site['path'],n) in seen:continue
            seen.add((site['path'],n))
            rows.append(dict(type='original_interface_statement_still_present',path=site['path'],line=n,
                code=site['code'],log_line=site['log_line'],text=line[:400],
                original_pointer_sign_mismatch=site.get('original_pointer_sign_mismatch',False),
                original_missing_method=site.get('original_missing_method'),
                hint='Trace this original diagnostic with its current declarations and receiver. A changed shared provider can resolve an unchanged call, but a cast, callback, output pointer or container may have its own independent type constraint.'))
    rows.sort(key=lambda r:(not bool(re.search(r'\*(?:const|mut)\s+i8\b',r['text'])),r['path'],r['line']))
    return rows

def inspect(box):
    sites=original_sites(box);issues=[];observations=[]
    counts=Counter(s['path'] for s in sites)
    for site in sites:
        if site['code']!='E0600':continue
        old=re.search(r'\bconst\s+(\w+)\s*:.*\bc_char\s*=\s*-\d+',site['original_line'])
        if not old:continue
        current=box.read(site['path'])
        # The same declaration was actually diagnosed as unsigned negation in
        # the original target invocation. Do not infer it from host architecture.
        for n,line in enumerate(current.splitlines(),1):
            if re.search(r'\bconst\s+'+re.escape(old[1])+r'\s*:.*\bc_char\s*=\s*-\d+',line):
                issues.append(dict(type='original_negative_c_char_unresolved',path=site['path'],line=n,
                    symbol=old[1],log_line=site['log_line'],hint='The same original E0600 constant still has negative c_char. Determine its actual signedness/width, including signed minima versus wide unsigned maxima; cover all original modules.'))
    directories={str(PurePosixPath(s['path']).parent) for s in sites if s['code']=='array-parameter'}
    siblings=sibling_directories(box,sites)
    directories.update(siblings)
    for directory in sorted(directories):
        parent=box.root/directory
        for c in sorted(parent.glob('*.c')):
            h=c.with_suffix('.h')
            if not h.is_file():continue
            name=c.relative_to(box.root).as_posix();header=h.relative_to(box.root).as_posix()
            body=box.read(name)
            if not re.search(r'#\s*include\s*"'+re.escape(h.name)+r'"',body):continue
            decl=_c_signatures(box.read(header));defs=_c_signatures(body)
            for symbol in sorted(decl.keys()&defs.keys()):
                a,b=decl[symbol],defs[symbol]
                if a['kind']!=';' or b['kind']!='{' or len(a['params'])!=len(b['params']):continue
                for idx,(x,y) in enumerate(zip(a['params'],b['params']),1):
                    if x and y and x[0]==y[0] and x!=y:
                        observations.append(dict(type='c_parameter_declaration_definition_difference',path=name,line=b['line'],header=header,
                            declaration_line=a['line'],symbol=symbol,parameter=idx,declaration=x,definition=y,
                            hint='Same directory as original array-parameter failure; confirm build membership and unify the real parameter contract. This comparison does not evaluate preprocessor branches or array macros.'))
    for observation in observations:
        membership=active_cmake_membership(box,observation['path'])
        if membership:observation['active_target_membership']=membership
        family=siblings.get(str(PurePosixPath(observation['path']).parent))
        if family:observation['same_build_family']=family
        if (family and not membership and observation['declaration'][2]!=observation['definition'][2]
                and unconditional(box.read(observation['path']),observation['line'])
                and unconditional(box.read(observation['header']),observation['declaration_line'],True)):
            from src.analysis.interface_scope import decision
            selected=decision(box,str(PurePosixPath(observation['path']).parent))
            if selected:observation['selection_review']=selected
            if not selected or selected['selection']=='enabled':
                issues.append({**observation,'type':'enabled_family_array_contract_unresolved' if selected else 'interface_family_scope_unreviewed',
                    'hint':('The selected enabled directory still has same-cause array/pointer differences; repair every counterpart.' if selected else
                        'Resolve this same-build family selection explicitly: inspect defaults, dependency guards and original configure overrides, then record_interface_scope. Unknown selection is a review gap, not proof of a compiler error. If enabled, reconcile all its matching declarations/definitions.')})
        if (membership and observation['declaration'][2]!=observation['definition'][2]
                and unconditional(box.read(observation['path']),observation['line'])
                and unconditional(box.read(observation['header']),observation['declaration_line'],True)):
            issues.append({**observation,'type':'active_target_array_contract_unresolved',
                'hint':'Array/pointer declaration mismatch remains in the same observed build target. This is a current contract omission; reconcile the actual header/definition, retaining qualifiers and ABI. Static source finding, not a compiler run.'})
    # A tuple field changed to c_char cannot be returned unchanged as *const i8
    # on a target whose original diagnostics explicitly show the u8/i8 mismatch.
    unsigned_char=any(s['code']=='E0308' for s in sites) and box.target_arch in {'aarch64','arm64'} and box.target_os=='linux'
    if unsigned_char:
        for path in box.modified_paths():
            if not path.endswith('.rs'):continue
            text=box.read(path)
            for m in re.finditer(r'pub struct\s+(\w+)(?:<[^>]+>)?\s*\(\s*\*const\s+(?:::)?(?:\w+::)*c_char\b',text):
                for impl in re.finditer(r'impl(?:<[^>]+>)?\s+'+re.escape(m[1])+r'(?:<[^>]+>)?\s*\{',text):
                    # Constrain to the first inherent impl and ordinary as_ptr
                    # with direct self.0 return; other syntax remains unknown.
                    rest=text[impl.end():]
                    f=re.search(r'pub fn as_ptr\(&self\)\s*->\s*\*const i8\s*\{\s*self\.0\s*\}',rest)
                    if f:issues.append(dict(type='ffi_tuple_field_return_mismatch',path=path,line=text.count('\n',0,impl.end()+f.start())+1,
                        hint='Tuple field is *const c_char but this method directly returns it as *const i8. Reconcile the declaration, getter, constructors and callers under the target C char ABI.'))
    unchanged=unchanged_sites(box,sites)
    from src.analysis.interface_boundary_review import gaps
    issues.extend(gaps(box,unchanged))
    from src.analysis.method_replacement import gaps as method_gaps
    issues.extend(method_gaps(box,unchanged))
    from src.analysis.compiled_dependency_contracts import gaps as compiled_dependency_gaps
    issues.extend(compiled_dependency_gaps(box))
    from src.analysis.followup_build import unchanged_emitter_issue, generated_header_issues
    issues.extend(unchanged_emitter_issue(box,unchanged))
    issues.extend(generated_header_issues(box))
    issues=list({(i['type'],i['path'],i['line']):i for i in issues}.values())
    report=dict(scope='current_log_interface_coverage',status='source_error' if issues else 'observed' if sites else 'not_applicable',
        original_diagnostic_count=len(sites),original_files=[dict(path=p,diagnostics=n) for p,n in sorted(counts.items())],
        issues=issues,related_signatures=observations,unchanged_original_sites=unchanged,
        same_build_family_directories=siblings,family_configuration_source=family_options(box,siblings),target_build='not_run',
        limitations='Only original-log locations, literal declarations and narrow direct-return forms. Unchanged paths are not automatically errors; include/cfg reachability and complete ABI semantics need source review.')
    from src.analysis.interface_ledger import ledger
    accounting=ledger(box,sites,report)
    report['ledger']={k:v for k,v in accounting.items() if k!='items'}
    box._interface_ledger_rows=accounting['items']
    from src.analysis.preprocessor_consumers import inspect_consumers
    consumers=inspect_consumers(box)
    if consumers['status']!='not_applicable':
        report['preprocessor_consumers']=consumers
        from src.analysis.preprocessor_consumers import scope_gaps
        gaps=scope_gaps(box,consumers)
        report['issues'].extend(gaps)
        if gaps:report['status']='source_error'
        if report['status']=='not_applicable':report['status']='observed'
    return report

def summary(box):
    report=inspect(box)
    return {**{k:v for k,v in report.items() if k not in {'issues','related_signatures','unchanged_original_sites'}},
        'unchanged_original_site_count':len(report['unchanged_original_sites']),
        'unchanged_original_sites':report['unchanged_original_sites'][:3],
        'issue_count':len(report['issues']),'issues':report['issues'][:3],
        'related_signature_count':len(report['related_signatures']),'related_signatures':report['related_signatures'][:3],
        'next_tool':'inspect_interface_contracts',
        'instruction':'Sibling targets in the same build are NOT automatically independent later-stage work. Inspect their enable conditions and original configure overrides; reconcile same-cause enabled variants. Account for every original diagnostic file and the same-cause declaration family. Use the paged tool for remaining source facts; a partial patch is not complete. Do not invent independent later-stage work.'}
