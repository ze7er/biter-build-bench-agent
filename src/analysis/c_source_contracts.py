"""Local C declaration order and retained frontend checks; no compiler execution."""
from pathlib import PurePosixPath
import re
from src.domains.portability.simd_inspection import uncomment, STRINGS
from src.domains.portability.policy import target_line_activity


def object_defines(text):
    return {m[1]:m for m in re.finditer(r'(?m)^\s*#\s*define\s+([A-Za-z_]\w*)[ \t]+1\s*$',uncomment(text))}


def include_sources(box,path,text):
    pending=[(path,text)];sources={};headers=set()
    while pending and len(sources)<50:
        name,raw=pending.pop()
        if name in sources:continue
        sources[name]=raw
        for match in re.finditer(r'(?m)^\s*#\s*include\s*([<"])([^>"\n]+)[>"]',uncomment(raw)):
            headers.add(match[2])
            from src.analysis.source_adapter import EXCLUDED
            inc=PurePosixPath(match[2])
            if inc.is_absolute() or '..' in inc.parts or any(part in EXCLUDED for part in inc.parts):continue
            roots=[PurePosixPath(name).parent,PurePosixPath('.')]
            for root in roots:
                relative=(root/inc).as_posix()
                target=box.path(relative)
                if target.is_file() and not target.is_symlink() and target.stat().st_size<=256000:
                    try:
                        pending.append((relative,box.read(relative)))
                    except (OSError,ValueError,UnicodeError):
                        pass
                    break
    return sources,headers


def target_defines(box,path,text):
    if hasattr(box,'literal_target_defines'):
        defines=dict(box.literal_target_defines())
    else:
        from src.domains.hardware.dependencies import literal_target_defines
        configs=[literal_target_defines(box.read(name)) for name in ('Makefile','Makefile.in') if box.path(name).is_file()]
        defines=dict(configs[0]) if configs and all(x==configs[0] for x in configs) else {}
    sources,_=include_sources(box,path,text)
    # A newly introduced private object macro whose first occurrence is its
    # definition can be resolved from a decidable target guard. External
    # configuration and previously present macro names retain normal unknowns.
    for _ in range(3):
        changed=False
        for name,raw in sources.items():
            saved=box.before.get(name)
            original=saved.decode(errors='replace') if saved is not None else box.read(name) if box.path(name).is_file() else ''
            before_names=object_defines(original)
            clean=uncomment(raw)
            local={k:v for k,v in object_defines(raw).items() if k not in before_names and
                   not k.startswith('__') and not re.search(r'\b'+re.escape(k)+r'\b',clean[:v.start()])}
            if not local:continue
            states={n:state for n,_,state in target_line_activity(raw,box.target_arch,box.budget.check_time,defines)}
            for key,item in local.items():
                number=clean.count('\n',0,item.start())+1
                state=states.get(number)
                if state is not None and key not in defines:
                    defines[key]=state;changed=True
        if not changed:break
    return defines


def active_text(box,path,text):
    defines=target_defines(box,path,text)
    return '\n'.join(line if state is True else '' for _,line,state in
                     target_line_activity(text,box.target_arch,box.budget.check_time,defines))


DECL=re.compile(r'(?m)^\s*(?:(?:extern|static|inline|__inline__|__inline|const)\s+)*'
    r'(?:unsigned\s+|signed\s+)?(?:void|char|short|int|long|float|double|size_t)'
    r'(?:\s+(?:long|int))?\s*\**\s+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:;|\{)')


def declaration_order(box,path,before,after):
    if not path.endswith(('.h','.c')) or re.search(r'\b(?:class|namespace)\b',uncomment(after)):
        return []
    if path in getattr(box,'imported_dependency_files',{}):
        return []
    declared=[item[1] for item in DECL.finditer(uncomment(after))]
    if not any(not re.search(r'\b'+re.escape(name)+r'\b',before) for name in declared):
        return []
    code=STRINGS.sub(lambda m:' '*len(m[0]),active_text(box,path,after))
    rows=[];continuation=False
    for row in code.splitlines(keepends=True):
        directive=continuation or row.lstrip().startswith('#')
        continuation=directive and row.rstrip().endswith(chr(92))
        rows.append(''.join('\n' if c=='\n' else ' ' for c in row) if directive else row)
    code=''.join(rows)
    declarations=list(DECL.finditer(code))
    issues=[]
    closure,_=include_sources(box,path,after)
    seen=set()
    for declaration in declarations:
        name=declaration[1]
        if name in seen:continue
        seen.add(name)
        if re.search(r'\b'+re.escape(name)+r'\b',before):
            continue
        # This checks only newly authored, explicitly local interfaces.
        call=re.search(r'\b'+re.escape(name)+r'\s*\(',code[:declaration.start()])
        if not call:
            continue
        other_declaration=any(re.search(r'\b'+re.escape(name)+r'\s*\(',uncomment(text))
                              for other,text in closure.items() if other!=path)
        if other_declaration:continue
        issues.append(dict(type='local_c_function_used_before_declaration',path=path,
            line=code.count('\n',0,call.start())+1,symbol=name,
            declaration_line=code.count('\n',0,declaration.start())+1,
            reason='The new local C function is called before its first visible declaration. A prototype later in the header does not declare an earlier inline wrapper call. Put the actual declarations before the wrappers that use them, preserving their full return and parameter types.'))
    return issues[:3]


def lost_frontends(box,path,before,after,files):
    if not path.endswith('.h') or not before:
        return []
    old=active_text(box,path,before)
    defines=target_defines(box,path,after)
    # A definition in an unresolved conditional branch is possible, not
    # evidence that an interface was removed. Report only proven absence.
    new='\n'.join(line if state is not False else '' for _,line,state in
                 target_line_activity(after,box.target_arch,box.budget.check_time,defines))
    pattern=r'(?m)^\s*#\s*define\s+([A-Za-z_]\w*)(\([^)]*\))?[ \t]+([^\n]+)'
    previous={m[1]:bool(m[2]) for m in re.finditer(pattern,old)}
    current={m[1] for m in re.finditer(pattern,new)}
    current.update(m[1] for m in DECL.finditer(new))
    missing={name:function for name,function in previous.items() if name not in current and
             not name.startswith('_') and (function or name.isupper())}
    if not missing:return []
    users={}
    for file in files[:1200]:
        if file.suffix!='.c' or file.stat().st_size>256000:continue
        relative=file.relative_to(box.root).as_posix()
        code=active_text(box,relative,box.read(relative))
        for name,function in missing.items():
            if re.search(r'(?m)^\s*#\s*define\s+'+re.escape(name)+r'\b',code):continue
            use=re.search(r'\b'+re.escape(name)+(r'\s*\(' if function else r'\b'),code)
            if use:users.setdefault(name,[]).append(dict(path=relative,line=code.count('\n',0,use.start())+1))
    if users:
        return [dict(type='edited_header_drops_active_frontend_interfaces',path=path,
            symbols=sorted(users),consumers={key:value[:2] for key,value in sorted(users.items())},
            reason='The original header supplied these frontend macros, and current C sources still consume them. The current target branch supplies neither those macros nor same-name function declarations. Guard the native implementation while keeping the shared frontend interface available to the replacement backend.')]
    return []


def missing_standard_declaration(box,path,text):
    if not path.endswith('.c'):return []
    code=active_text(box,path,text)
    sources,headers=include_sources(box,path,code)
    if re.search(r'\bstrerror\s*\(',STRINGS.sub('0',code)) and 'string.h' not in headers:
        explicit=any(re.search(r'\b(?:char|__typeof__)\s*\*+\s*strerror\s*\(',uncomment(raw)) for raw in sources.values())
        if not explicit:
            return [dict(type='standard_c_api_header_not_visible',path=path,symbol='strerror',
                required_header='string.h',
                reason='The new C source calls strerror(), whose declaration is provided by <string.h>, but that header or an explicit compatible declaration is absent from its bounded local include closure. Include the real API provider before calling it.')]
    return []


def function_bodies(text):
    code=uncomment(text);result={}
    masked=STRINGS.sub(lambda m:' '*len(m[0]),code)
    for declaration in DECL.finditer(code):
        if not declaration[0].endswith('{'):continue
        start=declaration.end();at=start;depth=1
        while at<len(masked) and depth:
            depth+=(masked[at]=='{')-(masked[at]=='}');at+=1
        if not depth:result[declaration[1]]=code[start:at-1]
    return result


def unavailable_io_stub(box,path,before,after):
    if not path.endswith(('.h','.c')) or not re.search(r'sys/io\.h|(?:in[bwl]|out[bwl])\s+%',before):
        return None
    current=active_text(box,path,after)
    bad=[]
    for name,body in re.findall(r'(?m)^\s*#\s*define\s+(\w+)\s*\([^)]*\)\s+([^\n]+)',current):
        old=re.search(r'(?m)^\s*#\s*define\s+'+re.escape(name)+r'\s*\([^)]*\)\s+([^\n]+)',before)
        if old and re.search(r'\b(?:iopl|ioperm|sysi86)\s*\(',old[1]) and re.fullmatch(r'\s*\(?\s*-\s*1\s*\)?\s*',body):
            bad.append(name)
    functions=function_bodies(current)
    terminals={name for name,body in functions.items()
               if re.search(r'\b(?:exit|abort)\s*\(',STRINGS.sub('0',body)) and
               not re.search(r'\b(?:if|switch|while|for)\b',STRINGS.sub('0',body))}
    native={name for name,body in function_bodies(before).items()
            if re.search(r'\b(?:__asm__|asm)\b',body) and re.search(r'\b(?:in[bwl]|out[bwl])\s',body)}
    for name in native:
        body=STRINGS.sub('0',functions.get(name,''))
        for callee in terminals:
            call=re.search(r'\b'+re.escape(callee)+r'\s*\(',body)
            if call and not re.search(r'\b(?:if|switch|while|for)\b',body[:call.start()]):
                bad.append(name);break
    if bad:
        return dict(type='native_io_replaced_by_always_unavailable_stub',path=path,symbols=sorted(set(bad)),
            reason='The original hardware interface is replaced by a constant failure or an unconditional termination helper, without attempting a real backend. Reporting ENOSYS for every access still removes the feature. Select an actual target backend and perform real capability/device access; report failure only when that real operation fails.')
    return None


EXTVAR=re.compile(r'(?m)^\s*extern\s+(?:(?:const|volatile|unsigned|signed|long|short)\s+)*'
                  r'[A-Za-z_]\w*\s+\**\s*([A-Za-z_]\w*)\s*(?:\[[^;\n]*\])?\s*;')


def possible_text(box,path,text):
    defines=target_defines(box,path,text)
    return '\n'.join(line if state is not False else '' for _,line,state in
                     target_line_activity(text,box.target_arch,box.budget.check_time,defines))


def state_declared(code,name):
    variable=re.escape(name)
    declaration=(r'\b(?:(?:extern|static|const|volatile|unsigned|signed|long|short)\s+)*'
                 r'(?!return\b|goto\b|case\b|sizeof\b)[A-Za-z_]\w*\s+\**\s*'+variable+
                 r'\b(?!\s*\()')
    return bool(re.search(declaration,code) or
                re.search(r'(?m)^\s*#\s*define\s+'+variable+r'\b',code))


def lost_external_state(box,path,before,after,files):
    if not path.endswith('.h') or not before:return []
    exported={item[1] for item in EXTVAR.finditer(active_text(box,path,before))}
    revised=possible_text(box,path,after)
    missing={name for name in exported if not state_declared(revised,name)}
    if not missing:return []
    consumers={}
    for file in files[:1200]:
        if file.suffix!='.c' or file.stat().st_size>256000:continue
        box.budget.check_time()
        relative=file.relative_to(box.root).as_posix()
        sources,_=include_sources(box,relative,box.read(relative))
        if path not in sources:continue
        visible='\n'.join(possible_text(box,name,raw) for name,raw in sources.items())
        clean=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(visible))
        for name in missing:
            if state_declared(clean,name):continue
            if re.search(r'(?<![.\w])(?<!->)'+re.escape(name)+r'\b',clean):
                consumers.setdefault(name,[]).append(relative)
    if consumers:
        return [dict(type='public_external_state_not_visible_on_target',path=path,
            symbols=sorted(consumers),consuming_units={name:paths[:3] for name,paths in sorted(consumers.items())},
            reason='This header previously declared shared external state, but the current target branch no longer supplies that declaration. The listed C units include this header and still use the state without another local declaration in the bounded include closure. Keep the common extern declaration visible to every backend; reuse the existing single storage definition rather than creating another initialized global.')]
    return []


def external_state_prewrite(box,path,before,after):
    if not path.endswith('.h'):return None
    saved=box.before.get(path)
    baseline=saved.decode(errors='replace') if saved is not None else before
    if not EXTVAR.search(uncomment(baseline)):return None
    from types import SimpleNamespace
    from src.analysis.source_adapter import walk_files,SourceCapabilityError
    view=SimpleNamespace(root=box.root,path=box.path,
        read=lambda name:after if name==path else box.read(name),
        before={**box.before,path:baseline.encode()},budget=box.budget,target_arch=box.target_arch)
    if hasattr(box,'literal_target_defines'):view.literal_target_defines=box.literal_target_defines
    try:
        files=[file for file in walk_files(box.root) if file.suffix=='.c']
    except SourceCapabilityError:
        return None
    issues=lost_external_state(view,path,baseline,after,files)
    return issues[0] if issues else None



def logical_macros(text):
    rows=uncomment(text).splitlines();result={};i=0
    while i<len(rows):
        number=i+1;row=rows[i];i+=1
        while row.rstrip().endswith(chr(92)) and i<len(rows):
            row=row.rstrip()[:-1]+' '+rows[i];i+=1
        item=re.match(r'^\s*#\s*define\s+([A-Za-z_]\w*)([ \t]+.*)$',row)
        if item:result[item[1]]=(item[2].strip(),number)
    return result


def literal_asm_globals(text):
    import ast
    clean=uncomment(text);masked=STRINGS.sub(lambda m:' '*len(m[0]),clean)
    found={}
    pattern=r'(?m)^[ \t]*(?:__asm__|asm)\s*\(\s*((?:"(?:\\.|[^"\\])*"\s*)+)\)\s*;'
    for match in re.finditer(pattern,clean):
        prefix=masked[:match.start()]
        if prefix.count('{')!=prefix.count('}'):continue
        try:body=''.join(ast.literal_eval(m[0]) for m in STRINGS.finditer(match[1]))
        except (ValueError,SyntaxError):continue
        if re.search(r'\.(?:weak|weakref|linkonce)\b|\bcomdat\b',body):continue
        for symbol in re.findall(r'(?m)^\s*\.(?:globl|global)\s+([A-Za-z_]\w*)\s*$',body):
            if re.search(r'(?m)^\s*'+re.escape(symbol)+r'\s*:',body):
                found[symbol]=clean.count('\n',0,match.start())+1
    return found


def source_include_roots(box):
    roots=[PurePosixPath('.')]
    log=''
    if hasattr(box,'original_log'):
        from src.analysis.failure_contracts import original_lines
        log=original_lines(box)['text']
    else:log=getattr(box,'log','')
    for match in re.finditer(r'(?:^|\s)-I\s*([A-Za-z_./][A-Za-z0-9_./-]*)(?=\s|$)',log):
        path=PurePosixPath(match[1])
        if not path.is_absolute() and '..' not in path.parts and path not in roots:roots.append(path)
    return roots,log


def includes_current_header(box,unit,header,roots):
    pending=[unit];seen=set()
    defines=box.literal_target_defines() if hasattr(box,'literal_target_defines') else {}
    while pending and len(seen)<60:
        name=pending.pop()
        if name==header:return True
        if name in seen:continue
        seen.add(name);target=box.path(name)
        if not target.is_file() or target.is_symlink() or target.stat().st_size>256000:continue
        try:raw=uncomment(box.read(name))
        except (OSError,UnicodeError,ValueError):continue
        for _,row,state in target_line_activity(raw,box.target_arch,box.budget.check_time,defines):
            if state is False:continue
            m=re.match(r'\s*#\s*include\s*([<"])([^>"\n]+)[>"]',row)
            if not m:continue
            inc=PurePosixPath(m[2])
            from src.analysis.source_adapter import EXCLUDED
            if inc.is_absolute() or '..' in inc.parts or any(x in EXCLUDED for x in inc.parts):continue
            search=[PurePosixPath(name).parent,*roots] if m[1]=='"' else roots
            for base in search:
                relative=(base/inc).as_posix();p=box.path(relative)
                if p.is_file() and not p.is_symlink():pending.append(relative);break
    return False


def macro_use_without_terminator(box,unit,symbol):
    code=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(possible_text(box,unit,box.read(unit))))
    for m in re.finditer(r'(?m)^[ \t]*'+re.escape(symbol)+r'[ \t]*(?:\r?\n|$)',code):
        if not code[m.end():].lstrip().startswith(';'):
            return code.count('\n',0,m.start())+1
    return None


def same_make_link(box,units,build_files):
    from src.analysis.compiled_interfaces import selected_make_objects
    for group in selected_make_objects(box,build_files):
        chosen=[u for u in units if PurePosixPath(u).with_suffix('.o').as_posix() in group['objects']]
        if len(chosen)>1:return group['path'],chosen[:4]
    # Resolve only the literal common Make idiom that selects all .c in the
    # Makefile's own directory and links the resulting objects together.
    for file in build_files:
        if file.stat().st_size>256000:continue
        rel=file.relative_to(box.root).as_posix();text=box.read(rel)
        text=re.sub(r'\\\r?\n',' ',text);text=re.sub(r'(?m)#.*$','',text)
        unconditional=[];depth=0
        for row in text.splitlines():
            if re.match(r'^\s*(?:ifeq|ifneq|ifdef|ifndef)\b',row):depth+=1;continue
            if re.match(r'^\s*endif\b',row):depth=max(0,depth-1);continue
            if not depth:unconditional.append(row)
        text='\n'.join(unconditional)
        for m in re.finditer(r'(?m)^\s*(\w+)\s*[:?+]?=\s*([^\n]*)',text):
            if not re.search(r'\$\(\s*wildcard\s+\*\.c\s*\)',m[2]):continue
            if not re.search(r'\$\(\s*patsubst\s+%\.c\s*,\s*%\.o\s*,',m[2]):continue
            recipe=re.search(r'(?m)^\t[^\n]*\$\((?:CC|CXX)\)[^\n]*\$\('+re.escape(m[1])+r'\)[^\n]*',text)
            if not recipe or re.search(r'(?:^|\s)-c(?:\s|$)',recipe[0]):continue
            chosen=[u for u in units if PurePosixPath(u).parent==PurePosixPath(rel).parent]
            if len(chosen)>1:return rel,chosen[:4]
    return None


def introduced_c_contracts(box,path,before,after):
    if not path.endswith(('.c','.h')) or path in getattr(box,'imported_dependency_files',{}):return []
    old,new=logical_macros(before),logical_macros(after)
    broken={name:(body,line) for name,(body,line) in new.items() if name in old and
        old[name][0].rstrip().endswith(';') and not body.rstrip().endswith((';','}')) and
        re.fullmatch(r'[A-Za-z_]\w*\s*(?:=(?!=)\s*[^;{}]+|\([^;{}]*\))',body)}
    globals_new={k:v for k,v in literal_asm_globals(after).items() if k not in literal_asm_globals(before)} if path.endswith('.h') else {}
    if not broken and not globals_new:return []
    from types import SimpleNamespace
    from src.analysis.source_adapter import walk_files,SourceCapabilityError
    view=SimpleNamespace(root=box.root,path=box.path,read=lambda name:after if name==path else box.read(name),
        before={**box.before,path:before.encode()},budget=box.budget,target_arch=box.target_arch,
        original_log=getattr(box,'original_log',None),log=getattr(box,'log',''))
    if hasattr(box,'literal_target_defines'):view.literal_target_defines=box.literal_target_defines
    try:inventory=list(walk_files(box.root))
    except SourceCapabilityError:return []
    files=[p.relative_to(box.root).as_posix() for p in inventory if p.suffix=='.c' and p.stat().st_size<=256000]
    if len(files)>1200:return []
    roots,log=source_include_roots(view)
    logged=set(re.findall(r'(?:^|\s)-c\s+([A-Za-z_./][A-Za-z0-9_./-]*\.c)(?=\s|$)',log))
    if logged:files=[p for p in files if p in logged]
    units=[u for u in files if u==path or includes_current_header(view,u,path,roots)]
    issues=[]
    for symbol,(body,line) in broken.items():
        for unit in units:
            use=macro_use_without_terminator(view,unit,symbol)
            if use:
                issues.append(dict(type='statement_macro_lost_terminator',path=path,line=line,symbol=symbol,
                    consuming_unit=unit,call_line=use,
                    reason='The previous object-like statement macro supplied its terminating semicolon. This replacement is a bare assignment or function call without that terminator, while the measured existing caller invokes the macro on its own line without a semicolon. Preserve the real caller/macro syntax contract; this expansion is not a complete C statement.'))
                break
    if globals_new and len(units)>1:
        builds=[p for p in inventory if p.name.startswith('Makefile') or p.suffix=='.mk']
        selected=same_make_link(view,units,builds)
        if selected:
            build,chosen=selected
            for symbol,line in globals_new.items():
                issues.append(dict(type='strong_assembly_definition_in_shared_header',path=path,line=line,symbol=symbol,
                    consuming_units=chosen,build_file=build,
                    reason='A newly introduced top-level literal asm block emits this strong global symbol in a header. The listed C translation units include that header and their objects are selected by the same measured Make link. Header guards operate separately in each unit and cannot prevent repeated external definitions. Define an out-of-line implementation in exactly one selected compilation unit, or use an appropriate local implementation with a complete calling convention.'))
    return issues[:8]
