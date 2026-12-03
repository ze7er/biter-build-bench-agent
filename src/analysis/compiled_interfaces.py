"""Bounded checks of declarations introduced by a model's source edits."""
from pathlib import PurePosixPath
import re
from src.domains.portability.simd_inspection import STRINGS, uncomment



def callback_owner_conflicts(path, text):
    code=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(text))
    aliases=set(re.findall(r'\btypedef\s+std::(?:tr1::)?function\s*<[^;\n]+>\s+(\w+)\s*;',code))
    aliases.update(re.findall(r'\busing\s+(\w+)\s*=\s*std::(?:tr1::)?function\s*<[^;\n]+>\s*;',code))
    if not aliases:
        return []
    classes=[]
    for match in re.finditer(r'\b(?:struct|class)\s+(\w+)[^;{}]{0,100}\{',code):
        depth=1
        end=match.end()
        while end<len(code) and depth:
            if code[end]=='{':depth+=1
            elif code[end]=='}':depth-=1
            end+=1
        if not depth:classes.append((match.end(),end,match[1]))
    issues=[]
    for pointer in re.finditer(r'\b(QSharedPointer|std::shared_ptr)\s*<\s*('+'|'.join(map(re.escape,sorted(aliases)))+r')\s*>\s+(\w+)\s*;',code):
        name=pointer[3]
        invalid=re.search(r'\b'+re.escape(name)+r'\s*->\s*(?:unique|use_count)\s*\(',code)
        if not invalid and pointer[1]=='QSharedPointer':
            invalid=re.search(r'\b'+re.escape(name)+r'\s*\.\s*(?:unique|use_count)\s*\(',code)
        if invalid:
            issues.append(dict(type='callback_pointee_has_no_owner_query',path=path,
                line=code.count('\n',0,invalid.start())+1,member=name,pointee_alias=pointer[2],
                reason='operator-> reaches the function callback, which has no smart-pointer ownership query. QSharedPointer also has no unique()/use_count() API. Put the release operation in the shared state destructor or a supported custom deleter so it runs when the last owner is destroyed.'))
    for member in re.finditer(r'(?m)^\s*('+'|'.join(map(re.escape,sorted(aliases)))+r')\s+(\w+)\s*;',code):
        owners=[x for x in classes if x[0]<=member.start()<x[1]]
        if not owners:
            continue
        start,end,owner=min(owners,key=lambda x:x[1]-x[0])
        initializer=re.search(r'(?:,|:)\s*'+re.escape(member[2])+r'\s*\([^;{}]{0,800}\b(QSharedPointer|std::shared_ptr)\s*<',code[start:end])
        if initializer:
            issues.append(dict(type='shared_owner_initialized_as_callback',path=path,owner=owner,
                member=member[2],declared_alias=member[1],smart_pointer=initializer[1],
                line=code.count('\n',0,member.start())+1,
                reason="The member is still declared as a function callback, but its constructor now initializes it with a shared pointer. A shared pointer is not callable. Update the actual member representation consistently with the shared lifetime design."))
    return issues




def lost_callback_execution(path,before,after):
    old=uncomment(before);code=uncomment(after)
    aliases=set(re.findall(r'\btypedef\s+std::(?:tr1::)?function\s*<[^;\n]+>\s+(\w+)\s*;',old))
    aliases.update(re.findall(r'\busing\s+(\w+)\s*=\s*std::(?:tr1::)?function\s*<[^;\n]+>',old))
    for action in re.finditer(r'~(\w+)\s*\(\s*\)\s*\{\s*if\s*\(\s*(\w+)\s*\)\s*\2\s*\(\s*\)\s*;\s*\}',old):
        member=action[2]
        pointer=re.search(r'\b(?:QSharedPointer|std::shared_ptr)\s*<\s*('+
                          '|'.join(map(re.escape,sorted(aliases)))+r')\s*>\s+'+
                          re.escape(member)+r'\s*;',code) if aliases else None
        if not pointer:continue
        alias=re.escape(pointer[1]);name=re.escape(member)
        default_owner=(re.search(r'\b(?:QSharedPointer|std::shared_ptr)\s*<\s*'+alias+
                        r'\s*>\s*\(\s*new\s+'+alias+r'\s*\([^)]*\)\s*\)',code) or
                       re.search(r'(?:,|:)\s*'+name+r'\s*\(\s*new\s+'+alias+r'\s*\([^)]*\)\s*\)',code))
        default_owner=default_owner or re.search(r'\bQSharedPointer\s*<\s*'+alias+r'\s*>\s*::\s*create\s*\(|\bstd::make_shared\s*<\s*'+alias+r'\s*>\s*\(',code)
        invocation=re.search(r'\(\s*\*\s*'+name+r'(?:\.data\(\))?\s*\)\s*\(|\b'+
                             name+r'\s*->\s*operator\s*\(\s*\)\s*\(',code)
        if default_owner and not invocation:
            return dict(type='shared_callback_object_never_invoked',path=path,owner=action[1],member=member,
                reason='The original destructor invoked this resource-release callback. The replacement merely shares a function object with the default deleter and removes its invocation. Deleting a function object destroys its captures; it does not execute operator(). Put the release action in the shared state destructor or a custom deleter that actually invokes it exactly once.')
    return None


def active_port_assembly(box,path,text):
    if box.target_arch not in {'aarch64','arm64','arm','armhf','armel'}:
        return []
    from src.domains.portability.policy import target_line_activity
    from src.analysis.c_source_contracts import target_defines
    if hasattr(box,'literal_target_defines'):
        defines=box.literal_target_defines()
    else:
        from src.domains.hardware.dependencies import literal_target_defines
        configs=[literal_target_defines(box.read(name)) for name in ('Makefile','Makefile.in') if box.path(name).is_file()]
        defines=configs[0] if configs and all(x==configs[0] for x in configs) else {}
    defines=target_defines(box,path,text)
    code='\n'.join(line if state is True else '' for _,line,state in target_line_activity(
        uncomment(text),box.target_arch,box.budget.check_time,defines))
    issues=[]
    for match in re.finditer(r'\b(?:__asm__|__asm|asm)\s*(?:__volatile__|volatile)?\s*\(\s*"\s*(in[bwl]|out[bwl])\b',code):
        issues.append(dict(type='active_x86_port_assembly_on_arm',path=path,
            line=code.count('\n',0,match.start())+1,instruction=match[1],
            reason="The current ARM target still compiles an x86 port instruction in this source branch. Adding another backend or redefining its frontend macros does not remove this unconditional inline-assembly body."))
    if issues:
        return [dict(type='active_x86_port_assembly_on_arm',path=path,line=issues[0]['line'],
                     examples=[{k:item[k] for k in ('line','instruction')} for item in issues[:6]],
                     reason=issues[0]['reason'])]
    return []


def missing_make_object(box,path,raw,paths,build_files):
    # An exported provider used by another edited source needs an object.
    exports=set(re.findall(r'(?m)^(?:unsigned\s+(?:char|short|int)|int|void)\s+(\w+)\s*\([^;{}]*\)\s*\{',uncomment(raw)))
    if not exports:
        return None
    users=[]
    for other in paths:
        if other==path or not other.endswith(('.h','.hpp','.c','.cc','.cpp')) or not box.path(other).is_file():
            continue
        text=uncomment(box.read(other))
        if any(re.search(r'\b'+re.escape(name)+r'\s*\(',text) for name in exports):
            users.append(other)
    if not users:
        return None
    configs={}
    for file in build_files[:100]:
        if file.stat().st_size>256000:
            return None
        rel=file.relative_to(box.root).as_posix()
        try:
            configs[rel]=re.sub(r'(?m)^\s*#[^\n]*','',box.read(rel))
        except (OSError,UnicodeError,ValueError):
            return None
    combined='\n'.join(configs.values())
    if re.search(r'\bwildcard\b|\b(?:GLOB|GLOB_RECURSE)\b|\bshell\s+find\b',combined):
        return None
    stem=PurePosixPath(path).stem
    if re.search(r'(?<![\w-])'+re.escape(stem)+r'\.(?:c\b|o\b|obj\b|\$(?:\(\w+\)|\w+))',combined):
        return None
    explicit=[name for name,text in configs.items() if
        re.search(r'\$\((?:CC|CXX|AR)\)[^\n]*\$\((?:OBJS|OBJECTS|OFILES)\)',text)]
    if not explicit:
        return None
    return dict(type='new_c_provider_absent_from_explicit_object_lists',path=path,
        referenced_by=users[:4],build_files=explicit[:4],exported_symbols=sorted(exports)[:8],
        reason="Other edited sources refer to exports in this new C provider, but no discovered build configuration names its .c/.o/object-variable form. The active Make link recipes use explicit object lists; the provider is not selected by those lists.")



def initialized_globals(box,text):
    from src.domains.portability.policy import target_line_activity
    defines=box.literal_target_defines() if hasattr(box,'literal_target_defines') else {}
    active='\n'.join(line if state is True else '' for _,line,state in
        target_line_activity(uncomment(text),box.target_arch,box.budget.check_time,defines))
    code=STRINGS.sub(lambda m:' '*len(m[0]),active)
    depth=0;found={}
    declaration=re.compile(r'^\s*(?:(?:const|volatile|signed|unsigned|long|short)\s+)*'
        r'(?:int|char|short|long|float|double)\s+([A-Za-z_]\w*)\s*=\s*[^;{}]+;')
    for number,line in enumerate(code.splitlines(),1):
        if depth==0:
            item=declaration.match(line)
            if item:found[item[1]]=number
        depth+=line.count('{')-line.count('}')
    return found


def selected_make_objects(box,build_files):
    selections=[]
    for file in build_files[:100]:
        if file.stat().st_size>256000:continue
        path=file.relative_to(box.root).as_posix()
        text=box.read(path)
        if re.search(r'(?m)^\s*(?:ifeq|ifneq|ifdef|ifndef|include|-include)\b',text):
            continue
        text=re.sub(r'\\\r?\n',' ',text)
        text=re.sub(r'(?m)#.*$','',text)
        values={}
        for match in re.finditer(r'(?m)^\s*(\w+)\s*(:=|\+=|\?=|=)\s*([^\n]*)',text):
            name,op,value=match.groups()
            values[name]=(values.get(name,'')+' '+value) if op=='+=' else values.get(name,value) if op=='?=' else value
        def expand(name,stack=()):
            if name in stack or len(stack)>12:return ''
            return re.sub(r'\$\((\w+)\)|\x24\{(\w+)\}',
                lambda m:expand(m[1] or m[2],stack+(name,)),values.get(name,''))

        from src.analysis.repair_evidence import first_make_goal
        first=first_make_goal(text)
        rules=list(re.finditer(r'(?m)^([A-Za-z_][\w./-]*)\s*:(?![=])([^\n]*)',text))
        dependencies={}
        for rule in rules:
            expanded=re.sub(r'\$\((\w+)\)',lambda m:expand(m[1]),rule[2])
            dependencies[rule[1]]=set(expanded.split())
        reachable=set();pending=[first[0]] if first else []
        while pending and len(reachable)<2000:
            target=pending.pop()
            if target in reachable:continue
            reachable.add(target);pending.extend(dependencies.get(target,set())-reachable)
        for recipe in re.finditer(r'(?m)^\t[^\n]*\$\((?:CC|CXX)\)[^\n]*',text):
            if re.search(r'(?:^|\s)-c(?:\s|$)',recipe[0]):continue
            objects=set(re.findall(r'(?<![\w.-])([\w./-]+\.(?:o|obj))\b',recipe[0]))
            names=['literal_objects'] if objects else []
            for name in re.findall(r'\$\((\w+)\)',recipe[0]):
                current=set(re.findall(r'(?<![\w.-])([\w./-]+\.(?:o|obj))\b',expand(name)))
                if current:
                    objects.update(current);names.append(name)
            if len(objects)>1:
                prior=[rule for rule in rules if rule.start()<recipe.start()]
                target=prior[-1][1] if prior else None
                selections.append(dict(path=path,variable='+'.join(names),objects=objects,target=target,default_reachable=bool(first and target in reachable)))
    return selections


def duplicate_new_globals(box,path,paths,files,build_files):
    new=initialized_globals(box,box.read(path))
    if not new:return []
    issues=[]
    for selected in selected_make_objects(box,build_files):
        own=PurePosixPath(path).with_suffix('.o').as_posix()
        if own not in selected['objects'] and PurePosixPath(own).name not in selected['objects']:
            continue
        for other in files:
            relative=other.relative_to(box.root).as_posix()
            if relative==path or other.suffix!='.c' or other.stat().st_size>256000:continue
            obj=PurePosixPath(relative).with_suffix('.o').as_posix()
            if obj not in selected['objects'] and PurePosixPath(obj).name not in selected['objects']:continue
            previous=initialized_globals(box,box.read(relative))
            for name in new.keys() & previous.keys():
                issues.append(dict(type='new_initialized_global_duplicates_selected_source',path=path,
                    line=new[name],symbol=name,existing_definition={'path':relative,'line':previous[name]},
                    build_file=selected['path'],object_variable=selected['variable'],
                    reason='This new C provider and the existing C source are both selected by the same explicit Make link-object variable. Each defines and initializes the same externally linked scalar, causing a multiple-definition link failure. Reuse the existing definition through its declaration; do not create another initialized global in the new module.'))
    unique={(i['symbol'],i['existing_definition']['path']):i for i in issues}
    return list(unique.values())[:4]




def edited_provider_selection(box,paths,files,build_files):
    # Prove this only for explicit C object links and newly authored interfaces.
    # A provider in a test-only .c file need not participate in the main link.
    from src.analysis.c_source_contracts import include_sources
    definition=re.compile(r'(?m)^\s*(?:unsigned\s+(?:char|short|int)|int|void)\s+(\w+)\s*\([^;{}]*\)\s*\{')
    prototype=re.compile(r'(?m)^\s*(?:extern\s+)?(?:unsigned\s+(?:char|short|int)|int|void)\s+(\w+)\s*\([^;{}]*\)\s*;')
    headers={p:box.read(p) for p in paths if p.endswith('.h') and box.path(p).is_file()}
    providers={}
    for p in paths:
        if not p.endswith('.c') or not box.path(p).is_file():continue
        before=(box.before.get(p) or b'').decode(errors='replace')
        for m in definition.finditer(uncomment(box.read(p))):
            if not re.search(r'\b'+re.escape(m[1])+r'\b',before):providers.setdefault(p,set()).add(m[1])
    if not providers or not headers:return []
    issues=[]
    for group in selected_make_objects(box,build_files):
        if not group.get('default_reachable'):continue
        config=box.read(group['path'])
        if re.search(r'\bwildcard\b|@\w*(?:OBJ|SRC)\w*@',config):continue
        members=[PurePosixPath(obj).with_suffix('.c').as_posix() for obj in group['objects']]
        if not all(box.path(p).is_file() for p in members):continue
        closures=[include_sources(box,p,box.read(p))[0] for p in members]
        if any(len(v)>=50 for v in closures):continue
        visible=set().union(*(set(v) for v in closures))
        for provider,names in providers.items():
            if provider in visible:continue
            missing={}
            for header,raw in headers.items():
                declared={m[1] for m in prototype.finditer(uncomment(raw))}
                declared={name for name in declared & names if not re.search(r'\b'+re.escape(name)+r'\b',(box.before.get(header) or b'').decode(errors='replace'))}
                if not declared:continue
                macros=[(m[1],m[2]) for m in re.finditer(r'(?m)^\s*#\s*define\s+(\w+)(?:\([^\n)]*\))?\s+([^\n]*)',uncomment(raw))]
                for name in declared:
                    calls={name}|{alias for alias,body in macros if re.search(r'\b'+re.escape(name)+r'\s*\(',body)}
                    for unit,closure in zip(members,closures):
                        if header not in closure:continue
                        usage=uncomment('\n'.join(text for p,text in closure.items() if p!=header))
                        if any(re.search(r'\b'+re.escape(call)+r'\s*\(',usage) for call in calls):missing.setdefault(name,[]).append(unit)
            if missing:
                issues.append(dict(type='edited_c_provider_absent_from_consuming_link',path=provider,
                    symbols=sorted(missing),consuming_units={k:v[:3] for k,v in missing.items()},build_file=group['path'],
                    reason='The edited C file defines these new functions and an edited public header exposes them. Existing objects on this explicit Make link call those functions, directly or through measured frontend macros, but neither the provider object nor a textual include of its C file participates in the link. Definitions used only by a separate test program do not supply the main program. Select one real provider for every consuming link.'))
    return issues[:4]

def reported_local_sources(box):
    # An unchanged header named by the original compiler diagnostic remains
    # relevant when a build-flag edit only hides its first failing include.
    from src.analysis.failure_contracts import original_lines
    log=original_lines(box)['text']
    names=set(re.findall(r'(?m)(?:^|[\s/])([\w.-]+\.(?:c|cc|cpp|h|hpp)):\d+(?::\d+)?:\s*(?:fatal\s+)?error\b',log))
    result=[]
    for name in sorted(names):
        target=box.path(name)
        if target.is_file() and not target.is_symlink() and target.stat().st_size<=256000:
            result.append(name)
    return result

def inspect(box, paths):
    sources={}
    issues=[]
    added=[]
    introduced={}
    relevant=list(dict.fromkeys([*paths,*reported_local_sources(box)])) if paths else []
    for path in relevant:
        if not path.endswith(('.c','.cc','.cpp','.h','.hpp')) or not box.path(path).is_file():
            continue
        before=(box.before.get(path) or b'').decode(errors='replace')
        after=box.read(path)
        issues.extend(callback_owner_conflicts(path,after))
        optimization=ineffective_frame_optimization(box,path,before,after)
        if optimization:issues.append(optimization)
        if path in paths:
            abi=member_pointer_alias_loss(box,path,before,after)
            if abi:issues.append(abi)
        lost=lost_callback_execution(path,before,after)
        if lost:issues.append(lost)
        issues.extend(active_port_assembly(box,path,after))
        from src.analysis.c_source_contracts import introduced_c_contracts,declaration_order
        issues.extend(introduced_c_contracts(box,path,before,after))
        if path in paths:issues.extend(declaration_order(box,path,before,after))
        from src.analysis.c_source_contracts import unavailable_io_stub
        unavailable=unavailable_io_stub(box,path,before,after)
        if unavailable:issues.append(unavailable)
        if path in paths and path.endswith('.c') and box.before.get(path) is None:
            added.append(path)
        for match in re.finditer(r'(?m)^\s*extern\s+int\s+(\w+)\s*;',uncomment(after)) if path in paths else []:
            name=match[1]
            if re.search(r'\b'+re.escape(name)+r'\b',before):
                continue
            if re.search(r'\b'+re.escape(name)+r'\s*=\s*open\s*\(',after) and re.search(r'\bclose\s*\(\s*'+re.escape(name)+r'\s*\)',after):
                introduced[name]=path
    if not added and not introduced and not any(p.endswith('.h') for p in paths):
        return issues
    # Declarations are measured in current local files; external or ambiguous
    # signatures are left to the model rather than guessed.
    from src.analysis.source_adapter import walk_files,SourceCapabilityError
    try:
        inventory=list(walk_files(box.root))
        files=sorted(p for p in inventory if p.suffix in {'.h','.hpp','.c','.cc','.cpp'})
        build_files=sorted(p for p in inventory if p.name.startswith('Makefile') or p.suffix=='.mk' or p.name=='CMakeLists.txt')
    except SourceCapabilityError:
        return issues
    complete=len(files)<=1200
    for file in files[:1200]:
        box.budget.check_time()
        if file.stat().st_size>256000:
            complete=False
            continue
        path=file.relative_to(box.root).as_posix()
        try:
            text=box.read(path)
        except (OSError,UnicodeError,ValueError):
            complete=False
            continue
        sources[path]=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(text))
    issues.extend(edited_provider_selection(box,paths,files,build_files))
    from src.analysis.c_source_contracts import declaration_order,lost_frontends,lost_external_state,missing_standard_declaration
    for path in paths:
        if path in getattr(box,'imported_dependency_files',{}):
            continue
        if not path.endswith(('.c','.h')) or not box.path(path).is_file():
            continue
        raw=box.read(path)
        before=(box.before.get(path) or b'').decode(errors='replace')
        issues.extend(lost_frontends(box,path,before,raw,files))
        issues.extend(lost_external_state(box,path,before,raw,files))
        if box.before.get(path) is None:
            issues.extend(missing_standard_declaration(box,path,raw))
    for name,path in introduced.items():
        declaration=re.compile(r'(?m)^\s*(?!extern\b)(?:int|signed\s+int)\s+'+re.escape(name)+r'\s*(?:=|;)')
        macro=re.compile(r'(?m)^\s*#\s*define\s+'+re.escape(name)+r'\b')
        if complete and not any(declaration.search(text) or macro.search(text) for text in sources.values()):
            issues.append(dict(type='port_descriptor_has_no_definition',path=path,symbol=name,
                reason="The new backend declares an external descriptor, assigns open() to it and closes it, but no definition is present in the bounded complete local C/C++ source set. An extern declaration alone cannot supply this link symbol."))
    for path in added:
        if path in sources:
            issues.extend(duplicate_new_globals(box,path,paths,files,build_files))
            selection=missing_make_object(box,path,box.read(path),paths,build_files)
            if selection:issues.append(selection)
        text=sources.get(path)
        if text is None:
            continue
        for call in re.finditer(r'\b([A-Za-z_]\w*)\s*\(([^(){};]*)\)\s*;',text):
            name,args=call[1],call[2]
            if name in {'return','if','while','switch','sizeof'}:
                continue
            actual=0 if not args.strip() else args.count(',')+1
            signatures={}
            for header,code in sources.items():
                if not header.endswith(('.h','.hpp')) or name not in code:
                    continue
                for declaration in re.finditer(r'(?m)^\s*(?:extern\s+)?void\s+'+re.escape(name)+r'\s*\(([^(){};]*)\)\s*;',code):
                    params=declaration[1].strip()
                    if not params or '...' in params or '#' in params:
                        continue
                    arity=0 if params=='void' else params.count(',')+1
                    signatures.setdefault(arity,[]).append(header)
            if len(signatures)==1 and actual not in signatures:
                expected=next(iter(signatures))
                issues.append(dict(type='local_c_call_arity_mismatch',path=path,
                    line=text.count('\n',0,call.start())+1,symbol=name,
                    actual_arguments=actual,declared_arguments=expected,headers=signatures[expected][:3],
                    reason="A new C source calls this function with a different argument count from its unique local non-variadic void declaration. Preserve the real interface and argument semantics."))
    return issues[:16]

def interrupted_c_definition(box,path,before,after):
    """Find a newly inserted definition between another C signature and body."""
    if not path.endswith(('.c','.h')) or len(after)>256000:
        return None
    if path in getattr(box,'imported_dependency_files',{}):
        return None
    from src.analysis.c_source_contracts import target_defines,include_sources
    from src.domains.portability.policy import target_line_activity
    signature=re.compile(r'(?m)^[ \t]*(?:(?:extern|static|inline|__inline__|__inline)\s+)*'
        r'(?:void|char|short|int|long|float|double|size_t)(?:[ \t]+(?:long|int))?'
        r'[ \t]+\**[ \t]*([A-Za-z_]\w*)[ \t]*\([^;{}()]{0,4096}\)')
    conditional=re.compile(r'^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif)\b')
    def findings(text):
        defines=target_defines(box,path,text)
        sources,_=include_sources(box,path,text)
        # These are x86 compiler extension macros, absent on a non-x86 target.
        # Explicit project definitions or build flags keep their own semantics.
        if box.target_arch in {'aarch64','arm64','arm','riscv64','riscv32','ppc64le','ppc64','s390x','loongarch64'}:
            for name in ('__SSE__','__SSE2__','__SSE3__','__SSSE3__','__SSE4_1__','__SSE4_2__','__AVX__','__AVX2__'):
                locally_defined=any(re.search(r'(?m)^\s*#\s*(?:define|undef)\s+'+re.escape(name)+r'\b',uncomment(raw)) for raw in sources.values())
                if name not in defines and not locally_defined:
                    defines[name]=False
        masked=STRINGS.sub(lambda m:''.join('\n' if c=='\n' else ' ' for c in m[0]),uncomment(text))
        rows=[]
        for _,row,state in target_line_activity(masked,box.target_arch,box.budget.check_time,defines):
            if conditional.match(row) or state is False:
                rows.append(' '*len(row))
            elif state is None or row.lstrip().startswith('#'):
                # Unknown branches and macro/include expansions cannot prove adjacency.
                rows.append(';'+' '*max(0,len(row)-1))
            else:
                rows.append(row)
        visible='\n'.join(rows)
        matches=list(signature.finditer(visible))
        result=[]
        for first,second in zip(matches,matches[1:]):
            if visible[first.end():second.start()].strip():
                continue
            if re.match(r'\s*\{',visible[second.end():]) is None:
                continue
            result.append(dict(type='function_definition_inserted_before_pending_body',path=path,
                line=visible.count('\n',0,second.start())+1,pending_symbol=first[1],inserted_symbol=second[1],
                reason='The active C function signature has neither a semicolon nor a body before another complete function definition begins. A wrapper cannot be inserted between a previous signature and its opening brace. Keep each definition together, and place any wrapper after the complete implementation with declarations visible at its calls.'))
        return result[:2]
    previous={(i['pending_symbol'],i['inserted_symbol']) for i in findings(before)}
    return next((i for i in findings(after) if (i['pending_symbol'],i['inserted_symbol']) not in previous),None)

def uncovered_exclusive_exports(box,path,before,after):
    """Compare linker-required C names with a mutually exclusive shared body."""
    if not path.endswith('.c') or box.target_arch not in {'aarch64','arm64','arm','riscv64','riscv32','ppc64le','ppc64','s390x','loongarch64'}:
        return None
    from src.analysis.failure_contracts import original_lines
    log=original_lines(box)['text']
    required=set(re.findall(r"undefined reference to\s+['\x60‘]([A-Za-z_]\w*)['’]",log))
    if len(required)<2 or len(after)>256000:
        return None
    paths=set(box.modified_paths())|{path}
    # Changes to consumers, includes or build selections can legitimately alter
    # the link contract. This small check does not interpret those combinations.
    if any(p!=path and (p.endswith(('.h','.hpp','.cc','.cpp','.cxx','.mk','.cmake','.patch')) or
            PurePosixPath(p).name.startswith(('Makefile','CMakeLists')) or p=='debian/rules') for p in paths):
        return None
    signature=r'(?:(?:extern|static|inline|__inline__|__inline)\s+)*' \
        r'(?:void|char|short|int|long|float|double|size_t)(?:\s+(?:long|int))?' \
        r'\s+\**\s*([A-Za-z_]\w*)\s*\([^;{}()]{0,4096}\)'
    group=re.compile(r'(?m)^[ \t]*#\s*(?:if|ifdef|ifndef)\b[^\n]*\n'
        r'((?:(?!^[ \t]*#\s*(?:if|ifdef|ifndef|endif)\b)[^{};]){1,16000}?)^[ \t]*#\s*endif\b[^\n]*\n[ \t]*\{')
    code=uncomment(after)
    shared=[]
    for item in group.finditer(code):
        branches=re.split(r'(?m)^[ \t]*#\s*(?:elif\b[^\n]*|else\b[^\n]*)\n',item[1])
        declarations=[re.fullmatch(signature,branch.strip()) for branch in branches]
        if len(declarations)>1 and all(declarations):
            names={d[1] for d in declarations}
            shared.append((item,names))
    if not shared:return None
    outside=code
    for item,_ in reversed(shared):
        outside=outside[:item.start()]+' '*len(item[0])+outside[item.end():]
    supplied=set(m[1] for m in re.finditer(signature+r'\s*\{',outside))
    for other in paths-{path}:
        if not other.endswith('.c') or not box.path(other).is_file():continue
        if box.path(other).stat().st_size<=256000:
            supplied.update(m[1] for m in re.finditer(signature+r'\s*\{',uncomment(box.read(other))))
    for item,names in shared:
        uncovered=(names & required)-supplied
        if len(uncovered)>1:
            return dict(type='required_exports_still_share_one_exclusive_definition',path=path,
                line=code.count('\n',0,item.start())+1,required_symbols=sorted(uncovered),
                possible_definition_names=sorted(names),other_changed_definitions=sorted(supplied & required),
                reason='The initial linker requires several of these C names. Their unchanged callers and build selection still require them, but the edited provider selects mutually exclusive signatures for one shared function body; one compilation defines at most one name. Changing a selector or defining a native ISA macro does not supply every required export. Inspect the actual portable caller branches or provide real compatible definitions for every compiled reference; keep wrappers outside complete function bodies.')
    return None

def _extended_asm_parts(text):
    code=uncomment(re.sub(r'\\\r?\n','\n',text))
    start=re.compile(r'\b(?:__asm__|__asm|asm)\s*(?:(?:volatile|__volatile__|inline|goto)\s*)*\(')
    def split_tokens(source,delimiter):
        pieces=[];previous=0;depth=0;quote=None;escape=False
        for n,c in enumerate(source):
            if quote:
                if escape:escape=False
                elif c=='\\':escape=True
                elif c==quote:quote=None
            elif c in ('"',"'"):quote=c
            elif c in '([':depth+=1
            elif c in ')]':depth-=1
            elif c==delimiter and depth==0:
                pieces.append(source[previous:n]);previous=n+1
        pieces.append(source[previous:])
        return pieces
    def operands(source):
        if not source.strip():return []
        result=[]
        for piece in split_tokens(source,','):
            m=re.fullmatch(r'\s*(?:\[\s*(\w+)\s*\]\s*)?("(?:\\.|[^"\\])*")\s*\((.*)\)\s*',piece,re.S)
            if not m:return None
            result.append(dict(name=m[1],constraint=m[2],expression=re.sub(r'\s+','',m[3])))
        return result
    result=[]
    for m in start.finditer(code):
        depth=1;quote=None;escape=False;n=m.end()
        while n<len(code) and depth:
            c=code[n]
            if quote:
                if escape:escape=False
                elif c=='\\':escape=True
                elif c==quote:quote=None
            elif c in ('"',"'"):quote=c
            elif c=='(':depth+=1
            elif c==')':depth-=1
            n+=1
        if depth:continue
        parts=split_tokens(code[m.end():n-1],':')
        if len(parts)<3:continue
        outputs=operands(parts[1]);inputs=operands(parts[2])
        if outputs is None or inputs is None:continue
        result.append(dict(template=parts[0],outputs=outputs,inputs=inputs,clobbers=parts[3] if len(parts)>3 else '',line=code.count('\n',0,m.start())+1))
    return result


def inline_asm_conflict(box,path,before,after):
    """Preserve the C operand mapping and stable storage of edited assembly."""
    if not path.endswith(('.c','.h','.cc','.cpp')) or len(after)>256000:return None
    old=_extended_asm_parts(before);new=_extended_asm_parts(after)
    if not new:return None
    if len(old)==len(new):
        for previous,current in zip(old,new):
            if not previous['outputs'] or previous['inputs']!=current['inputs']:continue
            first=len(previous['outputs']);second=len(current['outputs'])
            if second<=first or current['outputs'][:first]!=previous['outputs']:continue
            literals=STRINGS.findall(current['template'])
            for literal in STRINGS.findall(previous['template']):
                if literal not in literals:continue
                for ref in re.finditer(r'(?<!%)%(?:[a-zA-Z])?(\d+)\b',literal):
                    index=int(ref[1])
                    if index<first or index>=first+len(previous['inputs']):continue
                    original=previous['inputs'][index-first]['expression']
                    actual=(current['outputs'][index] if index<second else
                            current['inputs'][index-second])['expression']
                    if original!=actual:
                        return dict(type='asm_input_number_shifted_by_new_output',path=path,
                            line=current['line'],operand=index,previous_expression=original,current_expression=actual,
                            expected_input_number=index+second-first,
                            reason='A new output shifts the numeric indices of all input operands, but this unchanged template literal still uses the old index and now names a different C expression. Renumber every affected reference or use consistent named operands; keep the original call argument mapping.')
    if old and len(old)==len(new):
        from src.analysis.failure_contracts import original_lines
        diagnostic=original_lines(box)['text']
        if re.search(r'bp cannot be used in|frame.pointer.*(?:reserved|required|clobber)',diagnostic,re.I):
            reference=re.compile(r'(?<!%)%(?:[a-zA-Z])?(\d+)\b')
            def literal_key(literal):
                return re.sub(r'\s+','',reference.sub('%OPERAND',literal))
            for previous,current in zip(old,new):
                if [o['expression'] for o in previous['inputs']]!=[o['expression'] for o in current['inputs']]:
                    continue
                prior=STRINGS.findall(previous['template']);revised=STRINGS.findall(current['template'])
                for literal in prior:
                    key=literal_key(literal)
                    if sum(literal_key(s)==key for s in prior)!=1:continue
                    matching=[s for s in revised if literal_key(s)==key]
                    if len(matching)!=1:continue
                    left=list(reference.finditer(literal));right=list(reference.finditer(matching[0]))
                    if not left or len(left)!=len(right):continue
                    for old_ref,new_ref in zip(left,right):
                        a=int(old_ref[1]);b=int(new_ref[1])
                        old_count=len(previous['outputs']);new_count=len(current['outputs'])
                        if not (old_count<=a<old_count+len(previous['inputs']) and new_count<=b<new_count+len(current['inputs'])):
                            continue
                        original=previous['inputs'][a-old_count]['expression']
                        actual=current['inputs'][b-new_count]['expression']
                        if original!=actual:
                            return dict(type='frame_pointer_repair_changes_original_input_mapping',path=path,
                                line=current['line'],previous_operand=a,current_operand=b,
                                previous_expression=original,current_expression=actual,
                                reason='The initial failure concerns a frame-pointer compilation constraint. The C input expressions remain in the same order, but this otherwise identical asm instruction now reads a different expression after its numeric operand changed. Preserve the original argument mapping while repairing constraints; changing g to r does not remove an input or renumber it.')
    if old and len(old)==len(new) and getattr(box,'target_arch',None) in {'x86_64','amd64','x86','i386'}:
        from src.analysis.failure_contracts import original_lines
        diagnostic=original_lines(box)['text']
        failures=set(re.findall(r'(?m)([\w./-]+\.(?:c|cc|cpp)):\d+(?::\d+)?:[^\n]*bp cannot be used',diagnostic))
        commands=[row for row in diagnostic.splitlines() if ' -c ' in row and any(
            re.search(r'(?<![\w./-])(?:[\w./-]*/)?'+re.escape(PurePosixPath(name).name)+r'(?=\s|$)',row) for name in failures)]
        forced=False
        for row in commands:
            flags=re.findall(r'(?<!\S)-f(?:no-)?omit-frame-pointer(?=\s|$)',row)
            if flags and flags[-1]=='-fno-omit-frame-pointer':forced=True
        paths=set(box.modified_paths())|{path}
        only_c=all(name.endswith(('.c','.h','.cc','.cpp')) for name in paths)
        conditions=lambda text:re.findall(r'(?m)^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif)\b[^\n]*',uncomment(text))
        override=False
        if forced and only_c and conditions(before)==conditions(after):
            for name in paths:
                raw=after if name==path else box.read(name) if box.path(name).is_file() else ''
                if re.search(r'(?:#\s*pragma\s+GCC\s+optimize|__attribute__[^\n;]*optimize)[^\n]*(?<!no-)omit-frame-pointer',uncomment(raw)):
                    override=True
            if not override:
                for previous,current in zip(old,new):
                    altered=any(previous[key]!=current[key] for key in ('template','outputs','inputs','clobbers'))
                    if altered and re.search(r'"%?(?:rbp|ebp)"',current['clobbers']):
                        return dict(type='reserved_frame_pointer_still_clobbered_with_forcing_option',path=path,
                            line=current['line'],forcing_option='-fno-omit-frame-pointer',
                            reason='The original failing compilation explicitly forces a frame pointer. This edited active asm still declares rbp/ebp clobbered, while only C/header files changed and no supported local option override or conditional exclusion was observed. Changing an input constraint cannot make that reserved-register clobber legal. Preserve a correct save/restore contract and make the actual constraints agree with the final register state, or change a justified effective compilation option.')
    if getattr(box,'target_arch',None) not in {'x86_64','amd64','x86','i386'}:return None
    for current in new:
        for index,operand in enumerate(current['outputs']):
            if 'm' not in operand['constraint'] or not re.fullmatch(r'[A-Za-z_]\w*',operand['expression']):continue
            name=operand['expression']
            if any(o['expression']==name and 'm' in o['constraint'] for a in old for o in a['outputs']):continue
            template=current['template'];number=str(index)
            saved=re.search(r'\bmov\w*\s+%%(rbp|ebp)\s*,\s*%'+number+r'\b',template)
            if not saved:continue
            frame=saved[1]
            restored=re.search(r'\bmov\w*\s+%'+number+r'\s*,\s*%%'+frame+r'\b',template[saved.end():])
            if not restored:continue
            middle=template[saved.end():saved.end()+restored.start()]
            if not re.search(r'\bmov\w*\s+[^"\n]{1,80},\s*%%'+frame+r'\b',middle):continue
            for relative in set(box.modified_paths())|{path}:
                if not relative.endswith('.c') or not box.path(relative).is_file():continue
                raw=after if relative==path else box.read(relative)
                if len(raw)>256000:continue
                visible=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(raw))
                declaration=re.search(r'(?m)^\s*(?:(?:unsigned|signed|long|short)\s+)*(?:int|long)\s+'+
                                      re.escape(name)+r'\s*(?:=[^;{}]*)?;',visible)
                if declaration and visible[:declaration.start()].count('{')>visible[:declaration.start()].count('}'):
                    return dict(type='asm_frame_restore_uses_unstable_automatic_memory',path=path,line=current['line'],
                        frame_register=frame,memory_operand=index,automatic_object=name,declaration_path=relative,
                        reason='This new ordinary automatic object has an unconstrained compiler-selected stack address. The asm stores the frame register there, changes that register, then reloads the same memory operand to restore it. Its address may depend on the register being restored (or on a stack pointer changed by pushes). Require a storage address proven stable for the whole asm interval, or preserve an already-correct register/stack save mechanism; an m constraint alone does not guarantee this.')
    return None

def new_asm_helper_contract(box,path,before,after):
    """Check newly introduced scalar C helpers containing extended assembly."""
    if not path.endswith(('.c','.h')) or len(after)>256000:
        return None
    if path in getattr(box,'imported_dependency_files',{}):return None
    code=uncomment(after)
    masked=STRINGS.sub(lambda m:''.join('\n' if c=='\n' else ' ' for c in m[0]),code)
    function=re.compile(r'(?m)^[ \t]*(?:(?:static|inline|__inline__|unsigned|signed)\s+)*'
        r'(?:void|int|long|short|char)\s+([A-Za-z_]\w*)\s*\(([^;{}()]*)\)\s*\{')
    for declaration in function.finditer(masked):
        name=declaration[1]
        if re.search(r'\b'+re.escape(name)+r'\s*\(',uncomment(before)):
            continue
        depth=1;end=declaration.end()
        while end<len(masked) and depth:
            depth+=(masked[end]=='{')-(masked[end]=='}');end+=1
        if depth:continue
        body=code[declaration.end():end-1]
        assemblies=_extended_asm_parts(body)
        if not assemblies:continue
        from src.analysis.c_source_contracts import include_sources
        closure,_=include_sources(box,path,after)
        outside=code[:declaration.start()]+code[end:]+'\n'.join(v for k,v in closure.items() if k!=path)
        for assembly in assemblies:
            position=re.search(r'\b(?:__asm__|__asm|asm)\b',body)
            prefix=body[:position.start()] if position else ''
            visible=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(outside+declaration[2]+prefix))
            observed=set(re.findall(r'\b[A-Za-z_]\w*\b',visible))
            for operand in assembly['outputs']+assembly['inputs']:
                symbol=operand['expression']
                if re.fullmatch(r'[A-Za-z_]\w*',symbol) and symbol not in observed:
                    return dict(type='new_asm_helper_operand_without_visible_declaration',path=path,
                        line=code.count('\n',0,declaration.start())+1,function=name,symbol=symbol,
                        reason='This simple operand in the newly introduced C helper has no occurrence in its parameters, preceding local declarations, or observed surrounding/include declarations. Declaring it in another function does not make it visible here. Read the new function as a complete C definition and give every input/output its own visible binding before the asm.')
            if getattr(box,'target_arch',None) not in {'x86_64','amd64','x86','i386'}:
                continue
            def register(value):
                value=value.lower()
                aliases={'eax':'rax','ax':'rax','al':'rax','ebx':'rbx','bx':'rbx','bl':'rbx',
                    'ecx':'rcx','cx':'rcx','cl':'rcx','edx':'rdx','dx':'rdx','dl':'rdx',
                    'esi':'rsi','si':'rsi','edi':'rdi','di':'rdi','ebp':'rbp','esp':'rsp'}
                return aliases.get(value,re.sub(r'^(r\d+)[dwb]$',r'\1',value))
            fixed={'a':'rax','b':'rbx','c':'rcx','d':'rdx','S':'rsi','D':'rdi'}
            values={}
            pinned={m[1]:register(m[2]) for m in re.finditer(r'\b(\w+)\s+(?:__asm__|asm)\s*\(\s*"(r\w+)"\s*\)',prefix)}
            generic=False
            for operand in assembly['inputs']+[o for o in assembly['outputs'] if '+' in o['constraint']]:
                constraint=operand['constraint'].strip('"').lstrip('=+&')
                binding=fixed.get(constraint) or pinned.get(operand['expression'])
                if binding:values[binding]=operand['expression']
                if constraint=='r':generic=True
            if not values:continue
            instructions=[]
            for literal in STRINGS.findall(assembly['template']):
                if not literal.startswith('"'):continue
                instructions.extend(literal[1:-1].replace(r'\n','\n').replace(r'\t','\t').splitlines())
            previous=None
            for instruction in instructions:
                raw=instruction.strip()
                if not raw:continue
                if re.match(r'(?:int|syscall|sysenter|call)\b',raw):break
                move=re.fullmatch(r'mov[bwlq]?\s+%%(\w+)\s*,\s*%%(\w+)',raw)
                if move:
                    source,destination=map(register,move.groups())
                    original_source=values.get(source)
                    original_destination=values.get(destination)
                    if (previous and previous['source']==destination and previous['destination']==source and
                            previous['source_value'] and previous['destination_value'] and
                            previous['source_value']!=previous['destination_value']):
                        return dict(type='new_asm_move_pair_loses_distinct_input',path=path,
                            line=code.count('\n',0,declaration.start())+1,function=name,
                            registers=[source,destination],lost_input=previous['destination_value'],
                            reason='These consecutive register moves overwrite one distinct fixed input before copying it back, leaving both registers with the other input. This is not a register swap. Preserve the complete original argument mapping with a temporary, a valid swap, or consistent operand constraints.')
                    if generic and source not in values and source not in {'rbp','rsp'}:
                        return dict(type='new_c_asm_helper_assumes_unbound_entry_register',path=path,
                            line=code.count('\n',0,declaration.start())+1,function=name,register=source,
                            reason='The new ordinary C helper reads this hard-coded entry register, but no fixed input constraint or observed register-variable binding supplies its value. A generic r constraint allows any general register, and a C function prologue or inlining can change entry placement. Use the operands actually bound by the compiler or a complete supported assembly-function ABI.')
                    previous=dict(source=source,destination=destination,source_value=original_source,destination_value=original_destination)
                    values[destination]=original_source or 'value defined inside asm'
                elif re.match(r'push[bwlq]?\b',raw):
                    previous=None
                elif re.match(r'mov[bwlq]?\b',raw):
                    destination=re.search(r',\s*%%(\w+)\s*$',raw)
                    if destination:values[register(destination[1])]='value defined inside asm'
                    previous=None
                else:
                    # Unknown instruction dataflow cannot prove a lost input.
                    break
    return None

def member_pointer_alias_loss(box,path,before,after):
    """Retain the Arm64 adjustment-field discriminator when aliases split."""
    if not path.endswith(('.h','.hpp','.cc','.cpp')) or getattr(box,'target_arch',None) not in {'aarch64','arm64'}:
        return None
    if len(after)>1000000 or not before:
        return None
    alias=re.compile(r'(?m)^[ \t]*#\s*(?:if|elif)\b([^\n]*(?:__aarch64__|_M_ARM64)[^\n]*)\n'
        r'[ \t]*#\s*define[ \t]+([A-Za-z_]\w*)\b')
    old={m[2] for m in alias.finditer(uncomment(before))}
    new={m[2] for m in alias.finditer(uncomment(after))}
    if len(old)!=1 or len(new)!=1 or old==new:
        return None
    previous=next(iter(old));current=next(iter(new))
    code=uncomment(after)
    branch=re.compile(r'(?m)^[ \t]*#\s*(?:if|ifdef)\b([^\n]*)\n')
    for item in branch.finditer(code):
        condition=item[1]
        finish=re.search(r'(?m)^[ \t]*#\s*(?:else|elif|endif)\b',code[item.end():])
        if not finish:continue
        body=code[item.end():item.end()+finish.start()]
        if not re.search(r'\b'+re.escape(previous)+r'\b',condition) or re.search(r'\b'+re.escape(current)+r'\b',condition):
            continue
        if ('std::pair' not in body or not re.search(r'\bunion\b',code[max(0,item.start()-1500):item.start()]) or
                not re.search(r'\b\w+(?:\.\w+){1,3}\s*&\s*1\b',body) or
                not re.search(r'sizeof\s*\(\s*void\s*\*\s*\)',body)):
            continue
        return dict(type='arm64_member_pointer_alias_loses_adjustment_vbit_branch',path=path,
            line=code.count('\n',0,item.start())+1,previous_alias=previous,current_alias=current,
            reason='The architecture split moves Arm64 to a new private alias, but this union-based member-function-pointer decoder still selects its adjustment-field low-bit branch only for the old alias. Arm64 C++ ABI uses the virtual discriminator in the adjustment field, as Arm32 does; a new A64 instruction encoding does not change that representation. Retain this ABI branch for the new alias or keep the shared family alias for layout consumers. Inspect every consumer when splitting architecture macros.',
            source='https://github.com/ARM-software/abi-aa/blob/main/cppabi64/cppabi64.rst')
    return None

def forcing_frame_commands(box):
    from src.analysis.failure_contracts import original_lines
    text=original_lines(box)['text']
    files={PurePosixPath(name).name for name in re.findall(
        r'(?m)([\w./-]+\.(?:c|cc|cpp)):\d+(?::\d+)?:[^\n]*bp cannot be used',text)}
    result=[]
    for n,row in enumerate(text.splitlines(),1):
        if ' -c ' not in row:continue
        sources=[name for name in files if re.search(r'(?<![\w./-])(?:[\w./-]*/)?'+re.escape(name)+r'(?=\s|$)',row)]
        flags=re.findall(r'(?<!\S)-f(?:no-)?omit-frame-pointer(?=\s|$)',row)
        if sources and flags and flags[-1]=='-fno-omit-frame-pointer':
            result.append(dict(source_file=sources[0],log_line=n,forcing_option=flags[-1]))
    return result[:8]


def ineffective_frame_optimization(box,path,before,after):
    if not path.endswith(('.c','.cc','.cpp')) or getattr(box,'target_arch',None) not in {'x86_64','amd64','x86','i386'}:
        return None
    commands=[item for item in forcing_frame_commands(box) if item['source_file']==PurePosixPath(path).name]
    if not commands:return None
    if any(not name.endswith(('.c','.h','.cc','.cpp')) for name in set(box.modified_paths())|{path}):
        return None
    original=uncomment(before);revised=uncomment(after)
    new_options=re.findall(r'(?m)^[ \t]*#\s*pragma\s+GCC\s+optimize\s*\(([^)\n]*)\)',revised)
    if not any('slp-vectorize' in option for option in new_options):
        return None
    if any('omit-frame-pointer' in option for option in new_options):
        return None
    # Remove only standalone compiler-conditional blocks containing this one
    # optimization directive, never a conditional that wraps source functions.
    block=re.compile(r'(?m)^[ \t]*#\s*if[^\n]*\n[ \t\n]*#\s*pragma\s+GCC\s+optimize\s*\([^\n]*\)[ \t\n]*#\s*endif[^\n]*(?:\n|$)')
    pragma=re.compile(r'(?m)^[ \t]*#\s*pragma\s+GCC\s+optimize\s*\([^\n]*\)[^\n]*(?:\n|$)')
    normalize=lambda text:re.sub(r'\s+','',pragma.sub('',block.sub('',text)))
    if normalize(original)!=normalize(revised):
        return None
    return dict(type='slp_only_edit_does_not_override_forced_frame_pointer',path=path,
        forcing_option='-fno-omit-frame-pointer',source_evidence=commands,
        reason='The original failing command explicitly forces a frame pointer. This edit only adds an SLP optimization pragma; the actual function, asm contract and frame-pointer option are otherwise unchanged. Disabling SLP cannot cancel an explicit forcing option, so it leaves the observed reserved-register error. Inspect the original save/restore and clobber contract or a justified effective frame-pointer option instead.')
