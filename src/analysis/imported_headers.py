"""Check the source integration of explicitly imported, verified header assets."""
from pathlib import PurePosixPath
import re


def cmake_roots(box):
    text = box.read('CMakeLists.txt')
    values = {'CMAKE_SOURCE_DIR':'.','CMAKE_CURRENT_SOURCE_DIR':'.','PROJECT_SOURCE_DIR':'.'}
    for match in re.finditer(r'\bset\s*\(\s*(\w+)\s+("[^"]*"|[^()\s]+)\s*\)',text,re.I):
        values[match[1]] = match[2].strip('"')
    roots, unknown = set(), False
    for match in re.finditer(r'\b(include_directories|target_include_directories)\s*\(([^()]*)\)',text,re.I):
        words = re.findall(r'"([^"]*)"|([^\s]+)',match[2])
        tokens = [a or b for a,b in words]
        if match[1].lower().startswith('target_'):
            tokens = tokens[1:]
        for token in tokens:
            if token.upper() in {'PUBLIC','PRIVATE','INTERFACE','SYSTEM','BEFORE','AFTER'}:
                continue
            for _ in range(8):
                new = re.sub(r'\$\{(\w+)\}',lambda m:values.get(m[1],m[0]),token)
                if new == token:
                    break
                token = new
            if '$' in token or ';' in token:
                unknown = True
                continue
            value = PurePosixPath(token)
            if value.is_absolute() or '..' in value.parts:
                unknown = True
            else:
                roots.add(value.as_posix())
    if re.search(r'\b(add_subdirectory|find_path)\s*\(',text,re.I):
        unknown = True
    return roots, unknown, text


def inspect(box, paths):
    imported = getattr(box,'imported_dependency_files',{})
    if not imported or box.target_arch not in {'aarch64','arm64'} or not box.path('CMakeLists.txt').is_file():
        return []
    include_roots, unknown, cmake = cmake_roots(box)
    local_paths = {p for p in paths if p.endswith(('.h','.hpp','.c','.cc','.cpp','.cxx')) and p not in imported}
    local_paths.update(re.findall(r'(?<![\w./-])([\w./-]+\.(?:c|cc|cpp|cxx|h|hpp))\b',cmake))
    sources = {}
    for path in sorted(local_paths):
        if PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts:
            continue
        if box.path(path).is_file() and box.path(path).stat().st_size <= 256000:
            sources[path] = box.read(path)
    issues, references = [], []
    for path,text in sources.items():
        for match in re.finditer(r'(?m)^\s*#\s*include\s*[<"](simde/[^>"\n]+)[>"]',text):
            name = match[1]
            locations = [p for p in imported if p.endswith('/'+name)]
            if not locations:
                continue
            roots = include_roots | {PurePosixPath(path).parent.as_posix()}
            resolved = any(box.path((PurePosixPath(base)/name).as_posix()).is_file() for base in roots)
            references.append((path,name,locations))
            if not resolved and not unknown:
                issues.append(dict(path=path,type='imported_header_outside_search_roots',
                    line=text.count('\n',0,match.start())+1,include=name,
                    imported_locations=locations,declared_include_roots=sorted(roots),
                    reason="The imported header exists, but this literal include is absent from the source directory and the explicit CMake include roots."))
    if not references:
        return issues
    from src.domains.portability.simd_inspection import uncomment
    project_text = uncomment(cmake+'\n'+'\n'.join(sources.values()))
    executable = '\n'.join(row for row in project_text.splitlines() if not row.lstrip().startswith('#'))
    intrinsics = sorted(set(re.findall(r'\b_mm(?:256|512)?_\w+(?=\s*\()',executable)))
    native_types = sorted(set(re.findall(r'\b__m(?:64|128|256|512)[di]?\b',executable)))
    macro_aliases = {m[1]:m[2] for m in re.finditer(r'(?m)^\s*#\s*define\s+((?:_mm\w*|__m\w+))\b([^\n]*)',project_text)}
    aliases_enabled = re.search(r'#\s*define\s+SIMDE\w*ALIASES\b|-DSIMDE\w*ALIASES\b',project_text)
    def function_declared(name):
        return re.search(r'(?m)^\s*(?:(?:static|inline|__inline__|extern(?:\s*"C(?:\+\+)?")?)\s+)*(?:void\s*\*?|[a-zA-Z_]\w*[\s*&]+)\s*'
                         +re.escape(name)+r'\s*\(',project_text) is not None
    missing = [name for name in intrinsics if name not in macro_aliases and not function_declared(name)]
    missing += [name for name in native_types if name not in macro_aliases
                and not re.search(r'\btypedef\b[^;]*\b'+re.escape(name)+r'\s*;',project_text)]
    if missing and not aliases_enabled:
        issues.append(dict(path=references[0][0],type='portable_intrinsic_names_unprovided',
            symbols=missing[:12],includes=sorted(set(name for _,name,_ in references)),
            reason="These native names are used by the edited source without a portable definition, explicit mapping or enabled native-alias mode."))
    used_aliases = {name:body for name,body in macro_aliases.items() if name in intrinsics}
    if used_aliases:
        dependency_text=uncomment('\n'.join(box.read(path) for path in imported if path.endswith('.h')))
        for name,body in used_aliases.items():
            target=re.match(r'\s*(simde_\w+)\s*$',body)
            if target and not re.search(r'\b'+re.escape(target[1])+r'\s*\(',dependency_text+'\n'+project_text):
                issues.append(dict(path=references[0][0],type='alias_target_declaration_missing',
                    symbol=name,target=target[1],
                    reason="The manual alias names a function absent from the imported dependency and local source declarations."))
    for name in ('_mm_malloc','_mm_free'):
        if name in intrinsics and name not in macro_aliases and not function_declared(name):
            issues.append(dict(path=references[0][0],type='portable_allocation_declaration_missing',
                symbol=name,reason="This project still calls an x86 allocation helper without a declaration or compatibility definition in its portable source branch."))
    # A local static definition in one .cpp cannot declare an allocation
    # helper in another translation unit. Follow only actual local includes.
    from src.domains.portability.policy import target_line_activity
    def visible_project_source(path):
        pending=[path]
        seen=set()
        texts=[]
        while pending and len(seen)<80:
            current=pending.pop()
            if current in seen or current in imported:
                continue
            seen.add(current)
            if not box.path(current).is_file() or box.path(current).stat().st_size>256000:
                return '',False
            raw=box.read(current)
            active='\n'.join(line for _,line,state in target_line_activity(raw,box.target_arch,box.budget.check_time,{}) if state is not False)
            texts.append(uncomment(active))
            roots=include_roots|{PurePosixPath(current).parent.as_posix()}
            for include in re.findall(r'(?m)^\s*#\s*include\s*[<"]([^>"\n]+)[>"]',active):
                name=PurePosixPath(include)
                if name.is_absolute() or '..' in name.parts:
                    continue
                for root in roots:
                    child=(PurePosixPath(root)/name).as_posix()
                    if box.path(child).is_file() and child not in imported:
                        pending.append(child)
                        break
        return '\n'.join(texts),not pending
    if not unknown:
        for path,raw in sources.items():
            if not path.endswith(('.c','.cc','.cpp','.cxx')):
                continue
            names=[name for name in ('_mm_malloc','_mm_free') if re.search(r'\b'+name+r'\s*\(',uncomment(raw))]
            if not names:
                continue
            visible,complete=visible_project_source(path)
            if not complete:
                continue
            for name in names:
                macro=re.search(r'(?m)^\s*#\s*define\s+'+name+r'\b',visible)
                declaration=re.search(r'(?m)^\s*(?:(?:static|inline|__inline__|extern(?:\s*"C(?:\+\+)?")?)\s+)*(?:void\s*\*?|[a-zA-Z_]\w*[\s*&]+)\s*'+name+r'\s*\(',visible)
                if not macro and not declaration:
                    issues.append(dict(type='portable_allocation_not_visible_in_unit',path=path,symbol=name,
                        reason="This translation unit calls a native allocation helper, but no declaration or macro is visible through its local source/include closure. The verified imported SIMD headers do not supply it. A helper defined as static in a different source file cannot satisfy this use."))
    return issues
