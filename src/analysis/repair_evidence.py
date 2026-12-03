"""Focused checks derived from this invocation's initial log and working tree."""
import re
from pathlib import PurePosixPath
from src.analysis.failure_contracts import original_lines


def mismatched_queue_drains(text):
    for loop in re.finditer(r'while\s*\(\s*(\w+)\.(?:count|size)\(\)\s*(?:>\s*0)?\s*\)\s*\{([^{}]{1,750})\}', text):
        removed = re.findall(r'\b(\w+)\.takeFirst\(', loop[2])
        if removed and loop[1] not in removed:
            yield (text.count('\n', 0, loop.start()) + 1, loop[1], removed[0])


def active_cmake_native_inputs(box):
    from src.domains.portability.simd_inspection import inspect_source
    if box.target_arch not in {'aarch64','arm64'} or not box.path('CMakeLists.txt').is_file():
        return []
    files = []
    for path in sorted(set(re.findall(r'(?<![\w./-])([\w./-]+\.(?:cpp|cc|cxx|hpp|h))\b',box.read('CMakeLists.txt')))):
        if PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts:
            continue
        if not box.path(path).is_file() or box.path(path).stat().st_size > 256000:
            continue
        item = inspect_source(path,box.read(path))
        if item and item['headers'] and not item['architecture_guards_present']:
            files.append(dict(path=path,headers=item['headers']))
    if files:
        if hasattr(box,'knowledge'):
            box.knowledge.lookup('SIMDe SSE intrinsics',origin='source',
                source={'kind':'inspected_source','path':files[0]['path'],
                        'evidence_priority':4,'selection_reason':'active_native_header_for_non_native_target'})
        for item in files:
            item['offline_dependency_available']={'name':'SIMDe','version':'v0.8.2',
                'capability_id':'simd','independent_of_case_dependency_index':True,
                'inspection_tool':'inspect_simd_portability','import_tool':'import_simde_headers',
                'content':'unmodified upstream headers and license; model authors project integration'}
    return files


def related_source(box):
    """Return bounded, measured source observations for a model-requested log lookup."""
    rev = getattr(box,'edit_revision',0)
    cached = getattr(box,'_log_related_sources',None)
    if cached and cached[0]==rev:
        return cached[1]
    log = original_lines(box)['text']
    facts = []
    packaging = cdbs_context(box)
    if packaging:
        facts.append(dict(path='debian/rules', packaging_consumer=packaging))
        if hasattr(box, 'knowledge'):
            box.knowledge.lookup('dh_installman CDBS generated artifact', origin='source',
                source={'kind':'observed_packaging_consumer','path':'debian/rules',
                        'evidence_priority':5,'selection_reason':'missing_artifact_in_active_binary_package_phase'})
    if 'Mismatch detected at line' in log and box.path('debian/rules').is_file():
        rules=box.read('debian/rules')
        flags=[line.strip() for line in rules.splitlines() if 'signed-char' in line and not line.lstrip().startswith('#')]
        if flags:
            facts.append(dict(path='debian/rules',plain_char_configuration=flags))
    if re.search(r'failed to allocate \d+ elements',log,re.I):
        sizes=re.findall(r'failed to allocate (\d+) elements \((\d+) bytes\)',log,re.I)
        if sizes:
            facts.append(dict(observed_allocation_bytes=sorted(set(int(n) for _,n in sizes))[:5]))
        for file in (box.root/'src').glob('**/*CacheLine*'):
            if file.suffix not in {'.c','.cc','.cpp','.hpp','.h'} or file.is_symlink() or file.stat().st_size>256000:
                continue
            rel=file.relative_to(box.root).as_posix()
            points=[(n,line.strip()) for n,line in enumerate(box.read(rel).splitlines(),1) if re.search(r'fscanf|coherency_line_size|sysconf',line)]
            if points:
                facts.append(dict(path=rel,alignment_probe=points[:6]))
    if 'Compatibility with CMake <' in log:
        facts.extend(active_cmake_native_inputs(box))
    if 'implicit declaration of function' in log:
        for file,n,assertion in binding_tests(box,log):
            facts.append(dict(path='tests/'+file,line=n,assertion=assertion))
    tap = re.search(r'(?m)^\s*([\w./-]+)\s+\(Wstat: 139[^\n]*Tests: 1\b',log)
    if tap and not PurePosixPath(tap[1]).is_absolute() and '..' not in PurePosixPath(tap[1]).parts:
        for prefix in ('tests/','test/',''):
            path = prefix+tap[1]+'.c'
            if not box.path(path).is_file():
                continue
            code = box.read(path)
            main=re.search(r'\bmain\s*\([^)]*\)\s*\{([^}]+)',code)
            calls=re.findall(r'^\s*(test_\w+)\(\);',main[1],re.M) if main else []
            for idx,name in enumerate(calls[:2],1):
                match=re.search(r'\b'+re.escape(name)+r'\([^;{}]*\)\s*\{([^{}]{1,2400})\}',code)
                if match:
                    facts.append(dict(path=path,ordinal=idx,symbol=name,body=match[1][:700],tap_tests_emitted=1))
            break
    if 'Test function timed out' in log:
        targets = {name.lower()+'.cpp' for name in re.findall(r'\b(tst_\w+)::[^\n]*Test function timed out',log)}
        filenames = set(re.findall(r'\b(tst_\w+\.cpp)\b',log))
        for filename in sorted(filenames|targets,key=lambda n:(n.lower() not in targets,n))[:4]:
            for path in (box.root/'tests').glob('**/'+filename):
                if path.is_symlink() or path.stat().st_size>700000:
                    continue
                rel=path.relative_to(box.root).as_posix()
                for line,queue,removed in mismatched_queue_drains(box.read(rel)):
                    facts.append(dict(path=rel,line=line,loop_queue=queue,consumed_queue=removed))
                    if hasattr(box,'knowledge'):
                        box.knowledge.lookup('QSignalSpy takeFirst queue progress',origin='source',
                            source={'kind':'inspected_source','path':rel,'evidence_priority':5,
                                    'selection_reason':'observed_nonprogressing_signal_queue'})
    if 'Test function timed out' in log:
        rows=log.splitlines()
        observed=0
        for index,row in enumerate(rows):
            warning=re.match(r'QWARN\s*:\s*(\S+)\s+(.+)',row.strip())
            if not warning:
                continue
            passed=next((offset for offset in range(index+1,min(index+7,len(rows)))
                         if re.match(r'PASS\s*:\s*'+re.escape(warning[1])+r'(?:\s|$)',rows[offset].strip())),None)
            if passed is not None:
                facts.append(dict(observed_test=warning[1],warning=row.strip()[:240],
                    warning_line=index+1,following_result=rows[passed].strip(),result_line=passed+1,
                    scope='warning_also_observed_before_this_passing_test'))
                observed+=1
                if observed==2:
                    break
    if 'bp cannot be used in' in log:
        from src.analysis.compiled_interfaces import forcing_frame_commands
        for command in forcing_frame_commands(box)[:2]:
            facts.append(dict(kind='original_failed_compiler_option',**command,
                relationship='An explicit frame-pointer option is independent of SLP-generated stack alignment.'))
    if 'default priority' in log:
        from src.analysis.uv_threads import lifetime_examples
        facts.extend(lifetime_examples(box))
    if 'sys/io.h' in log:
        from src.analysis.compiled_interfaces import reported_local_sources,active_port_assembly
        for path in reported_local_sources(box):
            observed=active_port_assembly(box,path,box.read(path))
            if observed:
                facts.extend(observed)
                if hasattr(box,'knowledge'):
                    box.knowledge.lookup('Linux ARM sys/io.h port IO',origin='source',
                        source={'kind':'inspected_source','path':path,'evidence_priority':5,
                                'selection_reason':'observed_x86_port_instructions_after_native_header_failure'})
    from src.analysis.pascal_syntax import help_progress
    facts.extend(help_progress(box,log))
    if 'variance test' in log:
        from src.analysis.grid_moments import test_evidence
        moment=test_evidence(box,log)
        if moment:
            facts.append(moment)
    box._log_related_sources = (rev,facts[:8])
    return box._log_related_sources[1]


def binding_tests(box, log):
    cached = getattr(box, '_binding_test_examples', None)
    if cached is not None:
        return cached
    names = set()
    for symbol in re.findall(r'implicit declaration of function\s+[‘\'`"]([a-zA-Z_]\w+)', log):
        names.update(word for word in symbol.split('_') if len(word) >= 4)
    examples = []
    if names and (box.root / 'tests').is_dir():
        uses = re.compile(r'\.(' + '|'.join(map(re.escape, sorted(names))) + r')\s*\(')
        for file in sorted((box.root / 'tests').glob('test*.py'))[:150]:
            box.budget.check_time()
            if file.is_symlink() or file.stat().st_size > 256_000:
                continue
            for n, line in enumerate(box.read(file.relative_to(box.root).as_posix()).splitlines(), 1):
                if uses.search(line) and re.search(r'assert|raises', line, re.I):
                    examples.append((file.name, n, line.strip()[:230]))
    examples.sort(key=lambda item: not re.search(r'isnan|\(\)\.|empty', item[2], re.I))
    box._binding_test_examples = examples[:8]
    return box._binding_test_examples


def edit_contradiction(box, path, before, after):
    """Check observable contradictions in a complete proposed replacement."""
    if not before:
        return None
    from src.analysis.compiled_interfaces import ineffective_frame_optimization
    optimization=ineffective_frame_optimization(box,path,before,after)
    if optimization:return optimization
    default_goal=default_goal_contradiction(box,path,before,after)
    if default_goal:return default_goal
    shadow=shadowed_object_addition(path,before,after)
    if shadow:return shadow
    if path.endswith('.lua'):
        from src.analysis.uv_threads import lua_api_conflict
        return lua_api_conflict(box,path,before,after)
    from src.analysis.python_assertions import relaxed_bound,model_shape_conflict
    from src.analysis.pascal_syntax import uses_after_declaration
    from src.analysis.cpp_owners import lvalue_copy
    from src.analysis.go_signatures import successful_probe_rejected,known_selector_conflict
    if path.endswith('.py'):
        return relaxed_bound(path,before,after) or model_shape_conflict(path,before,after)
    if path.lower().endswith(('.pas','.pp','.lpr')):
        issue=uses_after_declaration(path,after)
        return issue if issue and not uses_after_declaration(path,before) else None
    if path.endswith('.go'):
        return successful_probe_rejected(path,after) or known_selector_conflict(path,after)
    from src.analysis.compiled_interfaces import callback_owner_conflicts,lost_callback_execution,inline_asm_conflict,member_pointer_alias_loss
    abi=member_pointer_alias_loss(box,path,before,after)
    if abi:return abi
    asm_conflict=inline_asm_conflict(box,path,before,after)
    if asm_conflict:return asm_conflict
    lost_callback=lost_callback_execution(path,before,after)
    if lost_callback:return lost_callback
    current_callbacks=callback_owner_conflicts(path,after) if path.endswith(('.cpp','.cc','.cxx','.h','.hpp')) else []
    previous_types={i['type'] for i in callback_owner_conflicts(path,before)} if current_callbacks else set()
    new_callback=next((i for i in current_callbacks if i['type'] not in previous_types),None)
    if new_callback:
        return new_callback
    conflict=lvalue_copy(path,after)
    if conflict and not lvalue_copy(path,before):
        return conflict
    if path.endswith(('.c','.h')):
        from src.analysis.compiled_interfaces import new_asm_helper_contract
        helper_conflict=new_asm_helper_contract(box,path,before,after)
        if helper_conflict:return helper_conflict
        from src.analysis.compiled_interfaces import interrupted_c_definition,uncovered_exclusive_exports
        exports=uncovered_exclusive_exports(box,path,before,after)
        if exports:return exports
        interrupted=interrupted_c_definition(box,path,before,after)
        if interrupted:return interrupted
        from src.analysis.c_source_contracts import declaration_order,unavailable_io_stub,external_state_prewrite,introduced_c_contracts
        contracts=introduced_c_contracts(box,path,before,after)
        if contracts:return contracts[0]
        unavailable=unavailable_io_stub(box,path,before,after)
        if unavailable:return unavailable
        order=declaration_order(box,path,before,after)
        if order:return order[0]
        state_conflict=external_state_prewrite(box,path,before,after)
        if state_conflict:return state_conflict
    if not path.endswith(('.c','.cc','.cpp')):
        return None
    from src.analysis.uv_threads import address_conflict
    priority_conflict=address_conflict(path,after)
    if priority_conflict and not address_conflict(path,before):
        return priority_conflict
    if ('soup_server_listen_local' in before and 'g_thread_new' in before and
            after.count('soup_server_listen_all') > before.count('soup_server_listen_all') and
            re.search(r'connection refused|ECONNREFUSED',original_lines(box)['text'],re.I)):
        return dict(type='loopback_binding_widened',path=path,
            reason="The test server originally accepted loopback clients. A wildcard listener exposes other interfaces and does not establish that the worker has started listening before the client connects.")
    for m in re.finditer(r'\b(\w+)\s*\(\s*const\s+\1\s*&\s*\)\s*=\s*delete',after):
        name = re.escape(m[1])
        if re.search(r'\w+\s*\(\s*(?:\w+::)*'+name+r'\s+(\w+)\s*\)\s*:\s*\w+\(\1\)',after):
            return dict(type='deleted_copy_still_required',path=path,handle=m[1],
                reason="An existing by-value constructor still copies this type from an lvalue into a member, so deleting its copy constructor makes the proposed source ill-formed.")
    if 'igraph_eccentricity' in after and 'igraph_radius' in before:
        log = original_lines(box)['text']
        tests = [t for t in binding_tests(box,log) if 'isnan' in t[2] and 'radius' in t[2]]
        body = re.search(r'\b\w+_Graph_radius\([^{}]+\)\s*\{(.*?)^\}',after,re.M|re.S)
        if tests and body:
            empty = re.search(r'if\s*\(\s*(?:n(?:v)?|igraph_(?:vcount|vector_size)\([^)]*\))\s*==\s*0\s*\)\s*\{([^{}]{0,1000})',body[1])
            wrong = empty and re.search(r'igraph_error\(|return NULL|radius\s*=\s*0(?:\.0)?\s*;',empty[1])
            raw_min = 'igraph_vector_min(' in body[1] and not re.search(r'IGRAPH_NAN|\bNAN\b|nan\(',body[1])
            zero_loop = (re.search(r'\bradius\s*=\s*0(?:\.0)?\s*;',body[1]) and
                         re.search(r'\bn\s*=\s*igraph_vector_size\s*\(\s*&\s*\w+\s*\)',body[1]) and
                         re.search(r'\bfor\s*\([^;]*;[^;]*<\s*n\b',body[1]) and
                         not re.search(r'IGRAPH_NAN|\bNAN\b|nan\(',body[1]))
            if wrong or raw_min or zero_loop or re.search(r'igraph_vcount\([^)]*\)\s*==\s*0\s*\)\s*\?\s*0(?:\.0)?\s*:',body[1]):
                return dict(type='empty_graph_test_conflict',path=path,tests=tests,
                    reason="The existing binding test expects NaN on an empty graph. The proposed zero-length path either signals an error, produces zero or takes a minimum over an empty vector.")
    if path.startswith(('test/','tests/')) and 'plan_tests(' in before and 'test_' in before:
        log=original_lines(box)['text']
        if re.search(r'Wstat: 139.*Tests: 1\b',log):
            main=re.search(r'\bmain\s*\([^)]*\)\s*\{([^}]+)',before)
            calls=re.findall(r'^\s*(test_\w+)\(\);',main[1],re.M) if main else []
            if len(calls)>1:
                match=re.search(r'\b'+re.escape(calls[1])+r'\([^;{}]*\)\s*\{([^{}]{1,3000})\}',before)
                if match and match[0] in after and re.sub(r'\s+','',before).replace(',',';') == re.sub(r'\s+','',after).replace(',',';'):
                    return dict(type='later_tap_test_punctuation_only',path=path,second_test=calls[1],source=match[1][:900],
                        reason="Exactly one test was emitted before SIGSEGV. The second invoked test is unchanged and the only proposed edit exchanges statement punctuation elsewhere.")
    return None


def patch_issues(box):
    paths = box.modified_paths()
    from src.build.source_patches import canonical_source_delivery
    if canonical_source_delivery(box):
        from src.build.source_patches import parse_patch, PatchProblem
        for patch in paths:
            if not (patch.startswith('debian/patches/') and box.before.get(patch)):
                continue
            try:
                original = parse_patch(box.before[patch].decode(), patch)
                revised = parse_patch(box.read(patch), patch)
            except (UnicodeError, PatchProblem):
                continue
            mirrored = sorted({delta.path for delta in revised.files} & set(paths))
            if mirrored and original.files != revised.files and not re.search(r'(?:hunk .*failed|malformed patch|does not apply)', original_lines(box)['text'], re.I):
                return [dict(path=patch,type='modified_existing_patch_and_effective_source',
                    hint=f"The released stack was already applied, and the working-tree repair modifies {mirrored[:3]}. Editing its existing patch as well changes the clean-extraction preimage. For canonical worktree delivery, restore this distribution patch to its pre-edit contents while retaining the source fix. Check the final diff before completing.")]
    if paths and all(p.startswith('debian/patches/') and box.before.get(p) for p in paths):
        def patch_body(text):
            start = re.search(r'^--- [^\n]+\n\+\+\+ ', text, re.M)
            return text[start.start():] if start else None
        if all(patch_body(box.read(p)) and patch_body(box.read(p)) == patch_body(box.before[p].decode()) for p in paths):
            return [dict(path=paths[0], type='only_patch_description_changed',
                         hint="Only Debian patch descriptions changed. Their complete executable hunks are identical and the applied source remains unchanged; inspect and repair the source actually compiled.")]
    if paths and all(p.endswith(('.c', '.h', '.cc', '.cpp')) and box.before.get(p) for p in paths):
        pattern = r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|/\*[\s\S]*?\*/|//[^\n]*'
        def without_comments(text):
            clean = re.sub(pattern, lambda m: m[1] if m[1] else ' ', text)
            return [line for line in clean.splitlines() if line.strip()]
        if all(without_comments(box.before[p].decode()) == without_comments(box.read(p)) for p in paths):
            return [dict(path=paths[0], type='only_comments_changed',
                         hint="Executable tokens are identical before and after this edit. Locate the actual failing subtest in main and compare its execution order and initialization before cleanup.")]
    log = original_lines(box)['text']
    issues = cdbs_issue(box)
    for path in paths:
        if box.before.get(path) and box.path(path).is_file():
            shadow=shadowed_object_addition(path,box.before[path].decode(errors='replace'),box.read(path))
            if shadow:issues.append(shadow)
            missing_object=missing_added_object_source(box,path,box.before[path].decode(errors='replace'),box.read(path))
            if missing_object:issues.append(missing_object)
            from src.analysis.compiled_interfaces import inline_asm_conflict
            asm_conflict=inline_asm_conflict(box,path,box.before[path].decode(errors='replace'),box.read(path))
            if asm_conflict:issues.append(asm_conflict)
            if path.endswith(('.c','.h')):
                from src.analysis.compiled_interfaces import new_asm_helper_contract
                helper_conflict=new_asm_helper_contract(box,path,box.before[path].decode(errors='replace'),box.read(path))
                if helper_conflict:issues.append(helper_conflict)
                from src.analysis.compiled_interfaces import interrupted_c_definition,uncovered_exclusive_exports
                exports=uncovered_exclusive_exports(box,path,box.before[path].decode(errors='replace'),box.read(path))
                if exports:issues.append(exports)
                interrupted=interrupted_c_definition(box,path,box.before[path].decode(errors='replace'),box.read(path))
                if interrupted:issues.append(interrupted)
    from src.analysis.compiled_interfaces import new_asm_helper_contract
    for path in paths:
        if not box.before.get(path) and path.endswith(('.c','.h')) and box.path(path).is_file():
            helper_conflict=new_asm_helper_contract(box,path,'',box.read(path))
            if helper_conflict:issues.append(helper_conflict)
    from src.analysis.uv_threads import lua_api_conflict
    for path in paths:
        if path.endswith('.lua') and box.before.get(path) and box.path(path).is_file():
            api=lua_api_conflict(box,path,box.before[path].decode(errors='replace'),box.read(path))
            if api:issues.append(api)
    for path in paths:
        if path in {'Makefile','makefile','GNUmakefile','Makefile.in'} and box.before.get(path) and box.path(path).is_file():
            goal=default_goal_contradiction(box,path,box.before[path].decode(errors='replace'),box.read(path))
            if goal:issues.append(goal)
    from src.analysis.pascal_syntax import help_progress
    issues.extend(help_progress(box,log))
    from src.analysis.python_assertions import relaxed_bound,model_shape_conflict
    from src.analysis.pascal_syntax import uses_after_declaration
    from src.analysis.cpp_owners import lvalue_copy
    for path in paths:
        saved=box.before.get(path)
        if saved is None or not box.path(path).is_file():
            continue
        if not path.lower().endswith(('.py','.pas','.pp','.lpr','.cpp','.cc','.cxx','.hpp','.h')):
            continue
        try:
            before=saved.decode('utf-8')
            after=box.read(path)
        except (OSError,UnicodeError,ValueError):
            continue
        conflict=relaxed_bound(path,before,after) or model_shape_conflict(path,before,after)
        if not conflict:
            pascal=uses_after_declaration(path,after)
            if pascal and not uses_after_declaration(path,before):
                conflict=pascal
        if not conflict:
            cpp=lvalue_copy(path,after)
            if cpp and not lvalue_copy(path,before):
                conflict=cpp
        if conflict:issues.append(conflict)
    if 'default priority' in log:
        from src.analysis.uv_threads import lifetime_examples,address_conflict
        issues.extend(lifetime_examples(box))
        for path in paths:
            if path.endswith(('.c','.cc','.cpp')) and box.path(path).is_file():
                conflict=address_conflict(path,box.read(path))
                if conflict:issues.append(conflict)
    from src.analysis.go_signatures import inspect as inspect_go_calls
    from src.analysis.imported_headers import inspect as inspect_imported_headers
    issues.extend(inspect_go_calls(box,paths))
    issues.extend(inspect_imported_headers(box,paths))
    from src.analysis.release_paths import inspect as inspect_release_paths
    issues.extend(inspect_release_paths(box,paths))
    from src.analysis.construction_flags import inspect as inspect_construction_flags
    from src.analysis.compiled_interfaces import inspect as inspect_compiled_interfaces
    issues.extend(inspect_construction_flags(box,paths))
    issues.extend(inspect_compiled_interfaces(box,paths))
    if re.search(r'Wstat: 139.*Tests: 1\b',log):
        for fact in related_source(box):
            if fact.get('ordinal') != 2:
                continue
            body=fact['body']
            raw=re.search(r'struct\s+\w+\s+(\w+)\s*;\s*\w+\s*\*\s*(\w+)\s*=\s*&\1\.\w+\s*;',body)
            cleanup=re.search(r'\b(\w+_clear)\(\s*'+re.escape(raw[2])+r'\s*\)',body) if raw else None
            if cleanup and not re.search(r'\b\w+\([^;]*(?:&'+re.escape(raw[1])+r'\b|\b'+re.escape(raw[2])+r'\b)[^;]*\);',body[:cleanup.start()]):
                issues.append(dict(path=fact['path'],type='uninitialized_cleanup_in_next_tap_test',
                    symbol=fact['symbol'],cleanup_function=cleanup[1],context=raw[1],observed_ordinal=2,
                    reason="The next TAP fixture invokes cleanup on an uninitialized automatic object."))
    if 'Test function timed out' in log:
        for fact in related_source(box):
            if 'consumed_queue' in fact and fact['path'] not in paths:
                issues.append(dict(type='queue_drain_without_progress',**fact,
                    reason="The controlling queue does not shrink; a different queue is drained in this loop."))
        from itertools import islice
        root = box.root / 'src'
        for file in islice(root.glob('**/*.cpp'), 350):
            box.budget.check_time()
            if file.is_symlink() or file.stat().st_size > 256000:
                continue
            rel = file.relative_to(box.root).as_posix()
            if rel not in paths:
                continue
            code = box.read(rel)
            previous=(box.before.get(rel) or b'').decode(errors='replace')
            for match in re.finditer(r'~(\w+)\(\)\s*\{\s*if\s*\((\w+)\)\s*\2\(\);\s*\}',code):
                name = re.escape(match[1])
                if re.search(r'\b'+name+r'\s*\(\s*(?:const\s+)?'+name+r'\s*(?:&&|&)',code):
                    continue
                copy = re.search(r'\b\w+\s*\(\s*(?:\w+::)*'+name+r'\s+(\w+)\s*\)\s*:\s*(\w+)\(\1\)',code)
                if copy:
                    if match[0] in previous and copy[0] in previous:
                        continue
                    if hasattr(box,'knowledge'):
                        box.knowledge.lookup('copied RAII release callback shared lifetime',origin='source',
                            source={'kind':'inspected_source','path':rel,'evidence_priority':4,
                                    'selection_reason':'observed_release_callback_in_copied_owner'})
                    issues.append(dict(path=rel,type='copied_raii_release_callback',
                        line=code.count('\n',0,match.start())+1,copy_line=code.count('\n',0,copy.start())+1,
                        handle=match[1],release_callback=match[2],copied_member=copy[2],
                        reason="An implicitly copied owner invokes the same release callback in each destructor. The by-value constructor argument is destroyed before the member's lifetime ends."))
    if 'variance test' in log:
        from src.analysis.grid_moments import test_evidence
        observation = test_evidence(box, log)
        if observation:
            issues.append(dict(type='surrogate_variance_estimate', **observation,
                               reason="The sampled interpolant and the analytic density have different moments."))
    if 'andover' in log and 'subtests' in log:
        for path in paths:
            if not path.endswith('.pd'):
                continue
            block = re.search(r"ccs_accum_def\('and',([\s\S]*?)doc_addmissing",box.read(path))
            if block and 'tmp_type' in block[1] and "'char'" in block[1] and not all(key in block[1] for key in ('tmp_init','tmp_reset')):
                issues.append(dict(path=path,type='narrow_boolean_group_initialization',
                                   reason="The narrow logical accumulator inherits its first-value or group-reset expression. Logical conversion in later operations cannot recover a first wide value already narrowed to zero."))
    if (paths and 'Compatibility with CMake <' in log and box.target_arch in {'aarch64','arm64'}
            and box.path('CMakeLists.txt').is_file()):
        from src.domains.portability.simd_inspection import inspect_source
        cmake = box.read('CMakeLists.txt')
        if box.path('debian/control').is_file() and re.search(r'debhelper-compat\s*\(=\s*1[3-9]\)',box.read('debian/control')):
            docs = re.search(r'install\s*\(\s*FILES\s*"[^"]*/COPYING"\s+DESTINATION\s+"?\$\{CMAKE_INSTALL_DATADIR\}/doc/([^)"\s]+)',cmake,re.I)
            doc_name=docs[1] if docs else None
            # GNUInstallDirs defaults DOCDIR to the source project name,
            # which need not be any of Debian's binary package names.
            default_doc=re.search(r'install\s*\(\s*FILES\s*"[^"]*/COPYING"\s+DESTINATION\s+"?\$\{CMAKE_INSTALL_DOCDIR\}',cmake,re.I)
            project=re.search(r'\bproject\s*\(\s*([A-Za-z_][\w.-]*)',cmake,re.I)
            rules=box.read('debian/rules') if box.path('debian/rules').is_file() else ''
            packages=set(re.findall(r'(?m)^Package:\s*(\S+)',box.read('debian/control')))
            if (not doc_name and default_doc and project and project[1] not in packages and
                    re.search(r'\binclude\s*\(\s*GNUInstallDirs\b',cmake,re.I) and
                    not re.search(r'\bset\s*\(\s*CMAKE_INSTALL_DOCDIR\b',cmake,re.I) and
                    not re.search(r'CMAKE_INSTALL_DOCDIR\s*=',rules)):
                doc_name=project[1]
            lists=list((box.root/'debian').glob('*.install'))
            claims=lists+list((box.root/'debian').glob('*.docs'))
            if box.path('debian/not-installed').is_file():claims.append(box.path('debian/not-installed'))
            if doc_name and len(lists)>=2 and not any(re.search(r'(?:share/doc|COPYING|^/?usr/?$)',box.read(f.relative_to(box.root).as_posix()),re.M|re.I) for f in claims):
                issues.append(dict(path='CMakeLists.txt',type='installed_document_unclaimed',
                    staged_document='usr/share/doc/'+doc_name+'/COPYING',
                    hint=f"CMake stages COPYING under usr/share/doc/{doc_name}; the binary install/doc lists do not name it. GNUInstallDirs DOCDIR uses the source project name, which can differ from binary package names. Under compat 13 inspect dh_missing and dh_installdocs, and make the actual package claim the staged file or retain the upstream license through a valid existing packaging path. Do not suppress dh_missing."))
        for path in sorted(set(re.findall(r'(?<![\w./-])([\w./-]+\.(?:cpp|cc|cxx|hpp|h))\b', cmake))):
            if PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts:
                continue
            if not box.path(path).is_file() or box.path(path).stat().st_size > 256_000:
                continue
            item = inspect_source(path, box.read(path))
            if item and item['headers'] and not item['architecture_guards_present']:
                issues.append(dict(path=path, type='active_cmake_source_retains_native_header',
                    hint="This source is explicitly named in the affected CMake project and directly includes native ISA headers without an architecture guard. Determine the actual target, enable the simd capability and inspect the agent-bundled public SIMDe manifest with inspect_simd_portability, then explicitly import it with import_simde_headers if appropriate (this offline inventory does not require a Case dependency index), replace incompatible includes, then trace installed public headers. A CMake policy edit alone leaves this source conflict."))
                break
    for path in paths:
        if path.endswith('.cpp') and 'Test function timed out' in log:
            for line, queue, removed in mismatched_queue_drains(box.read(path)):
                issues.append(dict(path=path,line=line,type='queue_drain_without_progress',
                    hint=f"The loop still waits for {queue} to become empty while consuming {removed}. The loop's controlling queue can never shrink here."))
        if (path.endswith(('.cc','.cpp','.cxx')) and box.target_arch in {'aarch64','arm64'}
                and re.search(r'undefined reference|unresolved external',log,re.I)):
            text = box.read(path)
            if re.search(r'^\s*#\s*if.*(?:SSE|X86|x86)', text, re.M):
                stack = []
                calls = []
                for line, raw in enumerate(text.splitlines(), 1):
                    directive = re.match(r'\s*#\s*(ifn?def|if|endif|else|elif)\b(.*)', raw)
                    if directive:
                        op, cond = directive.groups()
                        if op == 'endif' and stack:
                            stack.pop()
                        elif op in ('else','elif') and stack:
                            stack[-1] = op == 'elif' and bool(re.search(r'SSE|X86|x86',cond))
                        elif op in ('if','ifdef','ifndef'):
                            stack.append(op != 'ifndef' and bool(re.search(r'SSE|X86|x86',cond)))
                    elif not any(stack):
                        call = re.search(r'^\s*(\w+_(?:sse2|sse41))\s*\(',raw)
                        if call:
                            calls.append((line,call[1]))
                if calls:
                    issues.append(dict(path=path, type='similar_unguarded_dispatch', examples=calls[:8],
                        hint="Other call sites in the edited file still name these SIMD entry points outside a recognized ISA guard. Inspect each overload and the portable fallback; every compiled reference must link even when a runtime feature flag is false."))
        if path.endswith('.go') and ('testing.tRunner' in log or 'nil pointer dereference' in log):
            if 'go:linkname' in (box.before.get(path) or b'').decode(errors='replace'):
                for other in box.path(path).parent.glob('*.go'):
                    if other.is_symlink() or other.stat().st_size>256000:
                        continue
                    alt=other.relative_to(box.root).as_posix()
                    bug=re.search(r'if _, err := [^\n]+; err != io.ErrUnexpectedEOF\s*\{\s*return nil, err',box.read(alt))
                    if bug:
                        issues.append(dict(path=alt,type='partial_probe_can_return_nil_nil',source=bug[0],
                            reason="When the public parser succeeds, nil != io.ErrUnexpectedEOF is true. The live caller then returns a nil result and nil error."))
            if re.search(r'if _, err := [^\n]*; err == nil\s*\{\s*return nil,\s*\w+', box.read(path)):
                issues.append(dict(path=path,type='valid_partial_request_rejected',
                    hint="The parser probe succeeded and the new branch immediately returns an error. Continue through the outer buffering loop on success; reject only an actual parser error other than the expected incomplete-input error."))
            if re.search(r'if _, err := [^\n]*; err != io.ErrUnexpectedEOF\s*\{\s*return nil, err', box.read(path)):
                issues.append(dict(path=path, type='nil_parser_error_treated_as_failure',
                    hint="A nil error makes nil != io.ErrUnexpectedEOF true, so this branch returns (nil,nil). Trace a partial buffer that the parser accepts and a delimiter spanning two reads. Guard on err != nil as well as the specific nonfatal short-read exception."))
            if re.search(r'if _, err := [^\n]*; err != io.ErrUnexpectedEOF\s*\{[^}]{0,300}if err == nil\s*\{\s*return nil,', box.read(path)):
                issues.append(dict(path=path, type='partial_success_rejected',
                    hint="A partial parser can accept before the transport delimiter has been consumed. Replacing a nil result with a new mismatch error also rejects such a successful probe; continue accumulating instead."))
        if path.endswith(('.c', '.cc')) and box.before.get(path):
            text = box.read(path)
            if 'default priority' in log and 'uv_thread_self()' in text:
                for body in re.finditer(r'(?m)^.*\b\w+\([^;{}\n]*\)\s*\{([^{}]{1,1600})\}',text):
                    if ('uv_thread_self()' in body[1] and 'uv_thread_' in body[1]
                            and re.search(r'uv_thread_(?:set|get)priority\(',body[1]) and 'check_thread(' in body[1]):
                        issues.append(dict(path=path,type='thread_argument_ignored',line=text.count('\n',0,body.start())+1,
                            reason="The caller supplies a thread handle, but the priority operation uses the current thread instead."))
            if ('soup_server_listen_local' in text and 'g_main_context_push_thread_default' in text
                    and 'g_thread_new' in text and 'soup_server_listen_local' in box.before[path].decode()):
                from src.domains.portability.simd_inspection import STRINGS,uncomment
                executable=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(text))
                for body in re.findall(r'(?m)^\{([\s\S]*?)^\}',executable):
                    if 'soup_server_listen_local' in body and 'g_thread_new' in body and 'g_main_context_push_thread_default' not in body:
                        issues.append(dict(path=path,type='listener_moved_out_of_dispatch_context',
                            hint="The socket is now registered on the caller's thread-default GMainContext but the worker runs a separate event loop. Check which context dispatches SoupServer sources during synchronous client calls. Bind on the worker's original context and use predicate-based startup synchronization."))
                        break
            if ('g_thread_new' in text and 'g_cond_signal' in text and 'g_cond_wait' not in text
                    and 'g_cond_signal' not in box.before[path].decode()):
                issues.append(dict(path=path, type='notification_without_waiter',
                    hint="The new condition signal has no wait at the caller that launches the server. Ensure start cannot return before listen succeeds or a startup error is delivered."))
            if 'g_cond_wait' in text:
                for scope in re.finditer(r'(?m)^([\w \t*]+\([^;{}]*\))\s*\n\{([\s\S]*?)^\}',text):
                    body = scope[0]
                    for name in re.findall(r'(?m)^\s*(\w+)\s*=\s*\w+->(?:error|start_error)\s*;', body):
                        if not re.search(r'\bGError\s*\*\s*(?:const\s+)?'+re.escape(name)+r'\b',body):
                            issues.append(dict(path=path,type='verify_error_local_scope',
                                hint=f"Verify the declaration of {name} in {scope[1][:100]}. An error pointer declared in the worker or inside the object's struct is not a local variable of the caller. Check visible globals before choosing a correction."))
            if 'implicit declaration of function' in log and any('isnan' in case[2] for case in binding_tests(box, log)):
                for body in re.findall(r'(?m)^\{([\s\S]*?)^\}', text):
                    if ('igraph_vector_min(' in body and 'igraph_eccentricity' in body
                            and not re.search(r'igraph_vcount|igraph_vector_(?:size|empty)|\bNAN\b|IGRAPH_NAN',body)):
                        issues.append(dict(path=path,type='empty_vector_minimum',
                            hint="An empty graph produces an empty eccentricity vector. Its mathematical minimum is undefined; do not assume the low-level minimum routine returns NaN. Use an explicit empty branch consistent with the Python test before taking a minimum."))
                if re.search(r'if\s*\([^{};]*(?:size|length)\s*\([^)]*\)\s*==\s*0\s*\)\s*\{(?:\s|/\*[\s\S]*?\*/)*\w+\s*=\s*0\s*;', text):
                    issues.append(dict(path=path, type='empty_binding_value',
                        hint="The empty branch assigns zero; read the cited tests for an explicit isnan assertion and preserve that documented result."))
        if path.endswith('.lua') and 'default priority' in log and box.before.get(path):
            before = box.before[path].decode()
            after = box.read(path)
            if after.count('new_thread(') < before.count('new_thread(') and after.count(':join()') < before.count(':join()') and 'thread_self()' in after:
                issues.append(dict(path=path, type='worker_priority_test_removed',
                    hint="The real worker and its join were removed. Setting priority on the test runner can alter later tests. Keep a worker whose own getter/setter assertions run before it exits, then join it from the parent."))
    return issues



def cdbs_context(box):
    log = original_lines(box)['text']
    man = re.search(r'dh_installman: error: Cannot find .*?"([^"\n]+)"', log)
    pkg = re.search(r'debhelper\.mk:\d+: binary-install/([\w.+-]+)', log)
    if not man or not pkg or not box.path('debian/rules').is_file():
        return None
    if 'cdbs/1/rules/debhelper.mk' not in box.read('debian/rules'):
        return None
    commands = list(re.finditer(r'(?m)^\s*(?:fakeroot\s+)?debian/rules\s+(binary-arch|binary-indep|build-arch|build-indep|binary|build)\b', log))
    packages = {}
    if box.path('debian/control').is_file():
        for paragraph in re.split(r'\n\s*\n', box.read('debian/control')):
            name = re.search(r'(?m)^Package:\s*([\w.+-]+)\s*$', paragraph)
            arch = re.search(r'(?m)^Architecture:\s*(\S[^\n]*)$', paragraph)
            if name and arch:
                packages[name[1]] = arch[1].strip()
    return dict(missing_artifact=man[1], binary_package=pkg[1],
                observed_rules_target=commands[-1][1] if commands else None,
                package_architectures=packages,
                evidence='Original log command and failed binary-install target; debian/control declarations.')


def inactive_cdbs_artifact_hook(box, context):
    if context['observed_rules_target'] not in {'binary-arch', 'build-arch'}:
        return None
    rules = box.read('debian/rules')
    if re.search(r'(?m)^\s*(?:define|ifeq|ifneq|ifdef|ifndef|vpath|VPATH)\b|\$\(eval', rules):
        return None
    from src.build.make_configuration import logical_lines
    graph = {}
    for number, recipe, line in logical_lines(rules):
        if recipe or not line:
            continue
        row = line.split('#', 1)[0].strip()
        target = re.match(r'^([\w./+-]+)\s*::?\s*(?![=])([^;]*)$', row)
        if target:
            dependencies = target[2].split()
            if any('$' in item or '%' in item for item in dependencies):
                return None
            graph.setdefault(target[1], set()).update(dependencies)
    artifact = context['missing_artifact']
    def reaches(start):
        pending = [start]; seen = set()
        while pending:
            name = pending.pop()
            if name == artifact:
                return True
            if name in seen:
                continue
            seen.add(name); pending.extend(graph.get(name, ()))
        return False
    active = {name for name, arch in context['package_architectures'].items() if arch != 'all'}
    roots = {'binary-arch','build-arch','common-build-arch','common-post-build-arch',
             'common-install-arch','common-install-prehook-arch'}
    roots.update(phase+'/'+name for phase in ('build','install','binary-install') for name in active)
    if any(reaches(root) for root in roots):
        return None
    inactive = [name for name in graph if
                re.fullmatch(r'(?:build|install)/[\w.+-]+', name) and
                context['package_architectures'].get(name.split('/', 1)[1]) == 'all' and reaches(name)]
    if not inactive:
        return None
    # An explicit recursive invocation or extra include may supply another edge.
    if re.search(r'(?m)^\t.*(?:\$\(MAKE\)|\bmake\b)', rules):
        return None
    includes = re.findall(r'(?m)^\s*-?include\s+([^\n#]+)', rules)
    if any(any('cdbs/1/' not in token for token in line.split()) for line in includes):
        return None
    return dict(path='debian/rules', type='artifact_only_on_inactive_independent_package',
                observed_rules_target=context['observed_rules_target'],
                binary_package=context['binary_package'], artifact=artifact, inactive_hooks=sorted(inactive),
                hint='The actual architecture-only build excludes Architecture: all packages. The missing artifact is reachable only from those independent-package hooks, with no literal dependency from the active architecture package or common architecture phases. Adding prerequisites to an uninvoked hook does not generate the file before dh_installman; inspect the active package dependency chain.')


def missing_added_object_source(box, path, before, after):
    if not (PurePosixPath(path).name.startswith('Makefile') or path.endswith('.mk')):
        return None
    from src.build.make_configuration import logical_lines
    variable = re.compile(r'^(OFILES|OBJS|OBJECTS|[A-Za-z_]\w*_(?:OFILES|OBJS|OBJECTS))\s*(:=|\+=|\?=|=)\s*(.*)$')
    objects = re.compile(r'(?<![\w./-])([\w./-]+)\.(?:o|obj|\$O|\$\(O\)|\$\{O\}|\$\(OBJEXT\)|\$\{OBJEXT\})(?=\s|$)')
    def entries(code):
        rows = list(logical_lines(code)); result = {}; depth = 0
        for number, recipe, line in rows:
            if recipe or not line:continue
            row = line.split('#',1)[0].strip()
            if re.match(r'^(?:ifeq|ifneq|ifdef|ifndef)\b',row):depth += 1;continue
            if row.startswith('endif'):depth = max(0,depth-1);continue
            if re.match(r'^(?:define|vpath|VPATH)\b',row) or '$(eval' in row:return {},[]
            assignment = variable.match(row)
            if assignment and not depth:
                result.setdefault(assignment[1],set()).update(objects.findall(assignment[3]))
        return result,rows
    old,_ = entries(before);new,rows = entries(after)
    patterns = set(re.findall(r'(?m)^%\.(?:o|obj|\$O|\$\(O\)|\$\{O\})\s*:\s*%(\.(?:c|cc|cpp|cxx|s|S))\s*$',after))
    if not patterns:return None
    if '.s' in patterns and re.search(r'(?m)^%\.s\s*:\s*%\.spp\s*$',after):patterns.add('.spp')
    parent = PurePosixPath(path).parent
    for name, stems in new.items():
        reference = r'\$\('+re.escape(name)+r'\)|\$\{'+re.escape(name)+r'\}'
        if not any(line and re.search(reference,line) and (recipe or ':' in line) for _,recipe,line in rows):continue
        for stem in sorted(stems-old.get(name,set())):
            if '..' in PurePosixPath(stem).parts:continue
            # Explicit targets can generate either the object or its source.
            explicit = re.compile(r'^'+re.escape(stem)+r'\.(?:o|obj|\$O|\$\(O\)|\$\{O\}|c|cc|cpp|cxx|s|S|spp)\s*:')
            if any(not recipe and line and explicit.match(line.strip()) for _,recipe,line in rows):continue
            sources = [(parent/(stem+suffix)).as_posix() for suffix in sorted(patterns)]
            if any(box.path(source).is_file() for source in sources):continue
            return dict(path=path,type='new_object_without_observed_source',variable=name,object_stem=stem,
                        inspected_pattern_sources=sources,
                        hint='A newly selected archive/link object has no source for any observed local compilation pattern and no explicit local generation rule. An object-list entry alone does not provide an implementation. Supply the real source or establish an actual reachable generation rule before finishing; inspect included rules if generation is delegated.')
    return None


def cdbs_issue(box):
    if set(box.modified_paths()) != {'debian/rules'}:
        return []
    log = original_lines(box)['text']
    man = re.search(r'dh_installman: error: Cannot find .*?"([^"\n]+)"',log)
    pkg = re.search(r'debhelper\.mk:\d+: binary-install/([\w.+-]+)',log)
    if not man or not pkg:
        return []
    rules = box.read('debian/rules')
    late = re.search(r'^binary-install/' + re.escape(pkg[1]) + r'\s*::\s*' + re.escape(man[1]) + r'(?:\s|$)', rules, re.M)
    if late and re.search(r'^include .*cdbs/1/rules/debhelper\.mk',rules[:late.start()],re.M):
        return [dict(path='debian/rules', type='late_double_colon_prerequisite',
             hint=f"The included CDBS binary-install/{pkg[1]}:: recipe calls dh_installman first. A subsequent double-colon rule is independent and its prerequisites run too late. Have the preceding install/{pkg[1]} phase generate the manpage after the binary has been built.")]
    old_target = re.search(r'^install/([\w.+-]+)\s*::?\s*' + re.escape(man[1]) + r'(?:\s|$)',rules,re.M)
    if old_target and old_target[1] != pkg[1] and not re.search(r'^(?:binary-)?install/'+re.escape(pkg[1])+r'\s*:',rules,re.M):
        return [dict(path='debian/rules', type='unreached_binary_install_dependency',
             hint=f"The only direct install hook naming {man[1]} in this file belongs to {old_target[1]}, but dh_installman failed for {pkg[1]}. Attach the producer to the active package install phase and order it after its executable exists.")]
    context = cdbs_context(box)
    if context:
        inactive = inactive_cdbs_artifact_hook(box, context)
        if inactive:
            return [inactive]
    return []



def first_make_goal(text):
    from src.build.make_configuration import logical_lines
    explicit=re.findall(r'(?m)^\s*\.DEFAULT_GOAL\s*[:?+]?=\s*([^\n#]+)',text)
    if explicit:
        value=explicit[-1].strip()
        return (value,1) if re.fullmatch(r'[A-Za-z_][\w./-]*',value) else None
    for number,is_recipe,body in logical_lines(text):
        if is_recipe or not body:continue
        row=body.split('#',1)[0].strip()
        if not row:continue
        if re.match(r'^(?:ifeq|ifneq|ifdef|ifndef|include|-include|define)\b',row):return None
        if re.match(r'^(?:export\s+)?[\w.]+\s*(?::=|\?=|\+=|=)',row):continue
        m=re.match(r'^([A-Za-z_][\w./-]*)\s*:(?![=])',row)
        if m:return m[1],number
    return None


def default_goal_contradiction(box,path,before,after):
    if path not in {'Makefile','makefile','GNUmakefile','Makefile.in'}:return None
    old,new=first_make_goal(before),first_make_goal(after)
    if not old or not new or old[0]==new[0] or not new[0].endswith(('.o','.obj')):return None
    log=original_lines(box)['text']
    command=re.search(r'(?m)^[ \t]*(?:make|gmake)(?:[ \t]+-(?:j\d*|l\d*|s|w|r|R|k|B|e))*[ \t]*$',log)
    if not command:return None
    return dict(type='default_make_goal_changed_to_object',path=path,line=new[1],
        previous_goal=old[0],new_goal=new[0],observed_command=command[0].strip(),
        reason='The original build invokes make without an explicit goal. This edit puts a normal object target before the previous first goal and supplies no overriding .DEFAULT_GOAL, so plain make now stops after that object rather than building the original program targets. Preserve the default goal when adding an explicit object rule.')



def shadowed_object_addition(path,before,after):
    if not (PurePosixPath(path).name.startswith('Makefile') or path.endswith('.mk')):return None
    from src.build.make_configuration import logical_lines
    variable=re.compile(r'^(OFILES|OBJS|OBJECTS|[A-Za-z_]\w*_(?:OFILES|OBJS|OBJECTS))\s*(:=|\+=|\?=|=)\s*(.*)$')
    objects=re.compile(r'(?<![\w./-])([\w./-]+\.(?:o|obj|\$O|\$\(O\)|\$\{O\}|\$\(OBJEXT\)|\$\{OBJEXT\}))(?=\s|$)')
    def assignments(text):
        result={};depth=0;dynamic=False;rows=list(logical_lines(text))
        for number,recipe,line in rows:
            if recipe or not line:continue
            row=line.split('#',1)[0].strip()
            if re.match(r'^(?:ifeq|ifneq|ifdef|ifndef)\b',row):depth+=1;continue
            if re.match(r'^endif\b',row):depth=max(0,depth-1);continue
            if row.startswith('define ') or '$(eval' in row:dynamic=True
            m=variable.match(row)
            if m:result.setdefault(m[1],[]).append(dict(line=number,op=m[2],value=m[3],conditional=bool(depth)))
        return result,rows,dynamic
    previous,_,_=assignments(before);current,rows,dynamic=assignments(after)
    if dynamic:return None
    for name,items in current.items():
        old=set().union(*(set(objects.findall(x['value'])) for x in previous.get(name,[]))) if name in previous else set()
        all_new=set().union(*(set(objects.findall(x['value'])) for x in items))-old
        if not all_new:continue
        unconditional=[(i,x) for i,x in enumerate(items) if not x['conditional'] and x['op'] in {'=',':='}]
        if len(unconditional)<2:continue
        index,reset=unconditional[-1]
        if any(x['conditional'] for x in items[index:]):continue
        tail=[reset]+[x for x in items[index+1:] if x['op']=='+=']
        effective=' '.join(x['value'] for x in tail)
        unresolved=re.sub(r'\$\((?:O|OBJEXT)\)|\$\{(?:O|OBJEXT)\}|\$O','',effective)
        if '$' in unresolved:continue
        if any(not recipe and line and re.match(r'^\s*(?:-?include|sinclude)\b',line) and number>reset['line'] for number,recipe,line in rows):continue
        shadowed=all_new-set(objects.findall(effective))
        if not shadowed:continue
        references=(r'\$\('+re.escape(name)+r'\)|\$\{'+re.escape(name)+r'\}')
        consumed=any(line and re.search(references,line) and (recipe or ':' in line) for _,recipe,line in rows)
        if not consumed:continue
        introduced=[x['line'] for x in items[:index] if set(objects.findall(x['value'])) & shadowed]
        if introduced:
            return dict(type='new_object_list_shadowed_by_later_assignment',path=path,line=reset['line'],
                variable=name,unselected_objects=sorted(shadowed),earlier_assignment_lines=introduced[:4],
                reason='New object names appear in an earlier assignment, but a later unconditional = or := resets the same object-list variable. The consumed final value and subsequent additions contain none of these objects. Merely inserting another list before the existing definition does not compile or archive the new implementation; update the effective definition or append after its reset.')
    return None
