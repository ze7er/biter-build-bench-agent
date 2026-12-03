"""Identify direct contradictions between producer failures and consumer-only edits."""
from pathlib import PurePosixPath
from fnmatch import fnmatchcase
import json
import re


def install_pattern(line):
    value=re.sub(r'\$\(wildcard\s+([^\s()]+)\)',r'\1',line.strip())
    if not re.search(r'\*\.(?:png|svg)\b',value):
        return None
    return re.sub(r'\*\.(?:png|svg)\b','*.IMAGE',value)


def recipe_shell_issue(box, paths):
    """Check expansion delimiters in recipe text without executing project commands."""
    for path in paths:
        if path!='debian/rules' and PurePosixPath(path).name not in ('Makefile','Makefile.am','Makefile.in'):
            continue
        if not box.path(path).is_file():
            continue
        lines=iter(enumerate(box.read(path).splitlines(),1))
        for number,line in lines:
            recipe=line.startswith('\t')
            while line.endswith('\\'):
                following=next(lines,None)
                if following is None:
                    break
                line=line[:-1]+' '+following[1].lstrip()
            if not recipe or line.lstrip().startswith('#') or '$(' not in line:
                continue
            for start in re.finditer(r'(?<!\$)\$\(shell[ \t]+',line):
                depth=1
                for token in re.findall(r'[()]',line[start.end():]):
                    depth+=1 if token=='(' else -1
                    if depth==0:
                        break
                if depth:
                    return dict(path=path,line=number,type='unterminated_make_shell_expansion_in_recipe',
                                excerpt=line[start.start():start.start()+240],unclosed_delimiters=depth,
                                hint='On expansion GNU Make counts parentheses before shell quoting takes effect. The current logical recipe has no matching closing delimiter for this function.')
    return None


def automake_asset_tail(source, basename):
    """Resolve a single literal DATA file or glob below docdir in a plain Automake rule."""
    source=re.sub(r'\\\r?\n[ \t]*',' ',source)
    if re.search(r'^(?:install-data-(?:hook|local)|docdir\s*[:+?]?=)',source,re.M):
        return None
    results=[]
    for match in re.finditer(r'^(nobase_)?(\w+)_DATA\s*=\s*([^\n]+)',source,re.M):
        nobase,primary,rhs=match.groups()
        words=re.sub(r'\$\(wildcard\s+([^\s()]+)\)',r'\1',rhs).split()
        for word in words:
            if not re.fullmatch(r'[\w./*+-]+',word) or not fnmatchcase(basename,PurePosixPath(word).name):
                continue
            pattern=PurePosixPath(word)
            if pattern.is_absolute() or '..' in pattern.parts or '*' in str(pattern.parent):
                continue
            suffix=''
            if primary!='doc':
                definitions=re.findall(r'^'+re.escape(primary)+r'dir\s*=\s*\$\(docdir\)((?:/[\w.+-]+)*)\s*$',source,re.M)
                if len(definitions)!=1:
                    continue
                suffix=definitions[0].lstrip('/')
            parts=pattern.parent if nobase else PurePosixPath()
            results.append(PurePosixPath(suffix)/parts/basename)
    return results[0] if len(results)==1 else None


def installed_asset_issue(box,paths):
    try:
        rows=json.loads(getattr(box,'document_review_observations','') or '{}').get('output')
    except (TypeError,ValueError):
        return None
    if not isinstance(rows,list) or not rows or not isinstance(rows[0],dict):
        return None
    facts=rows[0]
    archive=facts.get('archive_check') or {}
    missing=archive.get('unresolved') or []
    if not missing or archive.get('valid_files')!=archive.get('references') or not isinstance(missing[0],str):
        return None
    expected=PurePosixPath(missing[0])
    observed={PurePosixPath(f['path']) for f in archive.get('found',[]) if isinstance(f,dict) and isinstance(f.get('path'),str)}
    if any(PurePosixPath(p).name not in ('Makefile.am','Makefile.in') for p in paths):
        return None
    for path in paths:
        before=box.before.get(path)
        if PurePosixPath(path).name!='Makefile.am' or not before or not box.path(path).is_file():
            continue
        old=automake_asset_tail(before.decode(errors='replace'),expected.name)
        new=automake_asset_tail(box.read(path),expected.name)
        if old is None or new is None:
            continue
        for mapping in facts.get('package_mapping',[]):
            fields=mapping.split() if isinstance(mapping,str) else []
            if len(fields)!=2 or not fields[0].endswith('/*'):
                continue
            root=PurePosixPath(fields[1])
            if expected.is_relative_to(root) and root/old in observed and root/new!=expected:
                return dict(path=path,type='current_install_rule_disagrees_with_measured_html_reference',
                    archive_before=str(root/old),predicted_from_current_data_primary=str(root/new),
                    required_by_html=str(expected),mapping=mapping,target_build='not_run')
    return None


def automake_interpreter_issue(box, paths):
    for path in paths:
        if PurePosixPath(path).name!='Makefile.am' or not box.path(path).is_file():
            continue
        source=box.read(path)
        for match in re.finditer(r'^([A-Z][A-Z0-9_]*)_PYTHON[ \t]*[:?]?=[ \t]*([^#\n]+)',source,re.M):
            name=match[1]+'_PYTHON'
            if match[1]=='EXTRA' or re.search(r'^'+re.escape(match[1])+r'dir\s*[:?+]?=',source,re.M):
                continue
            if not re.search(r'^\t[ @+\-]*(?:\$\(AM_V_\w+\)[ \t]*)*\$\('+name+r'\)[ \t]+\S',source,re.M):
                continue
            directory_assignment=r'^(?:AC_SUBST\(\[?'+re.escape(match[1])+r'dir\b|'+re.escape(match[1])+r'dir\s*[:?+]?=)'
            includes=re.findall(r'^include\s+\$\(top_srcdir\)/([\w./-]+)\s*$',source,re.M)
            if any(re.search(directory_assignment,text,re.M) for _,text in local_definitions(box,['configure.ac','configure.in',*includes])):
                continue
            return dict(path=path,type='automake_install_primary_used_as_interpreter',
                variable=name,expected_directory_variable=match[1]+'dir',line=source.count('\n',0,match.start())+1,
                hint='Automake parses the _PYTHON suffix as an install primary. This definition is also consumed as an interpreter command. Check both meanings and the directory definition before submission.')
    return None


def local_definitions(box, paths):
    for path in dict.fromkeys(paths):
        if PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts:
            continue
        try:
            if box.path(path).is_file():
                yield path,box.read(path)
        except (OSError,UnicodeError,ValueError):
            continue


def direct_script_issue(box, paths):
    """Resolve direct script invocations in maintained Make recipes without running them."""
    for path in paths:
        if PurePosixPath(path).name!='Makefile.am' or not box.path(path).is_file():
            continue
        source=box.read(path)
        assignments=dict(re.findall(r'^([A-Za-z_]\w*)\s*:?=\s*([^\s#]+)[ \t]*$',source,re.M))
        for number,line in enumerate(source.splitlines(),1):
            if not line.startswith('\t'):
                continue
            command=re.sub(r'^(?:[@+\-]|\$\(AM_V_[A-Za-z0-9_]+\))*','',line.strip()).strip()
            word=command.split(None,1)[0] if command else ''
            if match:=re.fullmatch(r'\$\((\w+)\)',word):
                word=assignments.get(match[1],'')
            launch=re.fullmatch(r'(\$\(top_srcdir\)/|\$\(srcdir\)/|\./)([\w./+-]+\.(?:py|sh|pl))',word.strip('"\''))
            if not launch or '..' in PurePosixPath(launch[2]).parts:
                continue
            script=PurePosixPath(launch[2])
            if launch[1]!='$(top_srcdir)/':
                script=PurePosixPath(path).parent/script
            helper=box.path(str(script))
            if helper.is_file() and not helper.is_symlink() and not (helper.stat().st_mode & 0o111) and 'chmod' not in source:
                return dict(path=path,line=number,type='new_script_invoked_directly_without_execute_bit',
                    launch_word=word,script=str(script),mode=oct(helper.stat().st_mode & 0o777),
                    hint='This recipe directly executes a non-executable script. Trace the actual first command word and its recorded mode.')
    return None


def indirect_call_result_issue(box, paths):
    """Identify a pointer-returning callback used directly as an integer status."""
    for path in paths:
        if PurePosixPath(path).suffix not in ('.c','.h','.py','.sh') or not box.path(path).is_file():
            continue
        text=box.read(path)
        if 'dlsym' not in text:
            continue
        # Keep line numbers stable. Generated C in a Python string or shell
        # heredoc carries exactly the same declaration as a standalone C file.
        text=re.sub(r'/\*.*?\*/|//[^\n]*',lambda m:'\n'*m[0].count('\n'),text,flags=re.S)
        for typedef in re.finditer(r'(?m)^\s*typedef\s+void\s*\*\s*\(\s*\*\s*(\w+)\s*\)\s*\(',text):
            for use in re.finditer(r'(?m)^[ \t]*(?:static\s+)?'+re.escape(typedef[1])+r'\s+(\w+)\s*(?:=\s*NULL\s*)?;',text):
                tail=text[use.end():].split('\n}',1)[0]
                if not re.search(r'\b'+re.escape(use[1])+r'\s*=\s*[^;]*;',tail):
                    continue
                for call in re.finditer(r'(?m)^[ \t]*(?:int\s+)?(\w+)\s*=\s*'+re.escape(use[1])+r'\s*\([^;]*\)\s*;',tail):
                    if not (call[0].lstrip().startswith('int ') or re.search(r'\bint\s+'+re.escape(call[1])+r'\s*(?:=\s*[-\d]+\s*)?;',text[max(0,text.rfind('{',0,use.start())):use.end()+call.start()])):
                        continue
                    return dict(path=path,type='pointer_return_assigned_to_integer_status',pointer_type=typedef[1],
                        function_pointer=use[1],integer_destination=call[1],line=text.count('\n',0,use.end()+call.start())+1,
                        hint='The declared return type of this indirect call is void*. The destination is int. Review the callee ABI and the declaration used at the call site.')
    return None


def graph_producer_lines(source):
    """Compare build-time commands separately from rules that only install output."""
    lines=[]
    installing=False
    for line in re.sub(r'\\\r?\n[ \t]*',' ',source).splitlines():
        stripped=line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        if not line.startswith('\t'):
            installing=bool(re.match(r'install-[\w-]+\s*:',stripped))
        if installing or re.match(r'(?:doc\w*dir|\w+_DATA|common_doc_files)\s*[+:?]?=',stripped):
            continue
        lines.append(' '.join(stripped.replace('--use-svg-images','').split()))
    return lines


def graph_build_contracts(box, paths):
    """Check how maintained document build rules deliver artifacts to their consumers."""
    findings=[]
    templates={str(PurePosixPath(p).with_suffix('.am')) for p in paths if PurePosixPath(p).name in ('Makefile.am','Makefile.in')}
    if not templates:
        return findings
    for path in sorted(templates):
        if not box.path(path).is_file():
            continue
        source=box.read(path)
        if '--doclet=devhelp' not in source:
            continue
        generated=str(PurePosixPath(path).with_suffix('.in'))
        if generated in paths and path not in paths and len(paths)==1:
            first=box.read(generated).splitlines()[:5]
            cached=getattr(box,'document_autoreconf_line',None)
            if cached is None and any('generated' in line.lower() and 'automake' in line.lower() for line in first):
                cached=next((row['number'] for row in box.original_log.iter_line_excerpts()
                             if re.search(r'^\s*(?:dh_autoreconf\b|autoreconf\s+-(?:\w*f|\w*i))',row['text'])),0)
                box.document_autoreconf_line=cached
            if cached:
                findings.append(dict(path=generated,type='sole_edited_template_regenerated_from_unmodified_automake_source',
                    maintained_template=path,regeneration_log_line=cached))
        logical=re.sub(r'\\\r?\n[ \t]*',' ',source)
        active='\n'.join(line for line in logical.splitlines() if not line.lstrip().startswith('#'))
        empty=getattr(box,'document_graph_trace',{}).get('empty_provider_lists',{})
        before=box.before.get(path)
        if ('dot' in empty and 'cmapx' in empty and before and
                set(paths)<={path,generated} and '--use-svg-images' in active and
                graph_producer_lines(before.decode(errors='replace'))==graph_producer_lines(source)):
            findings.append(dict(path=path,type='unchanged_layout_and_map_producer',observed=[empty['dot'],empty['cmapx']],
                hint='Only the image selection or installation changed. Trace how this child obtains the two providers reported unavailable in its build log.'))
        if getattr(box,'document_graph_packages',{}) or empty:
            helpers=set(p for p in paths if PurePosixPath(p).suffix in ('.c','.h','.py','.sh'))
            for name in re.findall(r'(?<![\w./-])([\w+-]+\.(?:c|h|sh|py))\b',active):
                helpers.add(str(PurePosixPath(path).parent/name))
            code=active
            for helper,body in local_definitions(box,sorted(helpers)):
                if helper.endswith(('.c','.h')):
                    body=re.sub(r'/\*.*?\*/|//[^\n]*',' ',body,flags=re.S)
                code+='\n'+'\n'.join(line for line in body.splitlines() if not line.lstrip().startswith('#'))
            staged=re.search(r'\bsymlink(?:_to)?\b|\bln\s+-[a-zA-Z]*s',code)
            child=re.search(r'\bexec\w*\b|\$\((?:VALADOC|DOT)\)',code)
            if staged and child and 'GVBINDIR' in code and 'libgvplugin_' in code and not re.search(
                    r'gvconfig|gvAddLibrary|gvContextPlugins|config(?:\d+|\*|%|\[)|dot[^\n]{0,50}[\s"\']-c\b',code):
                findings.append(dict(path=path,type='private_graphviz_plugin_directory_without_visible_registration',
                    inspected_helpers=sorted(helpers)[:10],
                    hint='The changed launch path stages plugin libraries and exports a private GVBINDIR before exec. No registry, rescan or direct registration is visible in the inspected sources. Identify the actual provider registration used by the child and correct the source if missing.'))
        for declaration in re.finditer(r'^noinst_LTLIBRARIES\s*\+?=\s*([^\n]+)',active,re.M):
            for lib in re.findall(r'\b([\w.-]+)\.la\b',declaration[1]):
                product='.libs/'+lib+'.so'
                if product not in active or '-rpath' in active or re.search(r'_LDFLAGS\s*[:+?]?=[^\n]*\$[({]',active):
                    continue
                if re.search(r'^[^\n#]*'+re.escape(product)+r'\s*:',active,re.M):
                    continue
                findings.append(dict(path=path,type='shared_object_consumed_from_uninstalled_convenience_library',
                    declaration=declaration[0],consumer_product=product,
                    hint='Without a runtime installation directory Libtool normally produces a convenience archive. Trace the producer of this exact loadable .so; -module or a .la prerequisite alone does not supply it.'))
        # Only consider the simple DATA pattern for a devhelp index and generated
        # images in its adjacent img/ directory. Custom install hooks are unknown.
        html=re.search(r'^doc_DATA\s*=.*?\$\(addprefix\s+([\w./+-]+/),[^\n]*?\bindex\.htm\b',active,re.M)
        if html and html[1]+'img/*.svg' in active:
            probe='DocType.svg'
            actual=automake_asset_tail(source,probe)
            if actual is not None and actual!=PurePosixPath('img')/probe:
                findings.append(dict(path=path,type='devhelp_images_change_directory_relative_to_installed_index',
                    generator_layout=html[1]+'img/',index_staging_directory='$(docdir)',
                    installed_image_relative_to_index=str(actual),expected_relative_to_index='img/'+probe,
                    hint='This is a sample basename traced through the current DATA primary. The devhelp doclet emits relative img/ URLs. Inspect any downstream relocation of the whole HTML tree.'))
    return findings


def diagram_source_evidence(box, paths):
    """Show the Agent what its current recipe and helper actually contain."""
    if not (getattr(box,'document_graph_packages',{}) or getattr(box,'document_graph_failure',False)):
        return {}
    observations=[]
    for path in paths:
        if path.startswith('debian/patches/') or not box.path(path).is_file():
            continue
        if PurePosixPath(path).suffix not in ('.py','.sh','.c','.am','.in') and path!='debian/rules':
            continue
        source=box.read(path)
        if not any(s in source for s in ('VALADOC','GVBINDIR','gvRenderData','--doclet=devhelp')):
            continue
        code='\n'.join(s for s in source.splitlines() if not s.lstrip().startswith(('#','/*','*','//')))
        options=[k for k in ('--doclet=devhelp','--use-svg-images','gvconfig','dot -c','GVBINDIR','LD_PRELOAD','gvRenderData') if k in code]
        globs=sorted({p for p in re.findall(r'[\w*?.-]+\.so[\w*?.-]*',code) if '*' in p and
                      any(fnmatchcase('libgvplugin_core.so'+suffix,p) for suffix in ('','.1','.1.2'))})
        row=dict(path=path,literal_interfaces=options)
        if PurePosixPath(path).name=='Makefile.am':
            launches=[]
            for match in re.finditer(r'^([A-Za-z_]\w*)\s*:?=\s*\$\((\w+)\)\s+(\S+\.(?:py|sh|pl))\s*$',source,re.M):
                alias,interpreter,script=match.groups()
                if not re.search(r'^\t[^\n]*\$\('+re.escape(alias)+r'\)',source,re.M):
                    continue
                directory=PurePosixPath(path).parent
                locations=[path,str(directory/'Makefile.in'),'configure.ac','configure.in']
                locations.extend(re.findall(r'^include\s+\$\(top_srcdir\)/([\w./-]+)\s*$',source,re.M))
                references=[]
                for item,definition in local_definitions(box,locations):
                    for i,line in enumerate(definition.splitlines(),1):
                        if re.search(r'^\s*'+re.escape(interpreter)+r'\s*[:?+]?=|\bAC_\w+\(\[?'+re.escape(interpreter)+r'\b|\bAM_PATH_'+re.escape(interpreter)+r'\b',line):
                            references.append(dict(path=item,line=i,text=line[:150]))
                launches.append(dict(command_alias=alias,interpreter_variable=interpreter,script=script,
                    definitions_or_probes=references[:5],searched_files=locations))
            if launches:
                row['helper_launches']=launches
        if globs:
            row['provider_selectors']=[dict(glob=p,matches_versioned_example=fnmatchcase('libgvplugin_core.so.1',p)) for p in globs]
        observations.append(row)
    return dict(scope='literal_source_observations_for_model_review',files=observations,
        packages_from_log=getattr(box,'document_graph_packages',{}),
        limits='Literal references in changed files; inspect actual command, environment and any other implementation before deciding.') if observations else {}


def candidate_issue(box):
    knowledge = getattr(getattr(box, 'knowledge', None), 'entries', {})
    active=getattr(box,'document_failure_active',False)
    if (not active and not any(key.startswith('documentation_') for key in knowledge)) or getattr(box,'original_log',None) is None:
        return None
    changed = box.modified_paths()
    effective = [p for p in changed if not p.startswith('debian/patches/')]
    pointer_issue=indirect_call_result_issue(box,effective)
    if pointer_issue:
        return pointer_issue
    if active or 'documentation_introspection_inputs' in knowledge:
        make_issue=recipe_shell_issue(box,effective) or automake_interpreter_issue(box,effective) or direct_script_issue(box,effective)
        if make_issue:
            return make_issue
    if active:
        asset_issue=installed_asset_issue(box,effective)
        if asset_issue:
            return asset_issue
    if changed and not effective:
        from src.build.source_patches import quilt_metadata
        try:
            applied = quilt_metadata(box, 'applied-patches').splitlines()
        except (OSError, ValueError):
            return None
        if all(p.removeprefix('debian/patches/') in applied for p in changed):
            from src.build.source_patches import published_series_unchanged
            if published_series_unchanged(box):
                paths=getattr(box,'document_producer_paths',[])
                if not paths:
                    return None
                return dict(path=paths[0],type='released_series_restored_without_effective_producer_change',
                    effective_source_changes=[],related_producers=paths[:6],
                    hint='All current series files match the independently unpacked release. This invocation restored history; the effective producer has not changed. Evaluate the actual failing command in the current source.')
            return dict(path=changed[0], type='only_already_applied_quilt_metadata_changed',
                        patches=changed[:12], effective_source_changes=[],
                        hint='All changed files are recorded in .pc/applied-patches. The current checkout used by the build still contains the same producer and effective build rules. Inspect the actual input used by the failing command and the ordering of the recorded patches.')
    if not effective or 'documentation_graph_rendering' not in knowledge:
        return None
    categories=set()
    for path in effective:
        before=box.before.get(path)
        if before is None or len(before)>2*1024*1024 or not box.path(path).is_file():
            return None
        try:
            a=before.decode().splitlines()
            b=box.read(path).splitlines()
        except (ValueError,UnicodeError,OSError):
            return None
        if len(a)!=len(b):
            return None
        for old,new in zip(a,b):
            if old==new:
                continue
            original_pattern=install_pattern(old)
            if original_pattern is not None and original_pattern==install_pattern(new):
                categories.add('image_install_pattern')
            elif PurePosixPath(path).name.lower().startswith('doxyfile') and all(
                    re.fullmatch(r'\s*WARN_AS_ERROR\s*=\s*(?:YES|NO|FAIL_ON_WARNINGS(?:_PRINT)?)\s*',s) for s in (old,new)):
                categories.add('warning_policy')
            else:
                return None
    if len(categories)!=1:
        return None
    kind=categories.pop()
    for row in box.original_log.iter_line_excerpts():
        text=row['text']
        if kind=='image_install_pattern' and re.search(r'(?:layout type|format):\s*"[^"]+" not recognized\. Use one of:\s*$',text,re.I):
            return dict(path=effective[0],type='installed_glob_only_with_failed_graph_producer',
                        original_log_line=row['number'],diagnostic=text[:350],
                        hint='The only effective edits change asset selection by the installer. The graph client still receives the same inputs and reports an empty set of supported layouts or formats.')
        if kind=='warning_policy' and 'failed to extract bounding box from generated diagram' in text.lower():
            return dict(path=effective[0],type='warning_policy_only_with_unreadable_diagram',
                        original_log_line=row['number'],diagnostic=text[:350],
                        hint='Only the Doxygen warning policy changed. The producer output and the code reading its bounds are identical to the failed invocation.')
    return None
