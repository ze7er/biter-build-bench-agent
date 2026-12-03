"""Small source windows for actual diagnostic frames. No patch or action is produced."""
from collections import deque
from pathlib import Path
import ast
import hashlib
import json
import re

from src.analysis.dependency_files import DependencyFiles
from src.analysis.diagnostics import normalize_log_line


def source_windows(box, inputs):
    relevant = set(box.knowledge.entries)
    if not relevant.intersection({'documentation_native_producers', 'documentation_graph_rendering',
                                  'documentation_introspection_inputs'}):
        return []
    frames, tokens = [], set()
    native_log={}
    command = None
    graph_failure = False
    bounding_box_failure = False
    graph_packages = {}
    graph_diagnostics={}
    regeneration=None
    archive_lines=None
    recent = deque(maxlen=32)
    for row in box.original_log.iter_line_excerpts():
        line = normalize_log_line(row['text'])
        if "help2man: can't get" in line:
            native_log.setdefault('cli',dict(number=row['number'],text=line[:300]))
        if re.search(r'\b(?:Setting up|Unpacking) python3-rocm-docs\b',line):
            native_log.setdefault('extension_version',dict(number=row['number'],text=line[:300]))
        if 'failed to extract bounding box from generated diagram' in line.lower():
            bounding_box_failure=True
        if regeneration is None and re.match(r'^\s*(?:dh_autoreconf\b|autoreconf\s+-(?:\w*f|\w*i))',line):
            regeneration=dict(line=row['number'],text=line.strip()[:240])
        unavailable=re.search(r'(Layout type|Format):\s*"([^"]+)" not recognized\. Use one of:\s*$',line,re.I)
        if unavailable and len(graph_diagnostics)<8:
            graph_diagnostics.setdefault(unavailable[2],dict(line=row['number'],text=line.strip()[:260]))
        if line.startswith('Installed documentation verification failed.'):
            archive_lines=[]
        elif archive_lines is not None and len(archive_lines)<400:
            archive_lines.append(line[:500])
        if 'documentation_graph_rendering' in relevant and (found_package:=re.search(
                r'\b(?:Unpacking|Setting up) ((?:libgvc\d+|libvaladoc-[\w.-]+|valadoc|libcairo2|doxygen|graphviz))(?::[\w-]+)? \(([^)]+)\)',line)):
            graph_packages[found_package[1]]=found_package[2]
        if ('failed to extract bounding box from generated diagram' in line.lower() or
                ('gvRenderData' in line and 'In function' in line) or '"linked_class_graphs":' in line or
                re.search(r'(?:layout type|format):\s*"[^"]+" not recognized\. use one of:',line,re.I)):
            graph_failure=True
        if re.search(r'^\s*(?:IndexError|KeyError|SyntaxError|AttributeError|sphinx\.errors\.ExtensionError):', line):
            found = [m.groups() for text in recent if (m := re.search(r'File "([^"]+\.py)", line (\d+)', text))]
            for frame in reversed(found):
                if frame not in frames:
                    frames.append(frame)
        if re.search(r'^\s*-?\d+\s*\|\s*\d+\s*:\s*IDENTIFIER\s*:', line):
            tokens.add(line.rsplit(':',1)[-1].strip())
            if len(native_log)<8:
                native_log.setdefault('token_'+line.rsplit(':',1)[-1].strip(),dict(number=row['number'],text=line[:300]))
            if command is None:
                command = next((m[1] for text in reversed(recent)
                    if (m := re.match(r'^\s*((?:\.{1,2}/)[\w./+-]+)\s+\S', text))), None)
        recent.append(line)
    box.document_graph_packages=graph_packages if graph_failure else {}
    box.document_graph_failure=graph_failure
    if graph_failure:
        box.document_graph_trace=dict(empty_provider_lists=graph_diagnostics,template_regeneration=regeneration,
            canonical_worktree_submission=getattr(box,'canonical_worktree_delivery',False))
    if graph_failure and archive_lines:
        try:
            facts=json.JSONDecoder().raw_decode('\n'.join(archive_lines).lstrip())[0]
            links=facts['linked_class_graphs']
            if isinstance(links,dict):
                box.document_link_report=dict(referenced=links.get('referenced'),valid_files=links.get('valid_files'),
                    unresolved=links.get('unresolved_examples',[])[:4],found=facts.get('inheritance_graph',{}).get('examples',[])[:4])
        except (ValueError,KeyError,TypeError,AttributeError):
            pass
    windows = []
    reader = DependencyFiles(inputs/'dependency-file-index.json')
    for path, line in sorted(frames, key=lambda frame:'/sphinx/' in frame[0])[:6]:
        number = int(line)
        if number>1000000:
            continue
        start = max(1,number-6)
        try:
            if path.startswith(('/usr/lib/','/usr/share/')):
                page = reader.content(path,start,13)
                if page.get('text_status') != 'observed':
                    continue
                windows.append(dict(origin='locked_dependency',path=path,lines=page['lines'],sha256=page.get('sha256')))
            else:
                # Sbuild, OBS and the local Make driver use different source prefixes.
                parts=Path(path).parts
                for pos in range(min(8,len(parts))):
                    candidate=Path(*parts[pos:])
                    if candidate.is_absolute() or '..' in candidate.parts:
                        continue
                    local=box.root/candidate
                    if not local.is_file() or local.is_symlink() or not local.resolve().is_relative_to(box.root):
                        continue
                    lines=box.read(candidate.as_posix()).splitlines()
                    windows.append(dict(origin='project',path=candidate.as_posix(),
                                        lines=[dict(number=i+1,text=lines[i][:240]) for i in range(start-1,min(len(lines),number+5))]))
                    break
        except (OSError, ValueError, UnicodeError):
            continue
        if len(windows)>=4:
            break
    if tokens:
        seen=0
        for name in box.root.rglob('*.l'):
            box.budget.check_time()
            if '.pc' in name.parts or name.is_symlink() or not name.is_file() or not name.resolve().is_relative_to(box.root):
                continue
            if name.stat().st_size>512000 or seen>=10:
                continue
            seen+=1
            rel=name.relative_to(box.root).as_posix()
            source=box.read(rel).splitlines()
            observed=[dict(number=i,text=s[:240]) for i,s in enumerate(source,1)
                      if re.search(r'\b(?:TYPE_NAME|IDENTIFIER)\b',s)][:10]
            if observed:
                windows.append(dict(origin='project_scanner',path=rel,lines=observed,
                                    observed_identifier_spellings=sorted(tokens)[:8]))
                break
        if command:
            examined=0
            for rule in box.root.rglob('Makefile*'):
                box.budget.check_time()
                if ('.pc' in rule.parts or rule.name not in ('Makefile','Makefile.in','Makefile.am')
                        or not rule.is_file() or rule.is_symlink() or rule.stat().st_size>512000
                        or not rule.resolve().is_relative_to(box.root)):
                    continue
                if examined>=32:
                    break
                examined+=1
                rel=rule.relative_to(box.root).as_posix()
                hits=[dict(number=i,text=s[:350]) for i,s in enumerate(box.read(rel).splitlines(),1) if command in s]
                if hits:
                    windows.append(dict(origin='effective_build_rule',path=rel,command_from_log=command,lines=hits[:6]))
                    break
    if graph_failure:
        candidates=[box.root/'debian/rules']
        for directory in ('doc','docs','cpp/doc'):
            candidates.extend(box.root/directory/name for name in ('Makefile.am','Makefile.in','Makefile'))
        for file in candidates:
            box.budget.check_time()
            if (not file.is_file() or file.is_symlink() or file.stat().st_size>512000 or
                    not file.resolve().is_relative_to(box.root)):
                continue
            rel=file.relative_to(box.root).as_posix()
            lines=box.read(rel).splitlines()
            starts=[i for i,s in enumerate(lines) if not s.lstrip().startswith('#') and
                    re.search(r'\$\((?:VALADOC|DOXYGEN)\)|(?:^|[;\s])(?:doxygen|valadoc)(?:$|[)\s])',s)]
            if starts:
                indexes=sorted({j for i in starts[:4] for j in range(max(0,i-1),min(len(lines),i+5))})
                if file.name=='Makefile.am':
                    asset_indexes={j for i,line in enumerate(lines) if re.search(r'(?:\*/|/img/|\w+_DATA\s*=|dir\s*=\s*\$\(docdir\))',line)
                                   for j in range(max(0,i-1),min(i+3,len(lines)))}
                    indexes=sorted(set(indexes)|set(sorted(asset_indexes)[:16]))
                windows.append(dict(origin='document_command_in_project',path=rel,
                    lines=[dict(number=j+1,text=lines[j][:280]) for j in indexes]))
            if sum(w['origin']=='document_command_in_project' for w in windows)>=2:
                break
        for file in sorted((box.root/'debian').glob('*.install')):
            box.budget.check_time()
            if not file.is_file() or file.is_symlink() or file.stat().st_size>64000:
                continue
            path=file.relative_to(box.root).as_posix()
            lines=[dict(number=i,text=line[:280]) for i,line in enumerate(box.read(path).splitlines(),1)
                   if '/doc/' in line and not line.lstrip().startswith('#')]
            if lines:
                windows.append(dict(origin='documentation_install_manifest',path=path,lines=lines[:6]))
                break
    if bounding_box_failure:
        bases={box.root,box.root/'doc',box.root/'docs'}
        for window in windows:
            if window['origin']!='document_command_in_project':
                continue
            bases.add((box.root/window['path']).parent)
            for row in window['lines']:
                for match in re.finditer(r'(?:^|[\s;(])cd\s+([\w./+-]+)',row['text']):
                    dest=Path(match[1])
                    if not dest.is_absolute() and '..' not in dest.parts:
                        bases.add(box.root/dest)
        for file in (directory/name for directory in sorted(bases) for name in ('Doxyfile','Doxyfile.in')):
            box.budget.check_time()
            if (not file.is_file() or file.is_symlink() or not file.resolve().is_relative_to(box.root)
                    or '.pc' in file.parts or file.stat().st_size>512000):
                continue
            path=file.relative_to(box.root).as_posix()
            settings=[dict(number=i,text=s[:280]) for i,s in enumerate(box.read(path).splitlines(),1)
                      if re.match(r'^\s*(?:WARN_AS_ERROR|HAVE_DOT|DOT_PATH|DOT_IMAGE_FORMAT|GENERATE_LATEX)\s*=',s)]
            if settings:
                windows.append(dict(origin='effective_doxygen_configuration',path=path,lines=settings))
            if sum(w['origin']=='effective_doxygen_configuration' for w in windows)>=3:
                break
    from src.analysis.documentation_sources import build_chain,sphinx_launch,stub_examples
    windows.extend(build_chain(box,[w['path'] for w in windows if w['origin']=='project_scanner'],'cli' in native_log))
    declarations=stub_examples(box,[w['path'] for w in windows if w['origin']=='project'])
    windows.extend(declarations)
    box.document_typed_api=bool(declarations)
    box.document_pdf_bounds=bounding_box_failure
    if any('/rocm_docs/' in path or '/sphinx/' in path for path,_ in frames):
        windows.extend(sphinx_launch(box))
    box.document_native_log=native_log
    box.document_review_anchors=[(w['path'],row['number'],row['text']) for w in windows
        if w['origin'] in ('effective_build_rule','effective_doxygen_configuration','document_command_in_project',
                           'native_build_source','shipped_type_declarations','sphinx_launcher','sphinx_configuration_inputs')
        for row in w['lines'] if row['text'].strip()][:48]
    versions={}
    for window in windows:
        if window['origin']=='locked_dependency':
            continue
        path=window['path']
        if path not in versions:
            versions[path]=hashlib.sha256((box.root/path).read_bytes()).hexdigest()[:20]
        window['file_version']=versions[path]
    return windows


def prior_edits(inputs,receipt,case_id):
    path=inputs/'prior-candidate-edits.json'
    if not receipt or receipt['exit_code']==0 or path.is_symlink() or not path.is_file() or path.stat().st_size>48000:
        return None
    try:
        data=json.loads(path.read_bytes())
        if data['case_id']!=case_id or data['log_sha256']!=receipt['log_sha256'] or not isinstance(data['diff'],str):
            return None
        basis = data.get('basis', 'previous_invocation')
        if basis not in ('previous_invocation', 'all_preceding_edits_from_released_source'):
            return None
        paths=[p for p in data['paths'][:40] if isinstance(p,str)]
        specs={}
        if basis=='all_preceding_edits_from_released_source' and data.get('released_snapshots'):
            receipt_file=inputs/'prior-build.json'
            if not receipt_file.is_symlink() and receipt_file.is_file() and receipt_file.stat().st_size<=24000:
                pair=json.loads(receipt_file.read_bytes())
                if (pair.get('case_id')==case_id and pair.get('image_id')==receipt['image_id']
                        and pair.get('log_sha256')==receipt['log_sha256'] and pair.get('tree_sha256')==data.get('tree_sha256')
                        and re.fullmatch(r'[a-f0-9]{64}',str(pair.get('tree_sha256')))):
                    specs=data['released_snapshots']
        snapshots={p:spec for p,spec in specs.items() if p in paths and isinstance(spec,dict)
            and set(spec)=={'released_sha256','current_sha256'} and
            all(isinstance(v,str) and re.fullmatch(r'[a-f0-9]{64}',v) for v in spec.values())} if isinstance(specs,dict) else {}
        return dict(basis=basis,paths=paths,diff=data['diff'][:5500],released_snapshots=snapshots)
    except (OSError,UnicodeError,ValueError,TypeError,KeyError):
        return None


def observed_tool_output(inputs,receipt,case_id):
    """Read an optional, log-bound target observation. Treat its content as untrusted data."""
    path=inputs/'document-tool-observations.json'
    if not receipt or path.is_symlink() or not path.is_file() or path.stat().st_size>24000:
        return None
    try:
        data=json.loads(path.read_bytes())
        if data['case_id']!=case_id or any(data[k]!=receipt[k] for k in ('log_sha256','image_id')):
            return None
        if not isinstance(data['method'],str) or not isinstance(data['observations'],(dict,list)):
            return None
        return json.dumps(dict(method=data['method'][:500],output=data['observations']),
                          ensure_ascii=False,separators=(',',':'))[:7800]
    except (OSError,UnicodeError,ValueError,TypeError,KeyError):
        return None


def native_stack_windows(box, observation):
    """Map observed C stack locations to the current source and a called macro's definition."""
    if not observation:
        return []
    windows=[]
    macros={}
    seen=set()
    for match in re.finditer(r'(?<![\w.])((?:[\w+-]+/)+[\w.+-]+\.(?:c|cc|cpp|h)):(\d+)',observation):
        parts=Path(match[1]).parts
        number=int(match[2])
        for i in range(len(parts)-1):
            path=box.root.joinpath(*parts[i:])
            if (path.is_file() and not path.is_symlink() and path.stat().st_size<=512000
                    and path.resolve().is_relative_to(box.root)):
                break
        else:
            continue
        rel=path.relative_to(box.root).as_posix()
        if (rel,number) in seen:
            continue
        seen.add((rel,number))
        try:
            lines=box.read(rel).splitlines()
        except (ValueError,OSError,UnicodeError):
            continue
        if not 1<=number<=len(lines):
            continue
        windows.append(dict(path=rel,source_line=number,origin='current_source_at_observed_native_frame',
            lines=[dict(number=j+1,text=lines[j][:260]) for j in range(max(0,number-4),min(len(lines),number+3))]))
        for name in re.findall(r'\b([A-Z][A-Z_0-9]{2,})\s*\(',lines[number-1]):
            macros[name]=path.parent
        if len(windows)>=4:
            break
    for name,folder in list(macros.items())[:2]:
        for path in sorted(folder.glob('*.h'))[:200]:
            box.budget.check_time()
            if path.is_symlink() or not path.is_file() or path.stat().st_size>512000:
                continue
            rel=path.relative_to(box.root).as_posix()
            try:
                lines=box.read(rel).splitlines()
            except (ValueError,OSError,UnicodeError):
                continue
            found=next((i for i,s in enumerate(lines) if re.match(r'\s*#\s*define\s+'+re.escape(name)+r'\b',s)),None)
            if found is not None:
                windows.append(dict(path=rel,origin='macro_definition_at_observed_frame',name=name,
                    lines=[dict(number=j+1,text=lines[j][:260]) for j in range(found,min(len(lines),found+14))]))
                break
    return windows


def generator_windows(box, observation):
    """Read current definitions named by the runtime observation of an actual emitter."""
    try:
        facts=json.loads(observation)['output']
        if not isinstance(facts,dict):
            return []
        names=facts.get('observed_functions',[])
        relative=facts.get('generator')
        if (not isinstance(names,list) or not names or not isinstance(relative,str) or
                not relative.endswith('.py') or Path(relative).is_absolute() or '..' in Path(relative).parts):
            return []
        file=box.root/relative
        if file.is_symlink() or not file.is_file() or file.stat().st_size>512000 or not file.resolve().is_relative_to(box.root):
            return []
        source=box.read(relative)
        lines=source.splitlines()
        version=hashlib.sha256(file.read_bytes()).hexdigest()[:20]
        return [dict(path=relative,file_version=version,function=node.name,
                lines=[dict(number=j+1,text=lines[j][:280]) for j in range(node.lineno-1,min(node.end_lineno,node.lineno+16))])
            for node in ast.parse(source).body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name in names[:12]][:7]
    except (ValueError,OSError,SyntaxError,TypeError,KeyError,UnicodeError):
        return []
