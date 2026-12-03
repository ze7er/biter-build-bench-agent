"""Narrow source contracts for newly added IFUNC shared-link probes."""
import ast
import re
import shlex


def selector_evidence(toolbox,sources):
    """Read an existing boolean CLI selector and its emitted feature control."""
    try:
        target=toolbox.path('configure')
        if not target.is_file() or target.stat().st_size>128000:return []
        configuration=toolbox.read('configure');tree=ast.parse(configuration)
    except (OSError,ValueError,SyntaxError,UnicodeError):return []
    selectors=[]
    for node in ast.walk(tree):
        if not isinstance(node,ast.If) or not isinstance(node.test,ast.Compare):continue
        literals=[part.value for part in ast.walk(node.test) if isinstance(part,ast.Constant) and isinstance(part.value,str)]
        option=next((part for part in literals if re.fullmatch(r'--no-[a-z-]*ifunc[a-z-]*',part)),None)
        if not option or not any(isinstance(op,ast.Eq) for op in node.test.ops):continue
        for statement in node.body:
            if not isinstance(statement,ast.Assign) or not isinstance(statement.value,ast.Constant) or statement.value.value is not False:continue
            names=[item.id for item in statement.targets if isinstance(item,ast.Name)]
            for name in names:
                defaults=any(isinstance(item,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in item.targets)
                    and isinstance(item.value,ast.Constant) and item.value.value is True for item in tree.body)
                writers=[]
                for context in ast.walk(tree):
                    if not isinstance(context,ast.With):continue
                    segment=ast.get_source_segment(configuration,context) or ''
                    for expression in ast.walk(context):
                        if (isinstance(expression,ast.IfExp) and isinstance(expression.test,ast.Name) and expression.test.id==name
                            and isinstance(expression.body,ast.Constant) and expression.body.value=='1\n'
                            and isinstance(expression.orelse,ast.Constant) and expression.orelse.value=='0\n'
                            and 'ifunc' in segment and 'open(' in segment):writers.append(context.lineno)
                if defaults and writers:selectors.append((option,node.lineno,writers))
    facts=[]
    for option,line,writers in selectors[:2]:
        for path,text in sources.items():
            if path!='debian/rules' and not path.endswith('Makefile'):continue
            for command in text.splitlines():
                if not re.match(r'^\t\s*\./configure(?:\s|$)',command) or command.rstrip().endswith('\\'):continue
                if '#' in command or option in command:continue
                facts.append(dict(kind='source_confirmed_optional_feature_selector',path=path,
                    command=command, supported_option=option,
                    selector_definition=dict(path='configure',line=line,control_writer_lines=writers),
                    reason='The current source implements this negative selector and writes its disabled IFUNC control. This is an explicit compatibility route for the already-failed target, instead of depending on an accidental probe error. Review the existing fallback API and object providers before accepting.'))
    return facts[:2]


def inspect(toolbox,log,sources):
    report=dict(issues=[],facts=[],unknown=[],next_steps=[],proposals=[])
    if not re.search(r'BFD .*assertion fail.+aarch64',log,re.I):return report
    report['facts']=selector_evidence(toolbox,sources)
    modified=toolbox.modified_paths()
    for path in modified[:16]:
        if path not in sources or not toolbox.before.get(path):continue
        text=sources[path];before=toolbox.before[path].decode(errors='replace')
        if not text.startswith('#!/bin/sh'):continue
        old_lines=before.splitlines();added=[line for line in text.splitlines() if line not in old_lines]
        for number,line in enumerate(text.splitlines(),1):
            if line in old_lines or '-shared' not in line:continue
            try:words=shlex.split(line)
            except ValueError:continue
            if len(words)<5 or not words[0].startswith('scripts/') or '-o' not in words:continue
            if words.index('-o')+1>=len(words):continue
            workdir=words[1]
            if not re.fullmatch(r'[A-Za-z0-9_-]+',workdir):continue
            output=words[words.index('-o')+1]
            cfiles=[word for word in words if word.endswith('.c') and '/' not in word]
            if not 1<=len(cfiles)<=4:continue
            try:
                config=toolbox.path('configure')
                if not config.is_file() or config.stat().st_size>128000:continue
                configuration=toolbox.read('configure')
                helper=words[0].rsplit('/',1)[-1]
                marker=next((i for i,row in enumerate(configuration.splitlines()) if '/scripts/'+helper in row),None)
                if marker is None:continue
                helper_source='\n'.join(configuration.splitlines()[marker:marker+8])
                changes_directory='cd "$1"; shift' in helper_source
            except (OSError,ValueError,UnicodeError):continue
            c_sources=[]
            for filename in cfiles:
                source_path=workdir+'/'+filename
                try:
                    src=toolbox.path(source_path)
                    if src.is_file() and src.stat().st_size<=32000:
                        c_sources.append((source_path,toolbox.read(source_path)));continue
                except (OSError,ValueError,UnicodeError):continue
                # The parent shell writes this literal relative filename, but
                # only the child compiler helper changes its working directory.
                writer=re.search(r'>\s*'+re.escape(filename)+r'(?:\s|$)',text)
                expected_writer=re.search(r'>\s*'+re.escape(source_path)+r'(?:\s|$)',text)
                parent_cd=re.search(r'(?m)^\s*(?:cd\s|.*&&\s*cd\s)',text)
                if changes_directory and writer and not expected_writer and not parent_cd:
                    code='probe_input_written_outside_helper_workdir'
                    report['issues'].append(dict(type=code,code=code,path=path,line=number,
                        helper=words[0],written_path=filename,required_path=source_path,
                        reason='The parent shell writes the new input relative to the build root. The generated compiler helper changes directory only in its child process, so this command reads a different, unproduced file. That incidental failure is not a linker capability result.'))
            if changes_directory and output.startswith(workdir+'/') and not re.search(r'\bmkdir\b',text):
                code='probe_output_repeats_helper_workdir'
                report['issues'].append(dict(type=code,code=code,path=path,line=number,output=output,
                    helper=words[0],helper_definition_path='configure',workdir=workdir,
                    reason='The actual generated compiler helper changes into its first argument. This newly added relative output repeats that directory, selecting a nested output path with no producer instead of the intended probe file. A failed output creation is not an IFUNC compatibility test.'))
            if not c_sources:continue
            c_source='\n'.join(source for _,source in c_sources)
            source_path=c_sources[0][0]
            symbols=[]
            for statement in c_source.split(';'):
                if '__attribute__((ifunc(' not in statement:continue
                prefix=statement.split('__attribute__',1)[0]
                declarations=re.findall(r'\b([A-Za-z_]\w*)\s*\([^()]*\)\s*$',prefix)
                if declarations:symbols.append(declarations[-1])
            definition_only=[name for name in symbols if len(re.findall(r'\b'+re.escape(name)+r'\b',c_source))==1]
            sole_probe_change=(len(modified)==1 and all(not row.strip() or row.lstrip().startswith('#') or row==line
                or row.lstrip().startswith('rm -f ') for row in added))
            if definition_only:
                report['facts'].append(dict(kind='IFUNC_probe_reference_coverage',path=path,line=number,source=source_path,
                    exported_IFUNC_symbols=definition_only,original_public_entry_references=0,
                    semantics='The probe only defines the IFUNC entry; it never calls it or takes its address. This does not exercise the reported IFUNC/GOT reference contract.'))
                if sole_probe_change and len(cfiles)==1:
                    code='definition_only_IFUNC_probe_leaves_failure_contract_uncovered'
                    report['issues'].append(dict(type=code,code=code,path=path,line=number,probe_source=source_path,
                        reason='The only semantic change is a definition-only shared probe. It contains no reference/address demand on the exported IFUNC, so it does not cover the original AArch64 IFUNC/GOT failure or force the existing compatibility path.'))
            if report['issues']:
                report['next_steps'].append('Inspect the helper actual working directory and the probe emitted symbol references. Prefer an existing source-supported compatibility selector for the already-failed target. A probe-only fix must cover the same public-entry GOT/address demand and real link context; incidental probe errors must not silently select fallback.')
    return report
