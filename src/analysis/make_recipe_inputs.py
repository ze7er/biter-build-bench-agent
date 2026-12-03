"""Finite checks for a recipe whose only change is an unbound new variable.

No make execution, shell evaluation or host environment inspection. Literal
includes are read from the repository or supplied checksum-verified archives;
unresolved includes suppress a hard verdict. Optional extra knobs alongside a
real behavior change are never rejected by this check.
"""
import re
from src.analysis.dependency_files import DependencyFiles

REF=re.compile(r'(?<!\$)\$\(([A-Za-z_][A-Za-z0-9_]*)\)|(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)\}')
ASSIGN=re.compile(r'^[ ]*(?:(?:export|override)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\?=|:=|\+=|=)',re.M)
STANDARD={'CC','CXX','AR','AS','LD','MAKE','MAKEFLAGS','SHELL','CURDIR','PATH','CFLAGS','CXXFLAGS','CPPFLAGS','LDFLAGS','LIBS'}


def inspect(toolbox,log,sources):
    result=dict(issues=[],facts=[],unknown=[],next_steps=[])
    if not re.search(r'assertion fail|ld terminated with signal|is referenced by DSO|relocation|shared object',log,re.I):return result
    reader=DependencyFiles(toolbox.root.parents[1]/'input/dependency-file-index.json')
    def normalized(text):
        return re.sub(r'\s+',' ', '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))).strip()
    for path in toolbox.modified_paths()[:16]:
        if path not in sources or path not in toolbox.before or toolbox.before[path] is None:continue
        if path not in {'Makefile','makefile','GNUmakefile','debian/rules'} and not ('/' not in path and path.endswith('.mk')):continue
        try:before=toolbox.before[path].decode('utf-8')
        except UnicodeError:continue
        after=sources[path]
        old_names={a or b for a,b in REF.findall(before)}
        names={a or b for a,b in REF.findall(after)}-old_names-STANDARD
        if not names:continue
        definitions=set(ASSIGN.findall(after));inspected=[];unknown=[];seen=set();literal_paths={}
        def includes(text,depth=0):
            for assignment in re.finditer(r'^[ ]*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\?=|:=|=)\s*(/[^\s$#]+)\s*$',text,re.M):
                literal_paths[assignment[1]]=assignment[2]
            for match in re.finditer(r'^\s*-?include\s+([^\n#]+)',text,re.M):
                words=match[1].split()
                for target in words:
                    target=REF.sub(lambda item:literal_paths.get(item[1] or item[2],item[0]),target)
                    if target in seen:continue
                    seen.add(target)
                    if '$' in target or depth>=3 or len(seen)>12:
                        unknown.append(target);continue
                    try:
                        if target.startswith('/'):
                            rows=[];start=1;complete=False
                            for _ in range(8):
                                page=reader.content(target,start,100)
                                if page.get('text_status')!='observed':break
                                rows.extend(page.get('lines',[]))
                                if not page.get('has_more'):complete=True;break
                                start=page['next_line']
                            if not complete:unknown.append(target);continue
                            content='\n'.join(row['text'] for row in rows)
                        else:
                            content=toolbox.read(target)
                        definitions.update(ASSIGN.findall(content));inspected.append(target)
                        includes(content,depth+1)
                    except (OSError,ValueError,UnicodeError):unknown.append(target)
        includes(after)
        unbound=sorted(names-definitions)
        if not unbound:continue
        without=REF.sub(lambda match:'' if (match[1] or match[2]) in unbound else match[0],after)
        sole_change=normalized(before)==normalized(without)
        other=[p for p in toolbox.modified_paths() if p!=path and not p.startswith('debian/patches/')]
        fact=dict(kind='introduced_recipe_variable_producer',path=path,new_references_without_literal_definition=unbound,
            included_sources_inspected=inspected,unresolved_includes=unknown,
            removing_new_references_restores_original_text=sole_change,other_source_edits=other,
            semantics='With the newly introduced variable unset, this is the same original command. Establish an actual source/default producer; do not assume an undocumented future environment value.')
        result['facts'].append(fact)
        archive_values={match[1]:match[2].strip() for match in re.finditer(
            r'^[ ]*([A-Za-z_][A-Za-z0-9_]*)\s*[:+?]?=\s*([^\n#]+)',after,re.M)
            if match[2].strip().endswith('.a')}
        archive_commands=[]
        for number,line in enumerate(after.splitlines(),1):
            command=re.match(r'^\t[@+\-]?\s*\$\(([A-Za-z_][A-Za-z0-9_]*)\)\s+\$\(([A-Za-z_][A-Za-z0-9_]*)\)\s*$',line)
            if not command or command[1] not in unbound or command[2] not in archive_values:continue
            if not re.search(r'\$\(AR\)[^\n]*\$\('+re.escape(command[2])+r'\)',after):continue
            archive_commands.append(dict(line=number,command_variable=command[1],archive_variable=command[2],
                archive_value=archive_values[command[2]],empty_command_effect='attempts_to_execute_the_archive_itself'))
        if archive_commands:
            fact['new_archive_utility_commands_without_producer']=archive_commands
            result['next_steps'].append('Define a real default for the new archive utility command or remove a redundant step already performed by the archive operation. GNU make does not supply every conventional tool variable; an empty command variable makes the archive pathname the executable.')
            if not unknown:
                result['issues'].append(dict(type='archive_utility_command_requires_binding',code='archive_utility_command_requires_binding',
                    path=path,line=archive_commands[0]['line'],variables=[x['command_variable'] for x in archive_commands],
                    reason='The newly used archive utility has no source/default binding in this rule or its supplied includes. With it empty the recipe attempts to execute the archive produced by AR.'))
        # A recipe-only optional knob without any supplied/default binding is
        # not a repair of the original default invocation. Unknown include
        # producers remain an evidence gap, not an invented undefined proof.
        if sole_change and not other and not unknown:
            result['issues'].append(dict(type='recipe_repair_requires_unprovided_variable',code='recipe_repair_requires_unprovided_variable',path=path,
                reason='The only behavior change is a new variable expansion with no definition in the recipe or its supplied literal includes; with it unset the original failing command is unchanged.',variables=unbound))
            result['next_steps'].append('Add the source-backed applicable default/conditional assignment, or directly pass the supported option at the actual recipe. An unprovided environment knob alone does not change this invocation.')
        elif sole_change:
            result['next_steps'].append('Resolve the cited include/environment producer before claiming that this variable-only change affects the original command; otherwise implement its actual applicable default binding.')
    return result
