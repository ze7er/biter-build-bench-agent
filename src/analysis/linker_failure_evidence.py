"""Bounded original linker evidence, with explicit parallel-target uncertainty."""
import re
import shlex
from pathlib import PurePosixPath


FAIL = re.compile(r'\*\*\*\s+\[([^\]\s]+):(\d+):\s*([^\]]+)\]\s+Error\b')


def failed_rules(log):
    rows=[]
    for number,line in enumerate(log.splitlines(),1):
        m=FAIL.search(line)
        if not m:continue
        raw=m[1]
        # GNU make reports paths relative to the recursive make working dir.
        # A leading ../ is a source clue, not permission for traversal.
        while raw.startswith('../'):raw=raw[3:]
        p=PurePosixPath(raw)
        if p.is_absolute() or '..' in p.parts:continue
        rows.append(dict(rule_path=p.as_posix(),rule_line=int(m[2]),target=m[3],original_log_line=number))
    return rows[:12]


def source_paths(log):
    paths=[row['rule_path'] for row in failed_rules(log)]
    for item in hidden_dso_consumers(log):
        for raw in item['shared_inputs']:
            path=raw
            while path.startswith('../'):path=path[3:]
            candidate=PurePosixPath(path)
            if candidate.is_absolute() or '..' in candidate.parts:continue
            parent=candidate.parent
            if parent.name=='.libs':parent=parent.parent
            paths.append((parent/'Makefile.am').as_posix())
    return list(dict.fromkeys(paths))[:12]


def hidden_dso_consumers(log):
    """Bind diagnostic output names to matching commands, never adjacency."""
    outputs=set(re.findall(r'(?m)^.*?ld:\s*(\S+):\s*hidden symbol .+is referenced by DSO',log))
    records=[]
    for number,line in enumerate(log.splitlines(),1):
        if 'libtool: link:' not in line:continue
        try:words=shlex.split(line.split('libtool: link:',1)[1])
        except ValueError:continue
        if '-o' not in words or words.index('-o')+1>=len(words):continue
        output=words[words.index('-o')+1]
        if output not in outputs:continue
        inputs=list(dict.fromkeys(x for x in words if re.search(r'\.so(?:\.\d+)*$',x)))
        if inputs:records.append(dict(output=output,original_command_line=number,shared_inputs=inputs))
        if len(records)>=4:break
    return records


def producer_facts(log,sources,toolbox=None):
    facts=[]
    for consumer in hidden_dso_consumers(log):
        producers=[]
        for library in consumer['shared_inputs']:
            stem=re.sub(r'\.so(?:\.\d+)*$','',PurePosixPath(library).name)
            prefix=re.sub(r'[^A-Za-z0-9_]','_',stem+'.la')
            pattern=re.compile(r'(?m)^\s*'+re.escape(prefix)+r'_(?:LDFLAGS|LIBADD)\s*[:+?]?=.*$')
            for path,text in sources.items():
                if not path.endswith('Makefile.am'):continue
                logical=text.replace('\\\n',' ')
                assignments=pattern.findall(logical)
                if not assignments:continue
                changed=None
                if toolbox is not None:
                    prior=toolbox.before.get(path) if path in toolbox.before else text.encode()
                    if prior is not None:
                        changed=pattern.findall(prior.decode(errors='replace').replace('\\\n',' '))!=assignments
                producers.append(dict(shared_input=library,source=path,automake_target=prefix,
                    current_link_assignments=assignments[:10],link_assignments_changed=changed,
                    suppresses_default_runtime=any('-nostdlib' in x or '-nodefaultlibs' in x for x in assignments)))
        if producers:
            facts.append(dict(kind='original_hidden_DSO_actual_producers',**consumer,producers=producers,
                scope='Explicit shared inputs of the SAME failed output; implicit runtime/transitive inputs still require inspection.',
                next_action='Trace the helper at these DSO producers. Editing a different architecture DSO does not alter a failed consumer that only links this local DSO. Show an effective producer link/compile change, not merely an architecture-labelled target.'))
    return facts


def inspect(log,sources,toolbox=None):
    facts=producer_facts(log,sources,toolbox); steps=[]
    lines=log.splitlines()
    linker_failures=[dict(line=i,text=s[:1200]) for i,s in enumerate(lines,1)
        if re.search(r'BFD .*assertion fail|ld(?:\.[\w-]+)? terminated with signal|hidden symbol .+is referenced by DSO',s,re.I)]
    for row in linker_failures[:3]:
        facts.append(dict(kind='original_linker_diagnostic',**row))
    if linker_failures:
        for rule in failed_rules(log)[:4]:
            src=sources.get(rule['rule_path'])
            fact=dict(kind='failed_make_target',**rule,
                association='The make-reported failed target identifies its recipe; the nearest preceding printed command can belong to another parallel job.')
            if src:
                rows=src.splitlines();start=max(0,rule['rule_line']-5)
                fact['current_source_excerpt']=[dict(line=i+1,text=rows[i]) for i in range(start,min(len(rows),start+20))]
                fact['source_line_numbers_may_shift']=True
                extension=re.search(r'(\.[A-Za-z0-9_]+)$',rule['target'])
                if extension:
                    pattern=re.compile(r'^%'+re.escape(extension[1])+r'\s*:')
                    current=next((i for i,line in enumerate(rows) if pattern.search(line)),None)
                    if current is not None:
                        fact['current_source_excerpt']=[dict(line=i+1,text=rows[i]) for i in
                            range(max(0,current-8),min(len(rows),current+24))]
                        fact['current_pattern_rule_line']=current+1
                        fact['branch_review']='Bind the ORIGINAL failed target filename to these current branch/variable assignments; an unchanged active link is not repaired by edits to other branches.'
            facts.append(fact)
        steps.append('Read the failed target recipe and identify its actual compiler/linker target before attributing a parallel diagnostic to a nearby command.')
    warnings=[dict(line=i,text=s[:1200]) for i,s in enumerate(lines,1)
              if re.search(r'warning:.*(?:GCS|BTI|property note)',s)]
    policies=[dict(line=i,options=re.findall(r'--(?:no-)?fatal-warnings',s),
                   output=(re.search(r'(?:^|\s)-o\s+(\S+)',s).group(1) if re.search(r'(?:^|\s)-o\s+(\S+)',s) else None))
              for i,s in enumerate(lines,1) if '--fatal-warnings' in s and not s.lstrip().startswith('#')]
    if warnings and policies:
        facts.append(dict(kind='link_warning_policy_cooccurrence',warnings=warnings[:2],warning_count=len(warnings),
            commands=policies[-3:],semantics='Warnings may be fatal under the shown policy. Match them to the failed output; no missing undefined-symbol diagnostic is required.'))
        steps.append('Check --fatal-warnings together with the adjacent linker warnings; use supported diagnostic-specific compatibility controls only after matching the failed link.')
    return dict(issues=[],facts=facts,unknown=[],next_steps=steps)


def knowledge_queries(log):
    rows=log.splitlines()
    out=[]
    for s in rows:
        if re.search(r'BFD .*assertion fail|ld(?:\.[\w-]+)? terminated with signal|hidden symbol .+is referenced by DSO',s,re.I):
            out.append(s[:1000])
    if '--fatal-warnings' in log:
        for s in rows:
            if re.search(r'warning:.*(?:GCS|BTI|property note)',s):
                out.append(s[:1000]+'\nObserved linker policy in original commands: --fatal-warnings')
                break
    return list(dict.fromkeys(out))[:4]
