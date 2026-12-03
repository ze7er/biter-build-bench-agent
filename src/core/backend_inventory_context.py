"""Compare already-read Make members that produce the same literal archive.

Object-list differences are source clues, never proof of a missing symbol.
No case names, required interface names, source discovery or patch is embedded.
"""
import hashlib
import json
import posixpath
import re


def backend_inventory_context(toolbox, max_chars=6000):
    observed = {}
    for (path, _, _), item in toolbox.recent_reads.items():
        if not re.fullmatch(r'(?:GNUmakefile|[Mm]akefile|Make\.[\w.-]+)', posixpath.basename(path)):
            continue
        if not item.get('delivered_rows'):
            continue
        if path not in observed or observed[path]['version'] != item['version']:
            observed[path] = dict(version=item['version'], rows={})
        observed[path]['rows'].update({r['number']: r for r in item['delivered_rows']})
    families = {}
    variable_flags = []
    for path, item in sorted(observed.items())[:32]:
        toolbox.budget.check_time()
        try:
            current = toolbox.read(path)
        except (OSError, ValueError, UnicodeError):
            continue
        rows = sorted(item['rows'].items())
        current_version=hashlib.sha256(current.encode()).hexdigest()[:20]
        if current_version != item['version']:
            # A selector edit must not erase unchanged, already-read flag
            # assignments in the same file. Revalidate each retained row.
            current_lines=current.splitlines()
            rows=[(n,r) for n,r in rows if n<=len(current_lines) and current_lines[n-1]==r['text']]
        if not rows or any(r.get('line_truncated') for _,r in rows):
            continue
        lines = []
        for i,(number,row) in enumerate(rows):
            if i and number != rows[i-1][0]+1:
                lines.append('# unobserved source range')
            lines.append(row['text'])
        text = '\n'.join(lines)
        joined = re.sub(r'\\[ \t]*\n', ' ', text)
        assignments = {m[1]:m[2].strip() for m in re.finditer(r'^\s*(\w+)\s*:?=\s*([^\n#]*)',joined,re.M)}
        for name,value in assignments.items():
            if value=='-pthread' and name!='_REENTRANT':
                variable_flags.append(dict(path=path,make_variable=name,expanded_argument=value,
                    clarification='This Make variable expands to the compiler option -pthread. Its variable name is not a C macro definition. GCC on GNU/Linux enables _REENTRANT for -pthread; this does not define '+name+'. A source #ifdef '+name+' requires an actual preprocessor definition from -D or source/configuration. Do not infer that branch from this Make assignment or from -D_THREAD_SAFE.'))
        # Do not evaluate includes, conditionals, functions or computed paths.
        library = assignments.get('LIB','')
        if not re.fullmatch(r'[\w./+-]+\.a',library):
            continue
        archive = posixpath.normpath(posixpath.join(posixpath.dirname(path),library))
        if archive.startswith(('../','/')):
            continue
        rule = re.search(r'^\s*\$\(LIB\)\s*:\s*\$\((\w+)\)\s*$',joined,re.M)
        if not rule or rule[1] not in assignments:
            continue
        tokens = assignments[rule[1]].split()
        if not tokens or len(tokens)>48 or any(not re.fullmatch(r'[\w./+-]+\.(?:o|\$O|\$\(O\))',t) for t in tokens):
            continue
        families.setdefault(archive,[]).append(dict(path=path,file_version=current_version,
            archive=archive,object_variable=rule[1],objects=sorted(tokens)))
    groups=[]
    for archive,members in sorted(families.items()):
        if not 2<=len(members)<=6 or len({tuple(m['objects']) for m in members})<2:
            continue
        union=set().union(*(set(m['objects']) for m in members))
        for member in members:
            member['objects_in_other_members_only']=sorted(union-set(member['objects']))
        trial=groups+[dict(archive=archive,members=members)]
        if len(json.dumps(trial,ensure_ascii=False))<=max_chars-2000:
            groups=trial
    if not groups and not variable_flags:
        return None
    return dict(scope='observed_backend_object_list_differences',families=groups,
        make_variable_vs_preprocessor=variable_flags[:2],target_build='not_run',
        instruction='These already-read makefiles declare the same archive but different object lists. '
            'When selecting a backend, trace any still-required interfaces provided only by the other members. '
            'Check their actual callers and active guards, and supply a real target-compatible provider or an already-supported complete alternative. '
            'An existing directory alone does not establish complete backend support. A compiler threading option does not define an arbitrary project macro. '
            'Differences may be intentional; this is source evidence for focused investigation, not a link-error verdict. Do not remove working functionality or replace required operations with stubs.')
