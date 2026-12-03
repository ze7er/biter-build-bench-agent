"""Check newly consumed substitution slots against real configuration producers."""
import re


def inspect(toolbox,log,sources):
    report=dict(issues=[],facts=[],unknown=[],next_steps=[])
    if not re.search(r'(?m)^\s*dh_autoreconf(?:\s|$)',log):return report
    candidates=[]
    for path in toolbox.modified_paths():
        if not path.endswith('/Makefile.am') and path!='Makefile.am':continue
        if path not in sources or not toolbox.before.get(path):continue
        before=toolbox.before[path].decode('utf-8',errors='replace')
        after=sources[path]
        old_slots=set(re.findall(r'@([A-Za-z_]\w*)@',before))
        for match in re.finditer(r'(?m)^\s*([A-Za-z_]\w*)\s*[:?+]?=\s*@([A-Za-z_]\w*)@\s*$',after):
            variable,slot=match[1],match[2]
            if slot in old_slots or not re.search(r'\$[({]'+re.escape(variable)+r'[)}]',after):continue
            candidates.append((path,match.start(),variable,slot))
    if not candidates:return report
    controls=[];total=0
    # These are literal source inputs, not running autoconf or an m4 interpreter.
    paths=['configure.ac','configure.in','configure','aclocal.m4']
    paths.extend(p.relative_to(toolbox.root).as_posix() for p in toolbox.root.rglob('*.m4'))
    for path in dict.fromkeys(paths):
        toolbox.budget.check_time()
        try:
            file=toolbox.path(path)
            if not file.is_file():continue
            size=file.stat().st_size;total+=size
            if size>1024*1024 or total>2*1024*1024 or len(controls)>=100:
                report['unknown'].append(dict(reason='configuration_source_limit',path=path));return report
            controls.append((path,toolbox.read(path)))
        except (OSError,ValueError,UnicodeError):
            report['unknown'].append(dict(reason='configuration_source_unavailable',path=path));return report
    if not any(path in {'configure.ac','configure.in'} for path,_ in controls):return report
    for path,position,variable,slot in candidates:
        occurrences=[p for p,text in controls if re.search(r'\b'+re.escape(slot)+r'\b',text)]
        if occurrences:continue
        code='new_autoconf_substitution_without_producer'
        report['issues'].append(dict(type=code,code=code,path=path,
            line=sources[path].count('\n',0,position)+1,variable=variable,substitution=slot,
            regenerated_paths_ignored_by_proof=[path[:-3]+'.in'],
            reason='Original build runs dh_autoreconf. The maintained Makefile.am introduces a consumed @slot@, but that name is absent from configure inputs, generated configure and local m4 sources. A literal value patched only into Makefile.in is overwritten by regeneration.'))
        report['facts'].append(dict(kind='autoconf_substitution_producer',path=path,variable=variable,slot=slot,
            checked_configuration_paths=[p for p,_ in controls],original_regeneration_observed=True))
        report['next_steps'].append('Give the maintained template an actual value or wire the exact variable through configure assignment and AC_SUBST, including the matching runtime/tool query when appropriate. Follow the observed autoreconf path; a generated-file-only constant does not define the maintained @slot@.')
    return report
