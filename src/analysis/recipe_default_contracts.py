"""Detect a failed recipe unchanged under newly introduced literal defaults."""
import re
from collections import Counter
from pathlib import PurePosixPath
from src.analysis.linker_failure_evidence import failed_rules
from src.build.make_configuration import logical_lines

REF=re.compile(r'\$\(([A-Za-z_][A-Za-z0-9_]*)\)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}')
ASSIGN=re.compile(r'^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(\?=|:=|\+=|=)\s*(.*)$')


def defaults(text):
    values={};conditions=[];defined=False
    def expand(value):
        result=REF.sub(lambda m:values.get(m[1] or m[2]) if values.get(m[1] or m[2]) is not None else m[0],value)
        return None if '$' in result else result.strip()
    for _,recipe,body in logical_lines(text):
        if recipe or body is None:continue
        line=body.strip()
        if line.startswith('define '):defined=True;continue
        if line=='endef':defined=False;continue
        if defined:continue
        conditional=re.match(r'^(ifeq|ifneq)\s*\((.*),(.*)\)\s*$',line)
        if conditional:
            a,b=expand(conditional[2]),expand(conditional[3])
            value=None if a is None or b is None else (a==b)
            conditions.append(not value if value is not None and conditional[1]=='ifneq' else value)
            continue
        if re.match(r'^(?:ifeq|ifneq|ifdef|ifndef)\b',line):conditions.append(None);continue
        if line=='else':
            if conditions and conditions[-1] is not None:conditions[-1]=not conditions[-1]
            continue
        if line=='endif':
            if conditions:conditions.pop()
            continue
        match=ASSIGN.match(line)
        if not match:continue
        name,operation,raw=match.groups()
        if False in conditions:continue
        if None in conditions:values[name]=None;continue
        if operation=='?=' and name in values:continue
        value=expand(raw.split('#',1)[0])
        if operation=='+=':
            previous=values.get(name,'')
            value=(previous+' '+value).strip() if previous is not None and value is not None else None
        values[name]=value
    return values


def recipe(text,target):
    extension=PurePosixPath(target).suffix
    if not extension:return []
    lines=text.splitlines();matches=[i for i,line in enumerate(lines) if re.match(r'^%'+re.escape(extension)+r'\s*:',line)]
    if len(matches)!=1:return []
    body=[]
    for line in lines[matches[0]+1:matches[0]+65]:
        if not line.strip() or line.lstrip().startswith('#'):continue
        if not line.startswith('\t'):break
        body.append(line)
    return [text for _,is_recipe,text in logical_lines('\n'.join(body)) if is_recipe and text is not None]


def canonical(text):
    text=re.sub(r'-Wl,([^\s\\]+)',lambda m:' '.join('__LD__'+x for x in m[1].split(',')),text)
    return re.sub(r'\s+',' ',text).strip()


def assignments(text):
    result={}
    for _,is_recipe,line in logical_lines(text):
        if is_recipe or line is None:continue
        match=ASSIGN.match(line.strip())
        if match:result.setdefault(match[1],[]).append((match[2],match[3].split('#',1)[0].strip()))
    return result


def inspect(toolbox,log,sources):
    result=dict(issues=[],facts=[],unknown=[],next_steps=[])
    if 'ld terminated with signal' not in log:return result
    for path in toolbox.modified_paths()[:16]:
        if path not in sources or not toolbox.before.get(path):continue
        rules=[x for x in failed_rules(log) if x['rule_path']==path]
        if not rules:continue
        before=toolbox.before[path].decode('utf-8',errors='replace');after=sources[path]
        old_values=defaults(before);new_values=defaults(after)
        introduced=set(new_values)-set(old_values)
        if not introduced:continue
        old_assign=assignments(before);new_assign=assignments(after)
        changed_old=[name for name in old_assign if new_assign.get(name)!=old_assign[name]]
        other_edits=[p for p in toolbox.modified_paths() if p!=path and not p.startswith('debian/patches/')]
        for rule in rules[:2]:
            old_recipe=recipe(before,rule['target']);new_recipe=recipe(after,rule['target'])
            previous={canonical(x) for x in old_recipe}
            extension=PurePosixPath(rule['target']).suffix
            header=lambda text:[line.strip() for line in text.splitlines() if re.match(r'^%'+re.escape(extension)+r'\s*:',line)]
            header_changed=header(before)!=header(after)
            all_recipes=lambda text:Counter(canonical(line) for _,is_recipe,line in logical_lines(text) if is_recipe and line is not None)
            other_recipes_changed=(all_recipes(before)-Counter(map(canonical,old_recipe)))!=(all_recipes(after)-Counter(map(canonical,new_recipe)))
            for command in new_recipe:
                used={a or b for a,b in REF.findall(command)}&introduced
                if not used or any(new_values[name] is None for name in used):continue
                expanded=REF.sub(lambda m:new_values[m[1] or m[2]] if (m[1] or m[2]) in used else m[0],command)
                if canonical(expanded) not in previous:continue
                observation=dict(kind='original_failed_recipe_under_new_defaults',path=path,target=rule['target'],
                    literal_defaults={name:new_values[name] for name in sorted(introduced) if new_values[name] is not None},
                    original_command_still_selected=True,expanded_recipe=expanded[:2600],changed_existing_bindings=changed_old,
                    other_source_edits=other_edits,prerequisites_changed=header_changed,other_recipes_changed=other_recipes_changed,
                    scope='source_default_invocation_not_an_external_override')
                result['facts'].append(observation)
                if not changed_old and not other_edits and not header_changed and not other_recipes_changed:
                    result['issues'].append(dict(type='original_failed_recipe_unchanged_by_new_defaults',code='original_failed_recipe_unchanged_by_new_defaults',
                        path=path,target=rule['target'],reason='The newly introduced default variables expand to exactly the original failed recipe. A user opt-out knob without selecting it for this build does not repair the original invocation.'))
                    result['next_steps'].append('Make the applicable original build actually select the compatibility path through a source default or real packaging/target assignment; preserve the override and required outputs. Do not defer activation to an unspecified future user flag.')
    return result
