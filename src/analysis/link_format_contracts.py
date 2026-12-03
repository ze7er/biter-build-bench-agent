"""Small, non-executing checks of current source against original link evidence.

No package identities, reference patches, dependency files or binary suffix
heuristics are used. Unknown expressions remain unknown, never build passes.
"""
from __future__ import annotations
import ast
import json
from pathlib import PurePosixPath
import re
import shlex

MAX_REPORT_CHARS = 5000
MAX_SOURCE_CHARS = 120000
MAX_TOTAL_SOURCE_CHARS = 400000
MAX_LOG_CHARS = 2000000
UNKNOWN = '<unresolved>'
ENV_TOKEN = '<environment:'
LINK_KEYS = {'LINKFLAGS', 'SHLINKFLAGS', 'SHLINKCOM', 'SHLINK', 'LINK'}
SHARED_MODE_ACTION = ('Prefer a narrow LINKFLAGS override on the current SharedLibrary or its Clone, '
    'preserving the default SHLINKFLAGS shared-library mode and executable PIE separately. '
    'If explicitly replacing SHLINKFLAGS, retain -shared and the default soname/version controls; '
    'trace the complete shared-link command, then rerun check.')


class _Tokens(list):
    def __init__(self, values, *, kind='unknown', literal=None):
        super().__init__(values)
        self.kind, self.literal = kind, literal


def _plus(left, right):
    a, b = getattr(left,'literal',None), getattr(right,'literal',None)
    if a is not None and b is not None:
        return _Tokens(_words(a+b),kind='string',literal=a+b)
    if getattr(left,'kind',None) == getattr(right,'kind',None) == 'list':
        return _Tokens(list(left)+list(right),kind='list')
    # Only tokens separated from an unknown string fragment are proven flags.
    if a is not None and a and not a[-1].isspace(): return _Tokens([UNKNOWN])
    if b is not None and b and not b[0].isspace(): return _Tokens([UNKNOWN])
    return _Tokens(list(left)+list(right))


def _safe_path(value):
    p = PurePosixPath(str(value).replace('\\', '/'))
    return str(p) if len(str(p)) <= 240 and str(p) not in {'', '.'} and not p.is_absolute() and '..' not in p.parts and ':' not in str(p) else None


def _words(text):
    try:
        return shlex.split(text, comments=True)
    except ValueError:
        return []


def _logical(text):
    pending = ''
    for number, raw in enumerate(text.splitlines(), 1):
        if not pending: start = number
        pending += raw.rstrip()
        if pending.endswith('\\'):
            pending = pending[:-1] + ' '
        else:
            yield start, pending
            pending = ''
    if pending: yield start, pending


def _option(tokens, short, long=None):
    value = None
    for index, token in enumerate(tokens):
        if token in {short, long} and index + 1 < len(tokens): value = tokens[index + 1]
        elif long and token.startswith(long + '='): value = token[len(long) + 1:]
        elif short and token.startswith(short) and len(token) > len(short): value = token[len(short):]
    return value


def _command(text):
    tokens = _words(text.strip().lstrip('+@'))
    if not tokens or len(tokens) > 512 or any(t in {';', '&&', '||', '|'} for t in tokens): return None
    tool = tokens[0].rsplit('/', 1)[-1]
    if not re.fullmatch(r'(?:[\w.+-]+-)?(?:objcopy|ld(?:\.bfd|\.gold)?|gcc|g\+\+|cc|clang|clang\+\+)(?:-[0-9.]+)?', tool): return None
    return {'tool': tool, 'tokens': tokens[1:], 'output': _option(tokens[1:], '-o', '--output')}


def _commands(log):
    commands = []
    cwd = ''
    for line, raw in _logical(log):
        directory = re.search(r"Entering directory ['`].*?/<<PKGBUILDDIR>>(?:/([^'`]*))?['`]", raw)
        if directory: cwd = directory.group(1) or ''
        command = _command(raw)
        if command:
            command.update(line=line, cwd=cwd)
            commands.append(command)
    return commands[-160:]


def suggested_source_paths(original_log):
    """At most 12 safe relative source candidates, ranked by observed commands."""
    log = str(original_log)[-MAX_LOG_CHARS:]
    paths = []
    if 'scons:' in log or re.search(r'\bscons\b', log):
        paths += ['SConstruct', 'SConscript', 'lib/SConscript', 'src/SConscript']
    commands = _commands(log)
    for command in commands:
        if 'objcopy' not in command['tool']: continue
        directory = command['cwd']
        paths += [str(PurePosixPath(directory) / name) for name in ('Makefile.am', 'Makefile.in', 'Makefile')]
        for producer in commands:
            script = _option(producer['tokens'], '-T', '--script')
            if script:
                paths += [str(PurePosixPath(producer['cwd']) / script)]
    if any('objcopy' in c['tool'] for c in commands):
        paths += ['tests/Makefile.am', 'Makefile.am', 'configure.ac']
    return list(dict.fromkeys(safe for p in paths if (safe := _safe_path(p))))[:12]


def _value(node, variables, environments):
    if isinstance(node, ast.Name): return variables.get(node.id, [UNKNOWN])
    if isinstance(node, ast.Constant) and isinstance(node.value, str): return _Tokens(_words(node.value),kind='string',literal=node.value)
    if isinstance(node, (ast.List, ast.Tuple)):
        values = [_value(x, variables, environments) for x in node.elts]
        return _Tokens([token for value in values for token in value],kind='list')
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _plus(_value(node.left, variables, environments), _value(node.right, variables, environments))
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and isinstance(node.slice, ast.Constant):
        return environments.get(node.value.id, {}).get(node.slice.value, [UNKNOWN])
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr=='get'
            and isinstance(node.func.value, ast.Attribute) and node.func.value.attr=='environ'
            and isinstance(node.func.value.value, ast.Name) and node.func.value.value.id=='os'
            and 1<=len(node.args)<=2 and not node.keywords and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value,str) and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]{0,79}',node.args[0].value)):
        # Named unknown, never the host environment or a guessed fallback.
        return _Tokens([ENV_TOKEN+node.args[0].value+'>'])
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'split' and not node.args:
        return _value(node.func.value, variables, environments)
    if isinstance(node, ast.ListComp) and len(node.generators) == 1:
        generator = node.generators[0]
        if isinstance(generator.target, ast.Name) and isinstance(node.elt, ast.Name) and node.elt.id == generator.target.id and len(generator.ifs) == 1:
            condition = generator.ifs[0]
            if isinstance(condition, ast.Compare) and len(condition.ops) == 1 and isinstance(condition.ops[0], ast.NotIn) and isinstance(condition.left, ast.Name) and condition.left.id == node.elt.id and isinstance(condition.comparators[0], (ast.List, ast.Tuple, ast.Set)):
                excluded = {item.value for item in condition.comparators[0].elts if isinstance(item, ast.Constant) and isinstance(item.value, str)}
                # Only split() or an explicit list guarantees token iteration.
                if isinstance(generator.iter, (ast.List, ast.Tuple)) or (isinstance(generator.iter, ast.Call) and isinstance(generator.iter.func, ast.Attribute) and generator.iter.func.attr == 'split'):
                    return [v for v in _value(generator.iter, variables, environments) if v not in excluded]
    return [UNKNOWN]


def _scons_builders(text):
    try: tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError): return [], True
    if sum(1 for _ in ast.walk(tree)) > 6000: return [], True
    variables, environments, builders, custom_builders = {}, {}, [], set()
    uncertain = False
    def invalidate_variable(name):
        old=variables.get(name)
        if isinstance(old,list):old[:]=[UNKNOWN]
        variables[name]=[UNKNOWN]
    for statement in tree.body:
        call = statement.value if isinstance(statement, (ast.Assign, ast.Expr)) else None
        if isinstance(statement, (ast.If, ast.For, ast.While, ast.Try, ast.With)):
            for node in ast.walk(statement):
                owner = None
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.attr in {'Replace','Append','AppendUnique','Prepend','MergeFlags','ParseConfig','Tool','SetDefault'}:
                    owner = node.func.value.id
                if (isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute)
                        and isinstance(node.func.value,ast.Name) and node.func.value.id in variables
                        and node.func.attr in {'append','extend','insert','remove','pop','clear','reverse','sort'}):
                    invalidate_variable(node.func.value.id)
                elif isinstance(node, (ast.Assign, ast.AugAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        if isinstance(target, ast.Name) and target.id in variables:
                            if isinstance(node,ast.AugAssign):invalidate_variable(target.id)
                            else:variables[target.id]=[UNKNOWN]
                        if isinstance(target,ast.Subscript) and isinstance(target.value,ast.Name) and target.value.id in variables:
                            invalidate_variable(target.value.id)
                        if isinstance(target, ast.Name) and target.id in environments: owner = target.id
                        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and isinstance(target.slice, ast.Constant) and target.slice.value in LINK_KEYS: owner = target.value.id
                if owner in environments:
                    environments[owner].clear(); environments[owner]['dynamic'] = True; uncertain = True
            continue
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
            if isinstance(target, ast.Name):
                if isinstance(call, ast.Call) and ((isinstance(call.func, ast.Name) and call.func.id == 'Environment') or
                    (isinstance(call.func, ast.Attribute) and call.func.attr == 'Clone' and isinstance(call.func.value, ast.Name))):
                    parent = environments.get(call.func.value.id, {'dynamic': True}) if isinstance(call.func, ast.Attribute) else {}
                    environments[target.id] = dict(parent)
                    environments[target.id].update({k.arg: _value(k.value, variables, environments) for k in call.keywords if k.arg in LINK_KEYS})
                    if any(k.arg is None or k.arg in {'BUILDERS','tools','toolpath'} for k in call.keywords):
                        environments[target.id]['dynamic']=True;uncertain=True
                elif isinstance(call, ast.Name) and call.id in environments:
                    environments[target.id] = environments[call.id]
                else: variables[target.id] = _value(call, variables, environments)
            elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and target.value.id in environments:
                if isinstance(target.slice, ast.Constant) and target.slice.value in LINK_KEYS:
                    environments[target.value.id][target.slice.value] = _value(call, variables, environments)
            elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Subscript):
                if isinstance(target.value.slice, ast.Constant) and target.value.slice.value == 'BUILDERS' and isinstance(target.slice, ast.Constant):
                    custom_builders.add(target.slice.value)
                    if target.slice.value=='SharedLibrary':
                        for state in environments.values():state['dynamic']=True
                        uncertain=True
            elif isinstance(target,ast.Subscript) and isinstance(target.value,ast.Name) and target.value.id in variables:
                invalidate_variable(target.value.id)
        if isinstance(statement, ast.AugAssign) and isinstance(statement.target, ast.Name):
            name = statement.target.id
            old=variables.get(name,[UNKNOWN])
            updated=_plus(old,_value(statement.value,variables,environments)) if isinstance(statement.op,ast.Add) else [UNKNOWN]
            if getattr(old,'kind',None)=='list':old[:]=updated;variables[name]=old
            else:variables[name]=updated
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name)): continue
        name, method = call.func.value.id, call.func.attr
        if name in variables and method in {'append','extend','insert','remove','pop','clear','reverse','sort'}:
            invalidate_variable(name)
        if name not in environments:
            if method == 'SharedLibrary': uncertain = True
            continue
        environment = environments[name]
        updates = {k.arg: _value(k.value, variables, environments) for k in call.keywords if k.arg in LINK_KEYS}
        if any(k.arg is None or k.arg=='BUILDERS' for k in call.keywords):
            environment['dynamic']=True;uncertain=True
        if method in {'Replace', 'Append', 'AppendUnique', 'Prepend'}:
            for key, value in updates.items():
                old = environment.get(key, [UNKNOWN])
                environment[key] = value if method == 'Replace' else value + old if method == 'Prepend' else old + value
        elif method == 'SharedLibrary':
            builders.append((call.lineno, name, environment, updates))
        elif method not in {'Clone', 'Program', 'Library', 'StaticLibrary', 'SharedObject', 'Alias', 'Install', 'InstallVersionedLib', 'Command','AddPostAction'} | custom_builders:
            environment['dynamic'] = True; uncertain = True
    return builders, uncertain


def _expand_link_flags(tokens, environment, depth=0):
    if depth > 4: return [UNKNOWN]
    result = []
    for token in tokens:
        match = re.fullmatch(r'\$(?:\{(LINKFLAGS|SHLINKFLAGS)\}|(LINKFLAGS|SHLINKFLAGS))', token)
        if match:result += _expand_link_flags(environment.get(match.group(1) or match.group(2), [UNKNOWN]), environment, depth+1)
        elif '$' in token or token.startswith('@'):result.append(UNKNOWN)
        else:result.append(token)
    return result


def _unknown_flags(tokens):
    return any(token==UNKNOWN or token.startswith(ENV_TOKEN) for token in tokens)


def _shared_mode(tokens):
    return any(token in {'-shared','--shared','-Wl,-shared','-Wl,--shared'}
               or (token.startswith('-Wl,') and any(part in {'-shared','--shared'} for part in token[4:].split(',')))
               for token in tokens)


def _environment_mutated(source):
    """Avoid binding a named environment read across source-side mutations."""
    try:tree=ast.parse(source)
    except (SyntaxError,ValueError,RecursionError):return True
    parents={child:parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    canonical_import=False
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for alias in node.names:
                if (alias.asname or alias.name.split('.')[0])=='os':
                    if alias.name!='os' or alias.asname is not None:return True
                    canonical_import=True
        if isinstance(node,ast.ImportFrom) and any((n.asname or n.name)=='os' for n in node.names):return True
        if isinstance(node,ast.Name) and node.id=='os' and isinstance(node.ctx,(ast.Store,ast.Del)):return True
        if isinstance(node,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef,ast.ExceptHandler)) and node.name=='os':return True
        if isinstance(node,ast.arg) and node.arg=='os':return True
        if isinstance(node,ast.ImportFrom) and node.module=='os' and any(n.name in {'environ','putenv','unsetenv','*'} for n in node.names):return True
        if isinstance(node,ast.Attribute) and isinstance(node.value,ast.Name) and node.value.id=='os' and node.attr=='environ':
            parent=parents.get(node);grandparent=parents.get(parent)
            read=(isinstance(parent,ast.Attribute) and parent.attr=='get'
                  and isinstance(grandparent,ast.Call) and grandparent.func is parent)
            passed=(isinstance(parent,ast.keyword) and parent.arg=='ENV'
                    and isinstance(grandparent,ast.Call) and isinstance(grandparent.func,ast.Name)
                    and grandparent.func.id=='Environment')
            if not (read or passed):return True
        if isinstance(node,(ast.Assign,ast.AugAssign,ast.AnnAssign,ast.Delete)):
            targets=node.targets if isinstance(node,(ast.Assign,ast.Delete)) else [node.target]
            for target in targets:
                text=ast.unparse(target)
                if text=='os' or text.startswith('os.environ'):return True
                if "['ENV']" in text:return True
            value=getattr(node,'value',None)
            if isinstance(value,ast.Name) and value.id=='os':return True
        if isinstance(node,ast.Call):
            name=ast.unparse(node.func)
            if name in {'os.putenv','os.unsetenv','exec','eval'}:return True
            if name.startswith('os.environ.') and name!='os.environ.get':return True
            if name in {'getattr','setattr','delattr','vars'} and node.args and isinstance(node.args[0],ast.Name) and node.args[0].id=='os':return True
    return not canonical_import


def _original_environment_binding(observed, original_source, current_source, current_builders):
    """One original builder + one literal prefix/suffix match, otherwise unknown.

    The original log supplies the value, not this process's environment. Source
    and command must delimit exactly one named environment expansion before the
    observed shared mode. Suffix guessing, multiple builders and arbitrary
    dynamic expressions are deliberately unsupported.
    """
    if not original_source or len(current_builders)!=1:return {}
    if _environment_mutated(original_source) or _environment_mutated(current_source):return {}
    builders,uncertain=_scons_builders(original_source)
    if uncertain or len(builders)!=1:return {}
    _,_,env,overrides=builders[0];state=dict(env);state.update(overrides)
    if state.get('dynamic') or any(key in state for key in ('SHLINKCOM','SHLINK','LINK')):return {}
    explicit='SHLINKFLAGS' in state
    pattern=_expand_link_flags(state.get('SHLINKFLAGS' if explicit else 'LINKFLAGS',[UNKNOWN]),state)
    if not explicit:pattern+=['-shared']
    holes=[i for i,t in enumerate(pattern) if t.startswith(ENV_TOKEN)]
    if len(holes)!=1 or UNKNOWN in pattern:return {}
    def getters(source):
        expressions=set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node,ast.Call) and _value(node,{},{}).count(pattern[holes[0]])==1:
                expressions.add(ast.dump(node,include_attributes=False))
        return expressions
    original_getters=getters(original_source)
    if len(original_getters)!=1 or getters(current_source)!=original_getters:return {}
    hole=holes[0];prefix,suffix=pattern[:hole],pattern[hole+1:]
    if not suffix or not _shared_mode(suffix):return {}
    tokens=observed['tokens']
    if len(tokens)<2 or tokens[:2]!=['-o',observed['output']]:return {}
    flags=tokens[2:]
    if flags[:len(prefix)]!=prefix:return {}
    ends=[i for i in range(len(prefix),len(flags)-len(suffix)+1)
          if flags[i:i+len(suffix)]==suffix]
    if len(ends)!=1:return {}
    value=flags[len(prefix):ends[0]]
    if any(t.startswith('@') or '$' in t for t in value):return {}
    return {pattern[hole]:value}


def _bad_pie(tokens):
    pic = None
    pie = False
    for token in tokens:
        if token in {'-fPIE', '-fpie'}: pic = token
        elif token in {'-fPIC', '-fpic', '-fno-pie', '-fno-PIE'}: pic = None
        if token == '-pie': pie = True
        elif token == '-no-pie': pie = False
    return ([pic] if pic else []) + (['-pie'] if pie else [])


def _selectors(tokens):
    selections = []
    for index, token in enumerate(tokens):
        for short, long, role in (('-F', '--target', 'both'), ('-I', '--input-target', 'input'), ('-O', '--output-target', 'output')):
            if token in {short, long} and index + 1 < len(tokens):
                selections.append((role, tokens[index+1], token + ' ' + tokens[index+1]))
            elif token.startswith(long + '='):
                selections.append((role, token.split('=', 1)[1], token))
            elif token.startswith(short) and len(token) > 2:
                selections.append((role, token[2:], token))
    return selections


def _objcopy_input(tokens):
    values = []
    takes_value = {'-F','--target','-I','--input-target','-O','--output-target','-j','--only-section','-R','--remove-section',
                   '-B','--binary-architecture','--rename-section','--set-section-flags','--add-section','--set-start'}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in takes_value: index += 2; continue
        if not token.startswith('-'): values.append(token)
        index += 1
    return values[0] if len(values) in {1, 2} else None


def _symbolic_matches(expression, actual):
    """Match only non-whitespace Make variable holes, not arbitrary regex."""
    chunks = re.split(r'(\$\([A-Za-z_][A-Za-z_0-9]*\)|\$\{[A-Za-z_][A-Za-z_0-9]*\})', expression)
    pattern = ''.join(r'[^\s/]+' if part.startswith('$') else re.escape(part) for part in chunks)
    return re.fullmatch(pattern, actual) is not None


def _make_data(text):
    assignments, recipes = {}, []
    rule = None
    for line, raw in _logical(text):
        assignment = re.match(r'^([A-Za-z_][A-Za-z_0-9]*)\s*[:+?]?=\s*(.*)', raw)
        if assignment:
            assignments.setdefault(assignment.group(1), []).append((line, assignment.group(2)))
        elif raw.startswith('\t') and rule:
            recipes.append((line, raw.strip(), rule))
        elif raw and not raw[0].isspace() and ':' in raw and not raw.startswith('#'):
            rule = raw.split(':', 1)[0].strip()
    return assignments, recipes


def _recipe_matches_output(rule, output):
    name = PurePosixPath(output).name
    if rule.startswith('.') and rule.count('.') >= 2:
        return name.endswith('.' + rule.rsplit('.', 1)[1])
    if '%' in rule: return re.fullmatch(re.escape(rule).replace('%', '.+'), name) is not None
    return _symbolic_matches(rule, name)


def _format_proof(tokens, cwd, sources):
    explicit = _option(tokens, '', '--oformat')
    if explicit: return explicit, 'ld --oformat=' + explicit
    script = _option(tokens, '-T', '--script')
    if script:
        path = _safe_path(str(PurePosixPath(cwd) / script))
        source = sources.get(path, '')
        if 'INCLUDE' not in source:
            formats = re.findall(r'OUTPUT_FORMAT\s*\(\s*["\']([^"\']+)["\']\s*\)', source)
            if len(set(formats)) == 1: return formats[0], (path or '') + ': OUTPUT_FORMAT'
    return None, None


def analyze_link_format_contracts(original_log, source_files, *, modified_paths=(),
                                  original_source_files=None, check_time=lambda: None):
    """Return <=5000 JSON characters of facts/blockers/unknown/actions/proposals."""
    result = dict(schema_version='1.0',scope='current_source_and_original_log_only',status='clear',
                  facts=[],issues=[],unknown=[],next_steps=[],proposals=[],build_verified=False)

    def add(bucket, code, message, **extra):
        check_time()
        if len(result[bucket]) < 5:
            item = dict(code=code, message=message[:280], **extra)
            if bucket == 'issues': item.update(severity='blocker', blocking=True)
            result[bucket].append(item)

    sources = {}
    budget = MAX_TOTAL_SOURCE_CHARS
    for path, source in list(source_files.items())[:24]:
        check_time()
        path = _safe_path(path)
        if not path or not isinstance(source, str): continue
        if len(source) > min(MAX_SOURCE_CHARS, budget):
            add('unknown','source_limit','Source exceeds analysis limit; provide a smaller relevant file.',path=path[:160]); continue
        sources[path] = source; budget -= len(source)
    log = str(original_log)
    if len(log) > MAX_LOG_CHARS:
        log = log[-MAX_LOG_CHARS:]
        add('unknown','log_limit','Only the bounded log tail was inspected; reported log lines are tail-relative.')
    commands = _commands(log)
    shared = [c for c in commands if '-shared' in c['tokens'] and any(t in {'-fPIE','-fpie','-pie'} for t in c['tokens'])]
    shared_failure = re.search(r'relocation[^\n]*(?:shared object|shared library)|recompile with -fPIC', log)
    if shared and shared_failure:
        observed = shared[-1]
        add('facts','original_shared_link_pie','The failed shared link itself carries PIE controls; changing only object CFLAGS does not remove link-side controls.',
            log_line=observed['line'],flags=[x for x in observed['tokens'] if x in {'-fPIE','-fpie','-pie','-fPIC','-shared'}])
        add('facts','original_shared_output_mode','The original failing link explicitly requests -shared. Preserve that output mode while removing the incompatible PIE controls.',
            log_line=observed['line'],required_mode='-shared',next_action=SHARED_MODE_ACTION)
        result['next_steps'].append(SHARED_MODE_ACTION)
        found = False
        for path, source in sources.items():
            if 'SharedLibrary' not in source: continue
            builders, uncertain = _scons_builders(source)
            if uncertain: add('unknown','dynamic_scons','Some environment flow is dynamic; inspect the actual shared-link environment.',path=path)
            original=(original_source_files or {}).get(path)
            if not isinstance(original,str) or len(original)>MAX_SOURCE_CHARS:original=None
            binding=_original_environment_binding(observed,original,source,builders) if len(shared)==1 else {}
            for line, name, environment, overrides in builders:
                found = True
                state = dict(environment); state.update(overrides)
                if state.get('dynamic') or any(key in state for key in ('SHLINKCOM','SHLINK','LINK')):
                    add('unknown','custom_shared_link','Resolve the custom/dynamic SHLINKCOM before accepting this shared link.',path=path,line=line); continue
                key = 'SHLINKFLAGS' if 'SHLINKFLAGS' in state else 'LINKFLAGS'
                flags = _expand_link_flags(state.get(key, [UNKNOWN]), state)
                resolved=[value for token in flags for value in binding.get(token,[token])]
                bad = _bad_pie(resolved)
                if bad:
                    action = SHARED_MODE_ACTION
                    add('issues','shared_link_pie_retained','Current SharedLibrary still inherits explicit PIE link controls from '+key+'. Compile-only edits leave the original link conflict unresolved.',
                        path=path,line=line,environment=name,flags=bad,minimal_edit_location=f'{path}:{line} ({key})',next_action=action)
                    if action not in result['next_steps']: result['next_steps'].append(action)
                # A LINKFLAGS override leaves the default shared mode intact.
                # A replacement SHLINKFLAGS must carry that mode itself. Only
                # closed literal flags or uniquely observed original expansion
                # can establish absence; opaque environment values stay unknown.
                if key=='SHLINKFLAGS' and not _shared_mode(resolved):
                    if _unknown_flags(resolved):
                        add('unknown','shared_link_mode_unresolved','Explicit SHLINKFLAGS replaces default shared-link flags, but unresolved values may contain -shared; absence is not proven.',
                            path=path,line=line,environment=name,next_action=SHARED_MODE_ACTION)
                    else:
                        used=[token[len(ENV_TOKEN):-1] for token in flags if token in binding]
                        add('issues','shared_link_mode_missing','Current SharedLibrary explicitly replaces SHLINKFLAGS with flags that omit the original -shared output mode; it no longer preserves the shared-library link contract.',
                            path=path,line=line,environment=name,required_mode='-shared',
                            proof_kind='original_log_unique_environment_expansion' if used else 'literal_current_flags',
                            original_log_line=observed['line'],resolved_environment_variables=sorted(set(used)),
                            minimal_edit_location=f'{path}:{line} (SHLINKFLAGS)',next_action=SHARED_MODE_ACTION)
                if not bad and _unknown_flags(resolved):
                    add('unknown','shared_link_flags_unresolved','No literal PIE remains in the tracked link controls, but dynamic tokens prevent full flag verification.',path=path,line=line)
        if not found: add('unknown','shared_builder_not_loaded','Read SConstruct and the file containing SharedLibrary; identify its LINKFLAGS and SHLINKFLAGS, not only CFLAGS.')
    rejected = re.findall(r'(?:[\w./+-]*objcopy):\s*[`\'\"]?([^\n:]+?)[\'\"]?:\s*file format not recognized', log)
    for consumer in [c for c in commands if 'objcopy' in c['tool']][-4:]:
        check_time()
        incoming = _objcopy_input(consumer['tokens'])
        if not incoming or not any(name.strip('`\'\" ') == incoming for name in rejected): continue
        selections = _selectors(consumer['tokens'])
        both = [value for role,value,_ in selections if role == 'both']
        if not both: continue
        effective_input = [value for role,value,_ in selections if role in {'both','input'}][-1]
        if effective_input != both[-1]:
            add('unknown','explicit_input_override','A later -I/--input-target overrides the both-sides selector; inspect that effective input contract, not the earlier -F alone.')
            continue
        producers = [c for c in commands if c['line'] < consumer['line'] and c['output'] == incoming and c['cwd'] == consumer['cwd'] and re.search(r'(^|-)ld(?:\.|$)', c['tool'])]
        if len(producers) != 1:
            add('unknown','direct_producer_unresolved','Trace the exact rejected input to one ld -o producer in the same directory; suffixes do not establish its format.'); continue
        producer = producers[0]
        actual_format, proof = _format_proof(producer['tokens'], producer['cwd'], sources)
        add('facts','objcopy_input_output_contract','-F/--target forces BOTH input and output formats; -O/--output-target changes output only. The original command rejected the direct ld output.',
            log_line=consumer['line'],producer_log_line=producer['line'],input=incoming[:120],forced_format=both[-1][:100],
            producer_format=actual_format,format_proof=proof)
        if actual_format == both[-1]:
            add('unknown','producer_target_agrees','The traced ld format equals the forced input target. Investigate the actual file/error; do not assume a format mismatch from its suffix.')
            continue
        matched = output_only = False
        for path, source in sources.items():
            assignments, recipes = _make_data(source)
            obj_recipes = [(n,t,r) for n,t,r in recipes if re.search(r'\bobjcopy\b|\$[({]OBJCOPY[)}]', t)]
            ld_recipes = [(n,t,r) for n,t,r in recipes if re.search(r'(^|\s)(?:ld\s|\$[({]LD[)}])', t) and _recipe_matches_output(r,incoming)]
            for line, recipe, rule in obj_recipes:
                if any(role == 'input' for role,_,_ in _selectors(_words(recipe))):
                    add('unknown','current_input_override','Current objcopy has a separate input selector. Resolve its ordering with FORMAT before applying an output-only replacement.',path=path,line=line)
                    continue
                candidates = [(line, recipe)]
                for variable in re.findall(r'\$\(([A-Za-z_][A-Za-z_0-9]*)\)', recipe):
                    candidates += assignments.get(variable, [])
                for selector_line, expression in candidates:
                    if any(role == 'input' for role,_,_ in _selectors(_words(expression))):
                        add('unknown','current_input_override','Current format controls include an explicit input override; resolve its ordering before changing -F.',path=path,line=selector_line)
                        continue
                    for role, value, literal in _selectors(_words(expression)):
                        if role == 'output' and _symbolic_matches(value,both[-1]): output_only = True
                        if role != 'both' or not _symbolic_matches(value, both[-1]): continue
                        matched = True
                        old_script = _option(producer['tokens'], '-T', '--script')
                        old_format = _option(producer['tokens'], '', '--oformat')
                        unchanged = False
                        for _, ld_recipe, _ in ld_recipes:
                            current_script = _option(_words(ld_recipe), '-T', '--script')
                            current_format = _option(_words(ld_recipe), '', '--oformat')
                            extra_flags = ' '.join(v for variable in re.findall(r'\$\((\w+)\)', ld_recipe) for _,v in assignments.get(variable, []))
                            if '--oformat' in extra_flags or re.search(r'(^|\s)-T', extra_flags): continue
                            if current_format != old_format: continue
                            if (not old_script and not current_script) or (old_script and current_script and _symbolic_matches(current_script,old_script)):
                                unchanged = True
                        if not unchanged:
                            add('unknown','producer_format_controls_changed','The source still forces the rejected input target, but current ld/script controls are not proven unchanged. Inspect OUTPUT_FORMAT or --oformat; a filename is not format evidence.',path=path,line=selector_line)
                            continue
                        action = 'At the format selector, preserve the desired output target but stop forcing that target on the ld input; use output-only conversion and rerun check.'
                        add('issues','objcopy_rejected_input_target_retained','Current objcopy retains the input target rejected by the original log, with the same traced ld format controls.',
                            path=path,line=selector_line,minimal_edit_location=f'{path}:{selector_line}',next_action=action,
                            selector=literal, target_expression=value, rejected_input=incoming,
                            producer_log_line=producer['line'], consumer_log_line=consumer['line'])
                        if action not in result['next_steps']: result['next_steps'].append(action)
        if not matched:
            if output_only:
                add('facts','output_only_selector_present','The current recipe uses an output-only selector for the original requested target; this removes the observed both-sides constraint, but is not build verification.')
            else:
                add('unknown','objcopy_current_selector','No current both-sides selector matches the failed command; inspect the current recipe/FORMAT assignment before claiming the conversion fixed.')
    result['status'] = 'blocked' if result['issues'] else 'unknown' if result['unknown'] else 'clear'
    result['truncated'] = False
    while len(json.dumps(result,ensure_ascii=False)) > MAX_REPORT_CHARS:
        result['truncated'] = True
        for bucket in ('facts','unknown','proposals','next_steps','issues'):
            if result[bucket] and (bucket != 'issues' or len(result[bucket]) > 1):
                result[bucket].pop(); break
        else: break
    return result
