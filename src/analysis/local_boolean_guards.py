"""Conservative source-only checks for newly disabled local Boolean paths.

This is deliberately not a C++ parser. It proves only simple function-local
facts; templates, shadowing, aliases, macro activity and unknown argument
contracts remain evidence gaps. A finding is a repair obligation, not execution
proof. No package, variable, option or test name receives special treatment.
"""
from __future__ import annotations

from pathlib import PurePosixPath
import re

from src.domains.portability.investigation import source_views

C_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'}
MAX_CHARS = 500_000
MAX_FUNCTION_CHARS = 100_000
MAX_HEADERS = 4
MAX_EVIDENCE = 24
IDENT = r'[A-Za-z_][A-Za-z0-9_]*'
HEAD = re.compile(r'(?P<header>(?:(?:static|inline|constexpr|extern)\s+)*'
                  r'(?:void|int|bool|_Bool|long|short|unsigned|signed|float|double|auto)'
                  r'(?:\s+(?:long|int|short|unsigned|signed))*[\s*&]+'
                  r'(?P<name>' + IDENT + r')\s*\((?P<params>[^(){};]{0,4096})\))\s*(?P<tail>[{;])')
DECL = re.compile(r'\b(?:bool|_Bool)\s+(?P<name>' + IDENT + r')\s*=\s*(?P<value>true|false)\s*;')


def _line(text, position):
    return text.count('\n', 0, position) + 1


def _plain(text):
    """Preserve offsets; refuse lexical forms unsupported by source_views."""
    if len(text) > MAX_CHARS:
        return None, 'boolean_source_size_limit'
    if re.search(r'(?:u8|u|U|L)?R"', text) or re.search(r'\\\r?\n', text):
        return None, 'raw_literal_or_line_splice_not_parsed'
    if re.search(r"[0-9]'[0-9]", text):
        return None, 'numeric_separator_not_parsed'
    _, code = source_views(text)
    if any(marker in code for marker in ('/*', '*/', '"', "'")):
        return None, 'unterminated_or_unsupported_lexical_boundary'
    return code, None


def _structure(code, check_time):
    stack, pairs, parent = [], {}, {}
    # Macro replacement-list braces are not function or variable scopes.
    structural = re.sub(r'(?m)^[ \t]*#[^\n]*', lambda m: ' ' * len(m[0]), code)
    for position, char in enumerate(structural):
        if position % 4096 == 0:
            check_time()
        if char == '{':
            parent[position] = stack[-1] if stack else None
            stack.append(position)
        elif char == '}':
            if not stack:
                return None, None
            pairs[stack.pop()] = position
    return (None, None) if stack else (pairs, parent)


def _functions(code, check_time):
    pairs, parents = _structure(code, check_time)
    if pairs is None:
        return [], 'unbalanced_brace_scopes'
    functions = []
    for match in HEAD.finditer(code):
        if match['tail'] != '{':
            continue
        opening = match.end() - 1
        if opening not in pairs:
            continue
        prefix = code[max(code.rfind(';', 0, match.start()), code.rfind('}', 0, match.start()),
                          code.rfind('{', 0, match.start())) + 1:match.start()]
        # Constructors, class methods, namespace lookup and templates are left
        # to model source review, not guessed from a matching spelling.
        enclosing = parents[opening]
        namespace_scope = True
        while enclosing is not None:
            lead = code[max(code.rfind(';', 0, enclosing), code.rfind('}', 0, enclosing),
                            code.rfind('{', 0, enclosing)) + 1:enclosing]
            if not re.search(r'\bnamespace(?:\s+' + IDENT + r')?\s*$', lead):
                namespace_scope = False; break
            enclosing = parents[enclosing]
        templated = bool(re.search(r'\btemplate\b', prefix))
        supported = parents[opening] is None and not templated
        functions.append(dict(name=match['name'], key=re.sub(r'\s+', '', match['header']),
                              start=match.start(), open=opening, end=pairs[opening],
                              params=match['params'], supported=supported, pairs=pairs,
                              namespace_scope=namespace_scope, templated=templated))
    return functions, None


def _direct_declarations(code, function):
    result = []
    for declaration in DECL.finditer(code, function['open'] + 1, function['end']):
        enclosing = [opening for opening, end in function['pairs'].items()
                     if opening < declaration.start() < end]
        if not enclosing or max(enclosing) != function['open']:
            continue
        previous = code[:declaration.start()].rstrip()
        if previous and previous[-1] not in '{;}':
            continue  # static, volatile, const, for-init and multi-declarations
        result.append(declaration)
    return result


def _header_sources(path, text, read, check_time):
    """Only directly quoted, repository-relative headers; no filesystem search."""
    sources, gaps = [(path, text)], []
    includes = re.findall(r'(?m)^\s*#\s*include\s*"([^"\n]+)"', source_views(text)[0])
    if len(includes) > MAX_HEADERS:
        gaps.append('direct_header_limit')
    if read:
        for name in includes[:MAX_HEADERS]:
            check_time()
            if PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts:
                gaps.append('unsafe_or_parent_header_path'); continue
            alternatives = list(dict.fromkeys([str(PurePosixPath(path).parent / name), name]))
            found = False
            for candidate in alternatives:
                try:
                    value = read(candidate)
                except (OSError, ValueError, UnicodeError, KeyError):
                    continue
                if isinstance(value, str) and len(value) <= MAX_CHARS:
                    sources.append((candidate, value)); found = True; break
            if not found:
                gaps.append('quoted_header_unavailable')
    elif includes:
        gaps.append('quoted_header_reader_unavailable')
    return sources, gaps


def _constructor_contract(name, argument, arity, sources, check_time):
    """Resolve explicit bool-by-value parameters of one visible constructor set.

    Only a unique literal class in namespace scope, flat parameter lists and
    exact arity are admitted. A default constructor is not a competing arity.
    References, dependent types, defaults, variadics and specializations remain
    unknown. No constructor body is executed or treated as a behavior proof.
    """
    found = []
    for path, text in sources:
        check_time()
        code, gap = _plain(text)
        if gap:
            return None
        pairs, parents = _structure(code, check_time)
        if pairs is None:
            return None
        if re.search(r'\b(?:class|struct)\s+' + re.escape(name) + r'\s*<', code):
            return None
        classes = list(re.finditer(r'\b(?:class|struct)\s+' + re.escape(name) + r'\s*(?::[^;{}<>]*)?\{', code))
        for cls in classes:
            opening = cls.end()-1
            if opening not in pairs:
                return None
            enclosing = parents[opening]
            while enclosing is not None:
                lead = code[max(code.rfind(';', 0, enclosing), code.rfind('}', 0, enclosing),
                                code.rfind('{', 0, enclosing))+1:enclosing]
                if not re.search(r'\bnamespace(?:\s+' + IDENT + r')?\s*$', lead):
                    return None
                enclosing = parents[enclosing]
            body = code[opening+1:pairs[opening]]
            if re.search(r'(?m)^\s*#', body):
                return None
            candidates = []
            recognized = set()
            for ctor in re.finditer(r'(?<![~\w])\b' + re.escape(name) + r'\s*\(([^(){};]*)\)\s*(?=[:{;])', body):
                pos = opening+1+ctor.start()
                if max(o for o, end in pairs.items() if o < pos < end) != opening:
                    continue
                recognized.add(ctor.start())
                params = ctor[1].split(',') if ctor[1].strip() else []
                if any(re.search(r'[=<>]|\.\.\.', param) for param in params):
                    return None
                if len(params) == arity:
                    if argument >= len(params):
                        return None
                    param = re.fullmatch(r'\s*(?:const\s+)?(?:bool|_Bool)(?:\s+const)?\s+(' + IDENT + r')\s*', params[argument])
                    if not param:
                        return None
                    candidates.append(dict(path=path, line=_line(text, pos), function=name,
                        parameter=param[1], argument_index=argument+1, contract='bool_by_value',
                        callable_kind='constructor', argument_count=arity))
            for occurrence in re.finditer(r'(?<![~\w])\b' + re.escape(name) + r'\s*\(', body):
                pos = opening+1+occurrence.start()
                if max(o for o, end in pairs.items() if o < pos < end) == opening and occurrence.start() not in recognized:
                    return None
            # Multiple equally shaped overloads are deliberately not resolved.
            if len(candidates) != 1:
                return None
            found.append(candidates[0])
    return found[0] if len(found) == 1 else None


def _value_contract(name, argument, sources, check_time, arity=None):
    """Resolve unique free functions or a bounded constructor bool contract.

    A template's explicit bool parameter is independent of its type parameters;
    dependent types, overload sets and methods remain unknown.
    """
    matches, declarations = [], set()
    for path, text in sources:
        check_time()
        code, gap = _plain(text)
        if gap:
            continue
        for declaration in HEAD.finditer(code):
            if declaration['name'] == name:
                declarations.add(re.sub(r'\s+', '', declaration['params']))
        functions, _ = _functions(code, check_time)
        for function in functions:
            if function['name'] == name:
                matches.append((path, text, function))
    if not matches and not declarations and arity is not None:
        constructor = _constructor_contract(name, argument, arity, sources, check_time)
        if constructor:
            return constructor, None
    if len(matches) != 1 or len(declarations) != 1 or not matches[0][2]['namespace_scope']:
        return None, 'call_template_overload_or_definition_unresolved'
    path, text, function = matches[0]
    params = function['params'].split(',')
    if argument >= len(params):
        return None, 'call_argument_count_unresolved'
    parameter = re.fullmatch(r'\s*(?:const\s+)?(?:bool|_Bool)(?:\s+const)?\s+(' + IDENT + r')\s*', params[argument])
    if not parameter:
        return None, 'call_parameter_not_confirmed_by_value_bool'
    return dict(path=path, line=_line(text, function['start']), function=name,
                parameter=parameter[1], argument_index=argument + 1, contract='bool_by_value',
                template_parameter_independent=bool(function['templated'])), None


def _argument_call(code, position, end, start):
    """Recognize standalone arguments of direct calls, including flat template IDs."""
    opening = code.rfind('(', start, position)
    if opening < 0:
        return None
    prefix = code[start:opening].rstrip()
    callee = re.search(r'(?<![.>:\w])(' + IDENT + r')(?:\s*<[^<>;{}()]{1,512}>)?$', prefix)
    if not callee or callee[1] in {'if', 'while', 'for', 'switch', 'sizeof', 'decltype', 'alignof'}:
        return None
    previous = code[opening + 1:position]
    following = code[end:].lstrip()
    if '(' in previous or ')' in previous or not following.startswith((',', ')')):
        return None
    if previous.strip() and not previous.rstrip().endswith(','):
        return None
    # Bound and count the entire flat call; nested expressions or template
    # commas cannot be used to select a constructor overload by guessed arity.
    closing = code.find(')', end, end+4096)
    if closing < 0 or re.search(r'[(){}<>]', code[opening+1:closing]):
        return callee[1], previous.count(','), None
    return callee[1], previous.count(','), code[opening+1:closing].count(',')+1


def _statement_conditionals(region):
    """Mask only balanced conditional directives around whole statements.

    Each branch must balance its own delimiters and end at a statement/block
    boundary. Defines/includes and expression fragments remain unsupported.
    All branches are still scanned for writes and escaping uses.
    """
    directives = list(re.finditer(r'(?m)^[ \t]*#([^\n]*)', region))
    if not directives:
        return region, True
    start, nesting = 0, []
    for directive in directives:
        word = re.match(r'\s*(if|ifdef|ifndef|elif|else|endif)\b', directive[1])
        if not word:
            return region, False
        part = region[start:directive.start()].strip()
        stack = []
        for char in part:
            if char in '({[': stack.append(char)
            elif char in ')}]':
                if not stack or stack.pop() != {')':'(', '}':'{', ']':'['}[char]:
                    return region, False
        if stack or (part and part[-1] not in ';}'):
            return region, False
        kind = word[1]
        if kind in {'if', 'ifdef', 'ifndef'}: nesting.append(False)
        elif kind == 'endif':
            if not nesting: return region, False
            nesting.pop()
        else:
            if not nesting or nesting[-1]: return region, False
            if kind == 'else': nesting[-1] = True
        start = directive.end()
    if nesting:
        return region, False
    # The last selected branch is complete too; tail is ordinary function code.
    return re.sub(r'(?m)^[ \t]*#[^\n]*', lambda m: ' '*len(m[0]), region), True


def inspect_boolean_defaults(change, *, read=None, check_time=lambda: None):
    before, after = change.before or '', change.after or ''
    if PurePosixPath(change.path).suffix.lower() not in C_SUFFIXES:
        return [], [], []
    if isinstance(before, bytes): before = before.decode('utf-8')
    if isinstance(after, bytes): after = after.decode('utf-8')
    old_names = {m['name'] for m in DECL.finditer(before) if m['value'] == 'true'}
    new_names = {m['name'] for m in DECL.finditer(after) if m['value'] == 'false'}
    if not old_names & new_names:
        return [], [], []
    old, old_gap = _plain(before)
    current, gap = _plain(after)
    if old_gap or gap:
        return [], [dict(path=change.path, reason=gap or old_gap)], []
    old_functions, old_gap = _functions(old, check_time)
    functions, gap = _functions(current, check_time)
    if old_gap or gap:
        return [], [dict(path=change.path, reason=gap or old_gap)], []
    issues, unknown, observations = [], [], []
    sources = None
    for function in functions:
        check_time()
        prior = [item for item in old_functions if item['key'] == function['key']]
        if len(prior) != 1:
            continue
        previous_declarations = _direct_declarations(old, prior[0])
        for declaration in _direct_declarations(current, function):
            name = declaration['name']
            same = [item for item in previous_declarations if item['name'] == name]
            if declaration['value'] != 'false' or len(same) != 1 or same[0]['value'] != 'true':
                continue
            if function['end'] - function['open'] > MAX_FUNCTION_CHARS:
                unknown.append(dict(path=change.path, reason='boolean_function_size_limit', variable=name)); continue
            region = current[function['open'] + 1:function['end']]
            tail_start = declaration.end()
            writes = [dict(line=_line(after, declaration.start()), value='false', kind='initializer')]
            uses, guards, contracts, gaps, contract_cache = [], [], [], [], {}
            if not function['supported']:
                gaps.append('function_template_or_enclosing_scope_unresolved')
            runtime_region, supported_conditionals = _statement_conditionals(region)
            if not supported_conditionals:
                gaps.append('conditional_or_macro_directives_in_scope')
            if re.search(r'\b(?:asm|__asm|__asm__|setjmp|longjmp)\b', region):
                gaps.append('nonlocal_or_assembly_effects')
            if re.search(r'\[[^\]\n]*\]\s*(?:\([^;{}]*\))?\s*(?:mutable\s*)?\{', region):
                gaps.append('lambda_capture_or_nested_callable')
            declarations = list(re.finditer(r'\b' + IDENT + r'\s+[*&\s]*' + re.escape(name) + r'\b', runtime_region))
            if len(declarations) != 1:
                gaps.append('same_name_shadowing_or_declaration_ambiguous')
            if sources is None:
                sources, header_gaps = _header_sources(change.path, after, read, check_time)
            gaps.extend(header_gaps)
            macros = set()
            for _, text in sources:
                macros.update(re.findall(r'(?m)^\s*#\s*define\s+(' + IDENT + r')\b', source_views(text)[0]))
            if any(re.search(r'\b' + re.escape(macro) + r'\b', runtime_region) for macro in macros):
                gaps.append('visible_macro_in_scope')
            if re.search(r'\b[A-Z_][A-Z_0-9]*\s*\(', runtime_region):
                gaps.append('macro_shaped_call_not_expanded')
            for occurrence in re.finditer(r'\b' + re.escape(name) + r'\b', current[tail_start:function['end']]):
                check_time()
                position = tail_start + occurrence.start()
                end = tail_start + occurrence.end()
                left = current[max(tail_start, position - 24):position]
                right = current[end:function['end']]
                line = _line(after, position)
                # Qualified member names are not this local variable.
                if re.search(r'(?:\.|->|::)\s*$', left):
                    continue
                assignment = re.match(r'\s*=(?!=)\s*([^;]{0,4096});', right)
                if assignment:
                    value = assignment[1].strip()
                    writes.append(dict(line=line, value=value[:200], kind='assignment'))
                    if value not in {'false', '0'}:
                        gaps.append('true_or_dynamic_assignment_may_enable_path')
                    continue
                if re.search(r'\bif\s*\(\s*$', left) and re.match(r'\s*\)', right):
                    guards.append(dict(line=line, condition=name)); continue
                if re.search(r'&\s*$', left):
                    gaps.append('address_or_reference_escape'); uses.append(dict(line=line, kind='address_or_reference')); continue
                call = _argument_call(current, position, end, function['open'] + 1)
                if call:
                    if call not in contract_cache:
                        contract_cache[call] = _value_contract(call[0], call[1], sources, check_time, call[2])
                    contract, reason = contract_cache[call]
                    uses.append(dict(line=line, kind='call_argument', function=call[0], argument_index=call[1] + 1))
                    if contract:
                        if contract not in contracts: contracts.append(contract)
                    else:
                        gaps.append(reason)
                else:
                    uses.append(dict(line=line, kind='unsupported_use', excerpt=after.splitlines()[line - 1].strip()[:200]))
                    gaps.append('use_alias_template_or_expression_unresolved')
            grouped = {}
            for use in uses:
                key = tuple((key, value) for key, value in use.items() if key != 'line')
                row = grouped.setdefault(key, {key: value for key, value in use.items() if key != 'line'})
                row.setdefault('lines', []).append(use['line'])
            grouped_uses = list(grouped.values())
            for use in grouped_uses:
                use['count'] = len(use['lines'])
                use['lines'] = use['lines'][:MAX_EVIDENCE]
            evidence = dict(variable=name, function=function['name'],
                            declaration_line=_line(after, declaration.start()),
                            before_declaration_line=_line(before, same[0].start()),
                            scope_start_line=_line(after, function['open']), scope_end_line=_line(after, function['end']),
                            writes=writes[:MAX_EVIDENCE], write_count=len(writes),
                            guards=guards[:MAX_EVIDENCE], uses=grouped_uses[:MAX_EVIDENCE], use_count=len(uses),
                            by_value_contracts=contracts[:MAX_EVIDENCE])
            if (len(writes) > MAX_EVIDENCE or len(grouped_uses) > MAX_EVIDENCE
                    or any(use['count'] > MAX_EVIDENCE for use in grouped_uses)):
                gaps.append('boolean_evidence_limit')
            if not guards and not contracts:
                gaps.append('no_confirmed_guard_or_by_value_bool_consumer')
            if gaps:
                unknown.append(dict(path=change.path, line=evidence['declaration_line'],
                    reason='local_boolean_default_change_requires_source_review', gaps=sorted(set(gaps)), evidence=evidence,
                    message='The local Boolean changed from true to false. Inspect every recorded write and resolve the listed source/call gaps; comments claiming an option do not establish a reachable enabling assignment. This observation is not proof of an unreachable path.'))
                continue
            issues.append(dict(type='local_boolean_default_disabled_without_enable_path', path=change.path,
                line=evidence['declaration_line'], evidence=evidence,
                message='A simple local Boolean changed from true to false, and all supported writes in its scope remain false. It controls an if branch or is passed to a confirmed by-value Boolean parameter, with no observed enabling assignment. Preserve a real reachable opt-in path (or substantiate a legitimate removal); a comment naming an option does not enable the behavior.'))
    return issues, unknown, observations
