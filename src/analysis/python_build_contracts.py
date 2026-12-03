"""Small, read-only Python build-path contracts from current source and log.

No execution, dependency lookup, case identity, prior repairs or fixed version
answers. A blocker requires an original import failure, an observed producer,
an unchanged interpreter/consumer and a statically traced retained bad value.
Unsupported Make/Python constructs remain unknown. Nothing certifies a build.
"""
from __future__ import annotations

import ast
import json
from pathlib import PurePosixPath
import re
import shlex

MAX_SOURCE = 128_000
MAX_LOG = 2_000_000
MAX_LINES = 40_000
MAX_ITEMS = 8
DEFAULT_PATHS = ('debian/rules', 'Makefile', 'makefile', 'GNUmakefile')
REFERENCE = re.compile(r'\$\(([A-Za-z_][\w.-]*)\)|\$\{([A-Za-z_][\w.-]*)\}')
ASSIGNMENT = re.compile(r'^(?:(?:export|override)\s+)?([A-Za-z_][\w.-]*)\s*(:=|=|\?=|\+=)\s*(.*)$')
PYTHON = r'(?:/usr/bin/)?python(?:[23](?:\.\d+)?)?'


def _text(value):
    return value.decode('utf-8') if isinstance(value, bytes) else (value or '')


def _item(kind, **values):
    return {'type': kind, **values}


def _short(text, limit=700):
    return text if len(text) <= limit else text[:limit] + f' [omitted {len(text) - limit} characters]'


def _log(log_lines, check_time):
    rows, used, truncated = [], 0, False
    iterable = log_lines.splitlines() if isinstance(log_lines, str) else log_lines
    for index, row in enumerate(iterable or (), 1):
        check_time()
        text = row.get('text', '') if isinstance(row, dict) else str(row)
        number = row.get('number', index) if isinstance(row, dict) else index
        if index > MAX_LINES or used + len(text) > MAX_LOG:
            truncated = True
            break
        used += len(text)
        if len(text) > 4096 or (isinstance(row, dict) and row.get('text_truncated')):
            # A clipped command is never used to prove an empty assignment.
            rows.append((number, '', True))
        else:
            rows.append((number, text, False))
    missing = [(i, n, re.search(r"ModuleNotFoundError: No module named ['\"]([\w.]+)['\"]", t))
               for i, (n, t, _) in enumerate(rows)]
    missing = [(i, n, m[1]) for i, n, m in missing if m]
    if not missing:
        return None, {'log_truncated': truncated, 'log_rows': len(rows)}
    index, line, module = missing[-1]
    consumers = []
    for n, text, _ in rows[max(0, index - 20):index]:
        match = re.search(r'\bPYTHONPATH=(?:""|\'\'|)\s+(' + PYTHON + r')\s+([^\s;&|]+)', text)
        if match:
            consumers.append({'log_line': n, 'text': text.strip(), 'interpreter': match[1], 'script': match[2]})
    producers, defaults = {}, {}
    module_root = module.split('.')[0]
    for n, text, _ in rows[:index]:
        # Require actual creating/copying output for this missing module, not
        # a compiler include path or an unrelated interpreter's warning.
        match = re.search(r'(?:creating | -> )(build/lib\.([^/\s]+)-(\d+\.\d+))/' + re.escape(module_root) + r'(?:/|\s|$)', text)
        if match:
            producers.setdefault(match[1], {'directory': match[1], 'version': match[3],
                                             'platform': match[2], 'log_line': n, 'text': text.strip()})
        match = re.search(r'^Setting up (python[23]) \((?:\d+:)?(\d+\.\d+)(?:\.|[-+~])', text)
        if match:
            defaults[match[1]] = {'version': match[2], 'log_line': n,
                                  'text': text.strip(), 'basis': 'distribution_default_package_setup'}
    return {'module': module, 'failure_line': line,
            'empty_consumer': consumers[-1] if consumers else None,
            'producers': list(producers.values())[-MAX_ITEMS:], 'defaults': defaults,
            'producer_count': len(producers)}, {'log_truncated': truncated, 'log_rows': len(rows)}


def _logical(text):
    pending, start = '', 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not pending:
            start = number
        pending += raw
        if pending.endswith('\\'):
            pending = pending[:-1] + ' '
        else:
            yield start, pending
            pending = ''
    if pending:
        yield start, pending


def _word(text, start):
    """Shell assignment value while retaining balanced Make references."""
    stack, quote = [], None
    for i in range(start, len(text)):
        c = text[i]
        if quote:
            if c == quote:
                quote = None
            continue
        if c in "'\"":
            quote = c
        elif c in '({':
            stack.append(')' if c == '(' else '}')
        elif stack and c == stack[-1]:
            stack.pop()
        elif c.isspace() and not stack:
            return text[start:i], text[i:].strip()
    return text[start:], ''


def _make(text):
    definitions, consumers, hazards = {}, [], []
    physical = text.splitlines()
    depth = 0
    for line, raw in _logical(text):
        stripped = raw.strip()
        if not stripped or stripped.startswith('#'):
            continue
        if re.match(r'^(?:ifeq|ifneq|ifdef|ifndef)\b', stripped):
            depth += 1
        elif re.match(r'^endif\b', stripped):
            depth = max(0, depth - 1)
        if re.match(r'^(?:define|endef|undefine)\b', stripped) or '$(eval' in stripped:
            hazards.append('dynamic_make_definition')
        match = ASSIGNMENT.match(stripped) if not raw.startswith('\t') else None
        if match:
            definitions.setdefault(match[1], []).append({'line': line, 'text': raw,
                'value': match[3], 'operator': match[2], 'conditional': bool(depth)})
        if raw.startswith('\t'):
            match = re.search(r'(?:^|\s|&&)PYTHONPATH=', raw)
            if match:
                expression, command = _word(raw, match.end())
                interpreter = re.match('(' + PYTHON + r')\s+([^\s;&|]+)', command)
                consumer_line = line
                while consumer_line <= len(physical) and 'PYTHONPATH=' not in physical[consumer_line - 1]:
                    if not physical[consumer_line - 1].endswith('\\'):
                        break
                    consumer_line += 1
                consumers.append({'line': consumer_line, 'logical_start_line': line, 'expression': expression,
                    'command': command, 'conditional': bool(depth),
                    'interpreter': interpreter[1] if interpreter else None,
                    'script': interpreter[2] if interpreter else None})
    return {'definitions': definitions, 'consumers': consumers, 'hazards': hazards}


def _version_slice(definition):
    value = definition['value'].strip()
    if len(definition['text']) > 1600 or not value.startswith('$(shell ') or not value.endswith(')'):
        return None
    try:
        command = shlex.split(value[8:-1])
        if len(command) != 3 or not re.fullmatch(PYTHON, command[0]) or command[1] != '-c':
            return None
        parsed = ast.parse(command[2])
    except (ValueError, SyntaxError):
        return None
    if (len(parsed.body) != 2 or not isinstance(parsed.body[0], ast.Import)
            or [(a.name, a.asname) for a in parsed.body[0].names] != [('sys', None)]):
        return None
    expression = parsed.body[1]
    call = expression.value if isinstance(expression, ast.Expr) else None
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'print'
            and len(call.args) == 1 and not call.keywords):
        return None
    node = call.args[0]
    if not (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute)
            and isinstance(node.value.value, ast.Name) and node.value.value.id == 'sys'
            and node.value.attr == 'version' and isinstance(node.slice, ast.Slice)
            and node.slice.step is None and isinstance(node.slice.upper, ast.Constant)
            and node.slice.upper.value == 3
            and (node.slice.lower is None or isinstance(node.slice.lower, ast.Constant) and node.slice.lower.value == 0)):
        return None
    return {'interpreter': command[0], 'expression': ast.get_source_segment(command[2], node), 'code': command[2]}


def _trace(expression, graph, variable, seen=()):
    """Expand references symbolically, never evaluate Make/shell functions."""
    if len(seen) > 8 or len(expression) > 8000:
        return None
    failed = False
    def substitute(match):
        nonlocal failed
        name = match[1] or match[2]
        if name == variable:
            return '__PYVER__'
        if name == 'CURDIR':
            return '/__repo__'
        entries = graph['definitions'].get(name, [])
        if (name in seen or len(entries) != 1 or entries[0]['conditional']
                or entries[0]['operator'] not in ('=', ':=')):
            failed = True
            return match[0]
        value = _trace(entries[0]['value'], graph, variable, (*seen, name))
        if value is None:
            failed = True
            return match[0]
        return value
    value = REFERENCE.sub(substitute, expression)
    return None if failed else value


def _chains(graph):
    result = []
    for variable, entries in graph['definitions'].items():
        if len(entries) != 1 or entries[0]['conditional'] or entries[0]['operator'] not in ('=', ':='):
            continue
        sliced = _version_slice(entries[0])
        if not sliced:
            continue
        for consumer in graph['consumers']:
            expanded = _trace(consumer['expression'], graph, variable)
            if expanded and '__PYVER__' in expanded:
                result.append({'variable': variable, 'definition': entries[0],
                               'slice': sliced, 'consumer': consumer, 'symbolic_path': expanded})
    return result


def _semantic_lines(text):
    # Preserve recipe comments and continuation lines: deleting those may
    # change shell/Make syntax even if the text looks like a comment.
    result, continued = [], False
    for raw in text.splitlines():
        if not continued and not raw.startswith('\t') and (not raw.strip() or raw.lstrip().startswith('#')):
            continue
        result.append(raw)
        continued = raw.endswith('\\')
    return result


def _abstract_platform(expression):
    # The platform value cannot restore discarded version digits. This exact
    # native query is represented symbolically, never run or guessed.
    pattern = r'\$\(shell\s+' + PYTHON + r'\s+-c\s+([\'\"])import sysconfig;\s*print\(sysconfig\.get_platform\(\)\)\1\)'
    return re.sub(pattern, '__PLATFORM__', expression)


def _single_version_path(expression):
    value = expression.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    if value.startswith('$(wildcard ') and value.endswith(')'):
        value = value[11:-1].strip()
    # Multiple wildcard patterns, shell transforms and alternate search paths
    # can legitimately select a correct directory despite a retained slice.
    return bool(not re.search(r'[\s$`:]|(?:^|/)\.\.(?:/|$)', value)
                and re.search(r'(?:^|/)build/lib[^\s:]*[-.]__PYVER__(?:/|$)', value))


def _referenced_variables(expression, graph, seen=None):
    seen = set() if seen is None else seen
    if len(seen) >= 32:
        return seen
    for match in REFERENCE.finditer(expression):
        name = match[1] or match[2]
        if name not in seen:
            seen.add(name)
            for entry in graph['definitions'].get(name, []):
                _referenced_variables(entry['value'], graph, seen)
    return seen


def _version_for(chain, evidence):
    interpreter = chain['slice']['interpreter'].rsplit('/', 1)[-1]
    consumer = chain['consumer']['interpreter']
    original = evidence['empty_consumer']
    if not consumer or not original:
        return None
    if consumer.rsplit('/', 1)[-1] != interpreter or original['interpreter'].rsplit('/', 1)[-1] != interpreter:
        return None
    explicit = re.fullmatch(r'python(\d+\.\d+)', interpreter)
    if explicit:
        return {'version': explicit[1], 'basis': 'explicit_same_interpreter_in_source_and_original_consumer'}
    return evidence['defaults'].get(interpreter)


def inspect_python_build_contracts(changes=(), *, log_lines=(), read=None, check_time=lambda: None):
    """``changes``: path/before/after objects; ``read``: safe repo reader.

    log_lines accepts full strings or OriginalLog.iter_line_excerpts() rows.
    Run before edits for facts/proposals, and after edits for narrow blockers.
    ``proposals`` are exact current-source replacements requiring explicit tool
    application and rechecking; this function never writes or executes them.
    """
    evidence, coverage = _log(log_lines, check_time)
    result = {'scope': 'current_python_build_contracts', 'status': 'not_applicable',
              'facts': [], 'issues': [], 'unknown': [], 'next_steps': [], 'proposals': [],
              'coverage': coverage, 'target_build': 'not_run', 'repository_code_executed': False}
    if not evidence:
        return result
    result['facts'].append(_item('original_python_import_failure', module=evidence['module'], log_line=evidence['failure_line']))
    result['facts'].extend(_item('observed_python_build_directory', **p) for p in evidence['producers'])
    if evidence['empty_consumer']:
        result['facts'].append(_item('original_empty_pythonpath', **evidence['empty_consumer']))
    else:
        result['unknown'].append(_item('failed_consumer_not_identified', message='No complete nearby empty PYTHONPATH command; import failure alone does not prove a build-path defect.'))
    changed = {c.path: c for c in changes if _text(c.before) != _text(c.after)}
    paths = list(dict.fromkeys([*DEFAULT_PATHS, *changed]))[:12]
    files, graphs = {}, {}
    for path in paths:
        check_time()
        name = PurePosixPath(path).name.lower()
        if not (path == 'debian/rules' or name in ('makefile', 'gnumakefile') or name.endswith('.mk')):
            continue
        try:
            after = _text(changed[path].after) if path in changed else _text(read(path)) if read else ''
            before = _text(changed[path].before) if path in changed else after
        except (OSError, UnicodeError, ValueError):
            continue
        if max(len(after), len(before)) > MAX_SOURCE:
            result['unknown'].append(_item('source_size_limit', path=path))
            continue
        if after:
            files[path] = (before, after)
            graphs[path] = (_make(before), _make(after))
    coverage.update(source_paths=list(files), source_limit=MAX_SOURCE, path_limit=12)
    active = bool(evidence['empty_consumer'] and evidence['producers'])
    comment_only = (bool(changed) and all(p in files for p in changed) and
                    all(_semantic_lines(files[p][0]) == _semantic_lines(files[p][1]) for p in changed) and
                    not any(graphs[p][1]['hazards'] for p in changed))
    if active and comment_only and any(g[1]['consumers'] for g in graphs.values()):
        result['issues'].append(_item('python_build_comment_only_candidate', strength='unchanged_executable_source',
            message='Only standalone comments/blank lines changed. The original empty PYTHONPATH and import failure have no executable repair.',
            paths=sorted(changed), log_line=evidence['failure_line'], next_step='Edit the actual version/path expression or another demonstrated producer/consumer cause; then run_check.'))
    for path, (old, new) in graphs.items():
        for chain in _chains(new):
            check_time()
            consumer, definition = chain['consumer'], chain['definition']
            result['facts'].append(_item('python_version_to_build_path', path=path, variable=chain['variable'],
                definition_line=definition['line'], definition=_short(definition['text']),
                consumer_line=consumer['line'], consumer=_short(consumer['expression']), command=_short(consumer['command'])))
            version = _version_for(chain, evidence)
            original_consumer = evidence['empty_consumer'] or {}
            selected = [p for p in evidence['producers'] if version and p['version'] == version['version']]
            old_chains = _chains(old)
            compatible_old = any(c['variable'] == chain['variable'] and c['slice'] == chain['slice']
                                 and c['consumer']['script'] == consumer['script'] for c in old_chains)
            # A new producer, import script, or environment change could be a
            # valid alternative. Do not block it merely because a bad-looking
            # expression also remains somewhere in the source.
            old_lines = set(_semantic_lines(files[path][0]))
            added = [l for l in _semantic_lines(files[path][1]) if l not in old_lines]
            path_variables = _referenced_variables(consumer['expression'], new)
            alternate = bool(set(changed) - {path}) or any(re.search(
                r'\b(?:cp|mv|ln|mkdir|install)\s|setup\.py\s+build|--build-lib|^-?include\s|^(?:export\s+)?(?:PATH|PYTHON|PYTHONHOME|PYTHONUSERBASE|PYTHONSTARTUP)\s*[:?+]?=', l.strip()) for l in added)
            alternate |= any((match := ASSIGNMENT.match(l.strip())) and match[1] not in path_variables
                             for l in added if not l.startswith('\t'))
            symbolic = _abstract_platform(chain['symbolic_path'])
            supported = (active and not coverage['log_truncated'] and compatible_old and not alternate
                and version and selected and not new['hazards'] and not consumer['conditional']
                and consumer['script'] == original_consumer.get('script')
                and len(symbolic) <= 1200 and _single_version_path(symbolic))
            if not supported:
                result['unknown'].append(_item('python_path_contract_not_proven', path=path, line=consumer['line'],
                    message='Retained slice is suspicious, but interpreter/producer/consumer identity, dynamic Make, or an alternative edit prevents a blocker. Inspect the cited chain.'))
                continue
            wanted = version['version']
            sliced = wanted[:3]
            if sliced == wanted:
                continue  # 3.9 is not a demonstrated truncation failure.
            proof = {'interpreter': chain['slice']['interpreter'], 'version_evidence': version,
                'observed_version': wanted, 'sliced_value': sliced, 'observed_directory': selected[0]['directory'],
                'producer_log_line': selected[0]['log_line'], 'original_consumer_log_line': original_consumer['log_line'],
                'definition_line': definition['line'], 'consumer_line': consumer['line'],
                'symbolic_path': symbolic, 'scope': 'observed_original_inputs_and_current_source_not_execution'}
            fact = _item('python_version_slice_path_counterexample', path=path, strength='observed_input_static_counterexample', proof=proof)
            result['facts'].append(fact)
            if changed:
                result['issues'].append(_item('python_build_version_truncation_retained', path=path, line=definition['line'],
                    strength='observed_input_static_counterexample', proof=proof,
                    message='The current consumer still uses a build path derived from sys.version[:3]. For the logged interpreter it truncates the minor version and does not name the logged build directory; moving the consumer or adding a guard does not correct this value.',
                    next_step='Correct the version-producing expression, follow every consumer, and check the path shape against the logged producer; preserve build and documentation tasks.'))
    if active:
        result['next_steps'] = ['Follow the reported version definition through intermediate variables to PYTHONPATH; compare with the actual build/lib directory and interpreter in the original log.',
            'Change executable expressions, not comments. Preserve producer targets and documentation/test consumers. Check the final applied diff and run_check; target build availability is not required.']
    result['status'] = 'repair_incomplete' if result['issues'] else 'evidence_available' if result['facts'] else 'unknown'
    for key in ('facts', 'issues', 'unknown', 'proposals'):
        result[key + '_count'] = len(result[key])
        result[key] = result[key][:MAX_ITEMS]
    return result


def compact_python_build_contracts(report, max_chars=5000):
    """Bounded structured report, retaining whole evidence items or omitting."""
    result = {k: report[k] for k in ('scope', 'status', 'target_build')}
    result['omitted'] = {}
    for key in ('issues', 'facts', 'next_steps', 'unknown'):
        result[key] = []
        for item in report.get(key, []):
            result[key].append(item)
            if len(json.dumps(result, ensure_ascii=False)) > max_chars - 180:
                result[key].pop()
                break
        omitted = report.get(key + '_count', len(report.get(key, []))) - len(result[key])
        if omitted:
            result['omitted'][key] = omitted
    return result
