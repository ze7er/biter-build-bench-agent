"""Current-log symbol families and finite source investigation tasks.

Grouping/lexical source evidence is deterministic; ABI decisions are not. No
binary demangler, compiler, dependency index, previous repair or model is used.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import PurePosixPath
import posixpath
import re

from src.analysis.source_adapter import walk_files, SourceCapabilityError
from src.domains.symbols.format import is_symbols_path, parse_entry
from src.domains.symbols.ledger import review_hint

MAX_FILES = 2000
MAX_SOURCE_BYTES = 8_000_000
MAX_FILE_BYTES = 400000
MAX_GROUPS = 24
MAX_HITS = 6
SOURCE_SUFFIXES = {'.h', '.hpp', '.hh', '.hxx', '.tcc', '.ipp', '.cc', '.cpp', '.cxx', '.c'}
HEADER_SUFFIXES = {'.h', '.hpp', '.hh', '.hxx', '.tcc', '.ipp'}
OPERATORS = {'lt': 'operator<', 'gt': 'operator>', 'le': 'operator<=', 'ge': 'operator>=',
             'eq': 'operator==', 'ne': 'operator!=', 'ix': 'operator[]', 'cl': 'operator()',
             'pl': 'operator+', 'mi': 'operator-', 'ml': 'operator*', 'dv': 'operator/'}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:20]


def symbol_identity(symbol):
    """Partial Itanium name decoding for source lookup, never full demangling."""
    raw = symbol.split('@', 1)[0]
    if not raw.startswith('_ZN'):
        return {'family': 'unclassified_export', 'names': [], 'lookup_complete': False}
    rest = raw[3:]
    rest = re.sub(r'^[KVrRO]+', '', rest)
    names = []
    if rest.startswith('St'):
        names.append('std'); rest = rest[2:]
    for _ in range(12):
        length = re.match(r'[1-9][0-9]{0,2}', rest)
        if length:
            size = int(length[0]); start = len(length[0])
            name = rest[start:start + size]
            if len(name) != size or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name):
                break
            names.append(name); rest = rest[start + size:]
        elif rest[:2] in OPERATORS:
            names.append(OPERATORS[rest[:2]]); rest = rest[2:]
            break
        else:
            break
        if rest.startswith(('I', 'E')):
            break
    if names and names[0] == 'std' and len(names) >= 2 and rest.startswith('I'):
        return {'family': 'std_template_instantiation', 'names': names,
                'owner': names[1], 'member': None, 'lookup_complete': False,
                'meaning': 'Mangled owner is a standard-library template; optional suitability still requires source/ABI review.'}
    if len(names) >= 2 and rest.startswith(('I', 'E')):
        return {'family': 'project_template_function' if rest.startswith('I') else 'project_member',
                'names': names, 'owner': names[-2], 'member': names[-1],
                'lookup_complete': rest.startswith('E'),
                'meaning': 'Owner/member lookup only; overload identity and ABI policy are not proven.'}
    return {'family': 'unclassified_export', 'names': names, 'lookup_complete': False}


def _mask_comments_strings(text):
    text = re.sub(r'R"([^\s()\\]{0,16})\([\s\S]*?\)\1"',
                  lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]), text)
    pattern = r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
    return re.sub(pattern, lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]), text)


def _matching(text, start, opening='{', closing='}'):
    depth = 0
    for i in range(start, len(text)):
        if text[i] == opening:
            depth += 1
        elif text[i] == closing:
            depth -= 1
            if depth == 0:
                return i
    return None


def _explicit_instantiations(text, include_extern=False):
    """Bounded lexical candidates, excluding extern declarations/specializations."""
    clean = _mask_comments_strings(text)
    pattern = r'(?m)^[ \t]*(?P<extern>extern\s+)?template(?!\s*<)\s+(?P<body>[^;{}#]{1,1200});'
    result = []
    for match in re.finditer(pattern, clean):
        if match['extern'] and not include_extern:
            continue
        statement = ' '.join(match[0].split())
        if '(' not in statement and not re.search(r'\b(?:class|struct)\s+\S', statement):
            continue
        result.append({'line': clean.count('\n', 0, match.start()) + 1,
                       'end_line': clean.count('\n', 0, match.end()) + 1,
                       'declaration': statement,
                       'extern_declaration': bool(match['extern']),
                       'key': re.sub(r'\s+', '', statement)})
        if len(result) >= 64:
            break
    return result


def header_member_evidence(text, identity, path):
    """Find actual in-class bodies, excluding declarations/comments/calls.

    This deliberately does not resolve overloads, macros, specializations,
    concepts, exported ABI promises or compiler emission.
    """
    owner, member = identity.get('owner'), identity.get('member')
    if not owner or not member or PurePosixPath(path).suffix not in HEADER_SUFFIXES:
        return []
    masked = _mask_comments_strings(text)
    result = []
    for cls in re.finditer(r'\b(?:class|struct)\s+' + re.escape(owner) + r'\b[^;{}]{0,300}\{', masked):
        opening = cls.end() - 1
        end = _matching(masked, opening)
        if end is None:
            continue
        for match in re.finditer(re.escape(member) + r'\s*\(', masked[opening + 1:end]):
            begin = opening + 1 + match.start()
            prefix = masked[opening + 1:begin]
            if prefix.count('{') != prefix.count('}'):
                continue
            paren = opening + 1 + match.end() - 1
            close = _matching(masked, paren, '(', ')')
            if close is None:
                continue
            suffix = masked[close + 1:min(end, close + 250)]
            delimiter = re.search(r'[;{}]', suffix)
            if not delimiter or delimiter[0] != '{':
                continue
            body_start = close + 1 + delimiter.start()
            body_end = _matching(masked, body_start)
            if body_end is None:
                continue
            number = text.count('\n', 0, begin) + 1
            finish = text.count('\n', 0, body_end) + 1
            lines = text.splitlines()
            context = '\n'.join(lines[max(0, number - 5):number])
            templated = bool(re.search(r'\btemplate\s*<', _mask_comments_strings(context)))
            result.append({'path': path, 'start_line': max(1, number - 2) if templated else number,
                           'end_line': min(finish, number + 60), 'definition_line': number,
                           'signature': lines[number - 1].strip()[:260],
                           'kind': 'in_class_template_body' if templated else 'in_class_inline_body',
                           'overload_identity': 'not_resolved', 'source_sha256': hashlib.sha256(text.encode()).hexdigest()})
            if len(result) >= MAX_HITS:
                return result
    return result


def source_index(toolbox, identities):
    """One bounded local source pass, invalidated by Agent-owned source edits."""
    changes = []
    for path in toolbox.modified_paths():
        toolbox.budget.check_time()
        if not is_symbols_path(path):
            changes.append((path, hashlib.sha256(toolbox.read(path).encode()).hexdigest()))
    key = _digest([identities, changes])
    cached = getattr(toolbox, '_symbol_progress_source_cache', None)
    if cached and cached[0] == key:
        return cached[1]
    result = {'hits': {}, 'std_usage': [], 'explicit_instantiations': [], 'project_export_promises': {},
              'files_read': 0, 'bytes_read': 0, 'truncated': False}
    wanted = {(x.get('owner'), x.get('member')): x for x in identities if x.get('member')}
    try:
        for item in walk_files(toolbox.root, limit=8000):
            toolbox.budget.check_time()
            if item.suffix not in SOURCE_SUFFIXES:
                continue
            if result['files_read'] >= MAX_FILES or result['bytes_read'] >= MAX_SOURCE_BYTES:
                result['truncated'] = True; break
            size = item.stat().st_size
            if size > MAX_FILE_BYTES:
                result['truncated'] = True; continue
            if result['bytes_read'] + size > MAX_SOURCE_BYTES:
                result['truncated'] = True; break
            path = item.relative_to(toolbox.root).as_posix()
            try:
                text = toolbox.read(path)
            except (OSError, ValueError, UnicodeError):
                result['truncated'] = True; continue
            result['files_read'] += 1
            result['bytes_read'] += len(text.encode())
            # A definition introduced by this candidate is not evidence of an
            # original ABI promise; review that new ownership separately.
            original_bytes = toolbox.before.get(path) if path in toolbox.before else None
            promise_text = text if path not in toolbox.before else (original_bytes or b'').decode('utf-8')
            if len(promise_text.encode()) > MAX_FILE_BYTES:
                result['truncated'] = True
                promise_text = ''
            explicit = _explicit_instantiations(promise_text, include_extern=True)
            for (owner, member), identity in wanted.items():
                if owner in text and member in text:
                    key2 = owner + '::' + member
                    bucket = result['hits'].setdefault(key2, [])
                    bucket.extend(header_member_evidence(text, identity, path)[:max(0, MAX_HITS - len(bucket))])
                if owner in promise_text and member in promise_text:
                    promises = result['project_export_promises'].setdefault(owner + '::' + member, [])
                    for statement in explicit:
                        if re.search(r'\b' + re.escape(owner) + r'\s*::\s*' + re.escape(member), statement['declaration']):
                            if len(promises) < MAX_HITS:
                                promises.append({'path': path, 'line': statement['line'],
                                                 'text': statement['declaration'][:260],
                                                 'kind': 'explicit_instantiation_declaration_requires_export_review' if statement['extern_declaration'] else 'explicit_instantiation_definition_requires_export_review'})
            if len(result['std_usage']) < 5:
                for number, line in enumerate(text.splitlines(), 1):
                    if re.search(r'^\s*#\s*include\s*<(?:vector|deque|map|set|memory)>|\bstd::(?:vector|deque|map|set|shared_ptr|unique_ptr)\s*<', line):
                        result['std_usage'].append({'path': path, 'start_line': number, 'end_line': number,
                                                    'text': line.strip()[:240], 'kind': 'standard_template_usage_not_abi_proof'})
                        break
            for number, line in enumerate(_mask_comments_strings(promise_text).splitlines(), 1):
                if re.search(r'\b(?:extern\s+)?template\s+(?:class|struct)\s+std::', line):
                    if len(result['explicit_instantiations']) < 8:
                        result['explicit_instantiations'].append({'path': path, 'line': number, 'text': line.strip()[:240]})
                    else:
                        result['truncated'] = True
    except SourceCapabilityError:
        result['truncated'] = True
    toolbox._symbol_progress_source_cache = (key, result)
    return result


def symbol_repair_plan(toolbox):
    """Complete accounting, compact groups and one decision per pending family."""
    toolbox.ensure_symbol_evidence()
    toolbox.symbol_coverage()
    ledger = toolbox.symbol_ledger
    identities = [symbol_identity(r['symbol']) for r in ledger.records]
    needs_source = any(x['family'] != 'unclassified_export' for x in identities)
    source = source_index(toolbox, identities) if needs_source else {'hits': {}, 'std_usage': [], 'explicit_instantiations': [], 'project_export_promises': {}, 'files_read': 0, 'bytes_read': 0, 'truncated': False}
    grouped = {}
    for record, identity in zip(ledger.records, identities):
        toolbox.budget.check_time()
        family = identity['family']
        label = 'std_templates' if family == 'std_template_instantiation' else '::'.join(identity.get('names', [])) or 'unclassified'
        hint = review_hint(record)
        if hint:
            # Existing independent destructor/source-ownership review must not
            # be bypassed through the new general template-family operation.
            family = 'independent_template_export'
            label = hint.get('type_hint') or record['symbol']
        key = (record.get('path'), record.get('library'), family, label)
        grouped.setdefault(key, []).append((record, identity))
    groups, all_groups = [], []
    for (path, library, family, label), rows in grouped.items():
        ids = [r['id'] for r, _ in rows]
        group_id = _digest([path, library, family, label, ids])
        pending = [r for r, _ in rows if r['status'] in ('pending', 'unresolved')]
        states = Counter(r.get('metadata_state', 'not_inspected') for r, _ in rows)
        first_identity = rows[0][1]
        hits = source['std_usage'] if family == 'std_template_instantiation' else source['hits'].get((first_identity.get('owner') or '') + '::' + (first_identity.get('member') or ''), [])
        conflicts = source['explicit_instantiations'] if family == 'std_template_instantiation' else source['project_export_promises'].get((first_identity.get('owner') or '') + '::' + (first_identity.get('member') or ''), [])
        group = {'group_id': group_id, 'path': path, 'library': library, 'family': family, 'lookup': label,
                 'count': len(rows), 'pending_count': len(pending), 'metadata_states': dict(states),
                 'log_lines': [r['log_line'] for r, _ in rows][:20],
                 'ids': ids[:64], 'ids_omitted': max(0, len(ids) - 64),
                 'source_candidates': hits[:MAX_HITS], 'source_candidates_are': 'lookup_evidence_not_complete_overload_or_ABI_proof',
                 'decisions_available': ['source_repair', 'unresolved'],
                 'target_build': 'not_run'}
        if family == 'independent_template_export':
            group['source_candidates'] = []
            group['independent_review'] = review_hint(rows[0][0])
            group['next_action'] = 'Author explicit, exact metadata or source edits only after independent type/ownership/API evidence. Generic standard-template usage cannot justify this destructor family.'
        elif family == 'std_template_instantiation':
            group['source_conflicts'] = conflicts
            group['next_action'] = ('Review standard-template ownership and explicit ABI/export promises. When current source evidence supports compiler-variable emission and no mandatory export promise is established, prefer the smallest evidence-backed metadata candidate, preserving source semantics and every unrelated export/version. Do not add forced instantiations solely to recreate an incidental missing copy. If an explicit export promise exists, use source_repair; if uncertain, record the precise unresolved conflict.')
        elif hits:
            group['source_conflicts'] = conflicts
            group['next_action'] = ('Resolve the exact overload using the supplied inline/template body and check any explicit ABI/export promise. If no mandatory separate export is established, prefer an evidence-backed minimal metadata candidate that preserves source semantics. Do not move an inline definition or add forced instantiations solely to recreate an incidental emitted copy. An explicit export promise instead requires source_repair; unresolved ownership remains unknown. Public-header presence alone neither forbids nor proves optional suitability.')
        else:
            group['next_action'] = ('Locate the implementation/build selection for this exact export. Missing alone does not support optional. Use source_repair when the export must remain, or record the exact unresolved evidence gap.')
        if hits and family not in ('unclassified_export', 'independent_template_export') and not conflicts:
            group['decisions_available'].insert(0, 'evidence_backed_optional_candidate')
            group['preferred_candidate'] = 'source_preserving_metadata_review_not_automatic_optional'
        elif conflicts:
            group['preferred_candidate'] = 'resolve_explicit_export_promise_before_source_repair_or_unresolved'
        all_groups.append((group, rows))
        groups.append(group)
    toolbox._symbol_progress_groups = {g['group_id']: (g, rows) for g, rows in all_groups}
    unresolved = sum(r['status'] == 'unresolved' for r in ledger.records)
    required = sum(r.get('metadata_state') == 'required' and r['status'] != 'candidate_applied' for r in ledger.records)
    pending = sum(r['status'] == 'pending' for r in ledger.records)
    report = {'scope': 'current_original_missing_symbol_decision_plan',
              'ledger_digest': _digest([(r['id'], r['symbol'], r.get('version')) for r in ledger.records]),
              'total': len(ledger.records), 'group_count': len(groups), 'groups': groups[:MAX_GROUPS],
              'groups_omitted': max(0, len(groups) - MAX_GROUPS),
              'completion': {'pending': pending, 'unresolved': unresolved, 'still_required_without_source_candidate': required,
                             'candidate_accounting_complete': bool(ledger.records) and pending == 0 and unresolved == 0,
                             'unreviewed_metadata_candidates': sum(r.get('metadata_accounting') == 'observed_direct_edit_not_semantic_review' for r in ledger.records),
                             'semantic_ABI_verification': 'not_performed', 'target_build': 'not_run'},
              'coverage': {k: source[k] for k in ('files_read', 'bytes_read', 'truncated')},
              'next_action': 'Choose one pending family and apply its supported candidate, or cite the exact unresolved obstacle. Repeating the unchanged inventory is not new evidence. Account for every original record; do not stop after only the first page or most symbols.',
              'target_build': 'not_run'}
    links = toolbox.lto_evidence.get('shared_links', {})
    common_links = []
    for library, link in links.items():
        pending_rows = [r for r in ledger.records if r['library'] == library
                        and r['status'] == 'pending' and r.get('supported')]
        families = {symbol_identity(r['symbol'])['family'] for r in pending_rows}
        if len(families) >= 2 and any(r['symbol'].startswith(('_ZTV', '_ZTI', '_ZTS')) for r in pending_rows):
            common_links.append(dict(soname=library, required_pending=len(pending_rows),
                                     symbol_families=sorted(families), **link))
    from src.domains.symbols.format import inspect_symbols
    duplicates = []
    for path in sorted({r["path"] for r in ledger.records if r.get("path")}):
        try:
            issues = inspect_symbols(toolbox.read(path))["issues"]
        except (ValueError, OSError):
            continue
        duplicates.extend(dict(path=path, **issue) for issue in issues if issue["code"]=="duplicate_soname_section")
    if duplicates:
        report["duplicate_library_sections"] = duplicates[:8]
    if common_links:
        report['observed_production_path'] = common_links
        report['next_action'] = (
            'The actual shared link of the failing SONAME uses LTO. Multiple symbol families, including '
            'type metadata, disappear together. Inspect the target objects, visibility, source ownership and '
            'debian/rules. If they support shared optimization as a plausible cause, submit a reversible '
            'producer-side candidate retaining required checks: inspect_debian_lto, author the corresponding rules edit, '
            'then record_lto_group_candidate. Independently investigate template destructor aliases. '
            'Report uncertainty and let the external build measure residuals; do not require a target '
            'build inside this invocation. Narrow optional metadata still needs per-family evidence.')
    if len(ledger.records) <= 64:
        from src.domains.symbols.demangle import describe
        report["decoded_names"] = describe(ledger.records)
    # Preserve stable IDs and complete counts while bounding delivered snippets.
    while len(json.dumps(report, ensure_ascii=False)) > 12000:
        removable = next((g for g in reversed(report['groups']) if g['source_candidates']), None)
        if removable:
            removable['source_candidates'].pop()
            removable['source_candidates_omitted'] = removable.get('source_candidates_omitted', 0) + 1
        elif report['groups']:
            report['groups'].pop(); report['groups_omitted'] += 1
        else:
            break
    return report


def compact_symbol_plan(report):
    return {k: report[k] for k in ('scope', 'ledger_digest', 'total', 'group_count', 'completion', 'coverage', 'next_action')} | {
        **({'decoded_names': report['decoded_names']} if report.get('decoded_names') else {}),
        **({'duplicate_library_sections': report['duplicate_library_sections']} if 'duplicate_library_sections' in report else {}),
        **({'observed_production_path': report['observed_production_path']} if 'observed_production_path' in report else {}),
        'groups': [{k: g[k] for k in ('group_id', 'path', 'family', 'lookup', 'count', 'pending_count', 'metadata_states', 'next_action')}
                   for g in report['groups'][:8]], 'groups_omitted': max(0, report['group_count'] - 8)}


def validate_group_evidence(group, rows, text, path, start_line=None, end_line=None):
    """Minimum linkage to the family; this never certifies optional ABI safety."""
    if 'evidence_backed_optional_candidate' not in group['decisions_available']:
        raise ValueError('family lacks supported source definition/usage evidence or has an explicit-instantiation conflict; inspect source or keep unresolved')
    if is_symbols_path(path) or path.startswith('debian/') or PurePosixPath(path).suffix not in SOURCE_SUFFIXES:
        raise ValueError('optional family requires implementation/header source evidence, not symbols or packaging lines')
    clean = _mask_comments_strings(text)
    if group['family'] == 'std_template_instantiation':
        if not re.search(r'#\s*include\s*<(?:vector|deque|map|set|memory)>|\bstd::(?:vector|deque|map|set|shared_ptr|unique_ptr)\s*<', clean):
            raise ValueError('cited source must contain standard-template usage; missing symbols alone are insufficient')
    else:
        identity = rows[0][1]
        member = identity.get('member', '')
        if not member or member not in clean or '{' not in clean:
            raise ValueError('cite the actual header-defined member/template body, not a declaration or a similarly named type')
        if not any(hit['path'] == path and isinstance(start_line, int) and isinstance(end_line, int)
                   and start_line <= hit['definition_line'] and end_line >= hit['end_line']
                   for hit in group['source_candidates']):
            raise ValueError('cite a current owner/member definition range from the plan; unrelated same-name functions do not establish linkage')
    return True


def _literal_root_target(text):
    """Prove only a single root literal target; never evaluate CMake code.

    Includes, conditionals, source properties, unity builds, nested projects,
    function calls, generated inputs and general variable expansion are unknown.
    """
    if re.search(r'\[\[|\]\]|["\\;]', text):
        return None, 'quoted_bracket_escaped_or_list_cmake_syntax'
    clean = re.sub(r'#[^\n]*', '', text)
    position, commands = 0, []
    while position < len(clean):
        match = re.match(r'\s*([A-Za-z_][A-Za-z_0-9]*)\s*\(', clean[position:])
        if not match:
            if clean[position:].strip():
                return None, 'unparsed_cmake_syntax'
            break
        opening = position + match.end() - 1
        closing = _matching(clean, opening, '(', ')')
        if closing is None or len(commands) >= 64:
            return None, 'cmake_parse_bound'
        commands.append((match[1].lower(), clean[opening + 1:closing].split(), clean.count('\n', 0, position + match.start(1)) + 1))
        position = closing + 1
    variables, targets = {}, []
    for command, tokens, line in commands:
        if command in ('cmake_minimum_required', 'project'):
            if any('$' in token for token in tokens):
                return None, 'dynamic_project_configuration'
        elif command == 'set':
            if len(tokens) < 2 or tokens[0] != 'CPP_FILES' or 'CPP_FILES' in variables:
                return None, 'unsupported_cmake_assignment'
            if any(not re.fullmatch(r'[A-Za-z0-9_./+-]+', token) for token in tokens[1:]):
                return None, 'nonliteral_cpp_files'
            variables['CPP_FILES'] = tokens[1:]
        elif command in ('add_library', 'add_executable'):
            if not tokens or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9.+-]*', tokens[0]):
                return None, 'dynamic_target_name'
            sources = tokens[1:]
            if command == 'add_library':
                if not sources or sources[0] not in ('STATIC', 'SHARED', 'MODULE'):
                    return None, 'implicit_or_unsupported_library_kind'
                sources = sources[1:]
            expanded = []
            for token in sources:
                if token == '${CPP_FILES}' and 'CPP_FILES' in variables:
                    expanded.extend(variables['CPP_FILES'])
                elif re.fullmatch(r'[A-Za-z0-9_./+-]+', token):
                    expanded.append(token)
                else:
                    return None, 'dynamic_target_sources'
            if any(PurePosixPath(token).is_absolute() or '..' in PurePosixPath(token).parts for token in expanded):
                return None, 'nonlocal_target_sources'
            if any(PurePosixPath(token).suffix not in SOURCE_SUFFIXES for token in expanded):
                return None, 'unknown_target_input_kind'
            targets.append({'name': tokens[0], 'line': line,
                            'sources': sorted(set(token for token in expanded if PurePosixPath(token).suffix in {'.cpp', '.cc', '.cxx'}))})
        else:
            return None, 'unsupported_cmake_command:' + command
    if len(targets) != 1:
        return None, 'target_count_not_one'
    return targets[0], None


def _closed_header_preprocessor(text):
    """A no-dependency header, optionally protected by one normal guard."""
    clean = _mask_comments_strings(text)
    directives = [line.strip() for line in clean.splitlines() if line.lstrip().startswith('#')]
    if not directives or all(re.fullmatch(r'#\s*pragma\s+once\s*', line) for line in directives):
        return True
    first = re.fullmatch(r'#\s*ifndef\s+([A-Za-z_][A-Za-z_0-9]*)\s*', directives[0])
    return bool(first and len(directives) == 3
                and re.fullmatch(r'#\s*define\s+' + re.escape(first[1]) + r'\s*', directives[1])
                and re.fullmatch(r'#\s*endif\s*', directives[2]))


def _direct_includes(text, path):
    """Only quote includes with an exact local resolution; no include search."""
    clean = _mask_comments_strings(text).splitlines()
    result = []
    directives = []
    for number, (raw, masked) in enumerate(zip(text.splitlines(), clean), 1):
        if not masked.lstrip().startswith('#'):
            continue
        directives.append(masked.strip())
        match = re.match(r'^\s*#\s*include\s+"([^"\n]+)"\s*(?://.*)?$', raw)
        if match and re.match(r'^\s*#\s*include\b', masked):
            relative = posixpath.normpath(str(PurePosixPath(path).parent / match[1]))
            if not relative.startswith(('/', '../')) and ':' not in relative and '\\' not in relative:
                result.append({'path': path, 'line': number, 'header': relative})
    # A hard finding must not depend on any unresolved macro/include context.
    closed = len(directives) == len(result) == 1
    return result, closed


def inspect_symbol_candidate_ownership(toolbox):
    """Inspect new header instantiation definitions without executing sources.

    Real-world dynamic build/dependency graphs deliberately produce review hints,
    not hard failures. Only the closed single-target subset can prove an issue.
    """
    report = {'scope': 'new_header_explicit_instantiation_ownership', 'status': 'pass',
              'target_build': 'not_run', 'issues': [], 'unknown': [], 'review_hints': [],
              'coverage': {'changed_headers': 0, 'new_definitions': 0, 'files_read': 0,
                           'bytes_read': 0, 'truncated': False, 'cmake': 'not_needed',
                           'supported_definition_kinds': ['function', 'class', 'struct']}}
    coverage = report['coverage']
    headers, definitions = {}, []
    toolbox.budget.check_time()
    for path in toolbox.modified_paths():
        toolbox.budget.check_time()
        if PurePosixPath(path).suffix not in HEADER_SUFFIXES:
            continue
        coverage['changed_headers'] += 1
        if coverage['changed_headers'] > 16:
            coverage['truncated'] = True
            break
        before = toolbox.before.get(path)
        try:
            if (before is not None and len(before) > MAX_FILE_BYTES) or toolbox.path(path).stat().st_size > MAX_FILE_BYTES:
                raise ValueError('header_size_limit')
            after = toolbox.read(path)
            old = before.decode('utf-8') if before is not None else ''
        except (OSError, ValueError, UnicodeError):
            coverage['truncated'] = True
            report['unknown'].append({'path': path, 'reason': 'header_unavailable_or_oversized'})
            continue
        coverage['files_read'] += 1
        coverage['bytes_read'] += len(after.encode())
        previous, current = _explicit_instantiations(old), _explicit_instantiations(after)
        if len(previous) >= 64 or len(current) >= 64:
            coverage['truncated'] = True
            report['unknown'].append({'path': path, 'reason': 'instantiation_scan_bound'})
            continue
        counts = Counter(row['key'] for row in previous)
        for row in current:
            if counts[row['key']]:
                counts[row['key']] -= 1
            else:
                definitions.append(dict(row, path=path))
                headers[path] = after
    coverage['new_definitions'] = len(definitions)
    if not definitions:
        report['status'] = 'unknown' if report['unknown'] or coverage['truncated'] else 'pass'
        return report
    if len(definitions) > 32:
        definitions = definitions[:32]
        coverage['truncated'] = True
    target = None
    try:
        if toolbox.path('CMakeLists.txt').stat().st_size > MAX_FILE_BYTES:
            raise ValueError('cmake_size_limit')
        cmake = toolbox.read('CMakeLists.txt')
        coverage['files_read'] += 1
        coverage['bytes_read'] += len(cmake.encode())
        target, cmake_unknown = _literal_root_target(cmake)
        coverage['cmake'] = 'literal_root_target' if target else cmake_unknown
    except (OSError, ValueError, UnicodeError):
        coverage['cmake'] = 'root_cmake_unavailable_or_oversized'
    references = {path: [] for path in headers}
    try:
        for item in walk_files(toolbox.root, limit=8000):
            toolbox.budget.check_time()
            if item.suffix not in {'.cpp', '.cc', '.cxx'}:
                continue
            size = item.stat().st_size
            if coverage['files_read'] >= MAX_FILES or coverage['bytes_read'] + size > MAX_SOURCE_BYTES:
                coverage['truncated'] = True
                break
            if size > MAX_FILE_BYTES:
                coverage['truncated'] = True
                continue
            path = item.relative_to(toolbox.root).as_posix()
            try:
                text = toolbox.read(path)
            except (OSError, ValueError, UnicodeError):
                coverage['truncated'] = True
                continue
            coverage['files_read'] += 1
            coverage['bytes_read'] += len(text.encode())
            includes, closed = _direct_includes(text, path)
            for row in includes:
                if row['header'] in references and len(references[row['header']]) < 16:
                    references[row['header']].append(dict(row, closed_preprocessor=closed,
                        literal_target_member=bool(target and path in target['sources'])))
    except SourceCapabilityError:
        coverage['truncated'] = True
    for row in definitions:
        toolbox.budget.check_time()
        refs = references[row['path']]
        supported = [ref for ref in refs if ref['closed_preprocessor'] and ref['literal_target_member']]
        proven = (not coverage['truncated'] and _closed_header_preprocessor(headers[row['path']])
                  and len({ref['path'] for ref in supported}) >= 2)
        evidence = {'id': _digest([row['path'], row['line'], row['key']]),
                    'type': 'explicit_instantiation_definition_in_header', 'path': row['path'],
                    'line': row['line'], 'end_line': row['end_line'],
                    'declaration': row['declaration'][:360], 'direct_includers': refs[:8],
                    'direct_includers_omitted': max(0, len(refs) - 8),
                    'message': 'New explicit-instantiation definition is in a header. Establish a single compiled source owner; an extern-template declaration is different. Do not create forced instantiations solely from incidental missing exports.'}
        if proven:
            evidence.update(type='duplicate_explicit_instantiation_definition',
                            cmake_path='CMakeLists.txt', cmake_line=target['line'], target=target['name'],
                            message='The same new explicit-instantiation definition is directly included by at least two distinct compiled sources of one literal target; assign its definition to one source file.')
            report['issues'].append(evidence)
        else:
            report['review_hints'].append(evidence)
            report['unknown'].append({'id': evidence['id'], 'path': row['path'], 'line': row['line'],
                                      'reason': 'target_or_preprocessor_ownership_not_fully_resolved',
                                      'cmake': coverage['cmake']})
    report['status'] = 'fail' if report['issues'] else 'unknown'
    return report


def compact_symbol_candidate_ownership(report, max_chars=3000):
    """Retain complete issue records and explicit omission counts, never slice JSON."""
    result = {key: report[key] for key in ('scope', 'status', 'target_build', 'coverage')}
    buckets = ('issues', 'review_hints', 'unknown')
    result.update({key: [] for key in buckets})
    result['omitted'] = {key: len(report.get(key, [])) for key in buckets}
    result['truncated'] = False
    for key in buckets:
        for item in report.get(key, []):
            short = dict(item)
            refs = short.get('direct_includers', [])
            if refs:
                short['direct_includers'] = refs[:2]
                short['direct_includers_omitted'] = short.get('direct_includers_omitted', 0) + max(0, len(refs) - 2)
            result[key].append(short)
            result['omitted'][key] -= 1
            if len(json.dumps(result, ensure_ascii=False)) > max_chars:
                result[key].pop()
                result['omitted'][key] += 1
                break
    result['truncated'] = any(result['omitted'].values()) or any(item.get('direct_includers_omitted', 0) for key in buckets for item in result[key])
    return result
