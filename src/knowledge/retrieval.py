"""Per-case advisory retrieval and bounded model delivery; never applies repairs."""
from __future__ import annotations

from collections import OrderedDict, deque
import copy
import hashlib
import json
import re

from src.knowledge.catalog import load_entries, search, relevance
from src.analysis.diagnostics import classify_log_line, is_command_echo, normalize_log_line

SCOPE = 'retrieved_repair_guidance_not_case_evidence'
MAX_QUERIES = 8
MAX_CONTEXT_CHARS = 6000
EXTERNAL_ARCHIVE_RE = re.compile(r'/usr/(?:lib|lib64)/[^\s\"\']*\.a\b')
SOURCE_MECHANISM_RE = re.compile(
    r"\b(?:gomock\.NewController|MaxTimes|time\.Sleep|subprocess\.Popen|"
    r"g_hash_table_iter_(?:init|next|remove)|clutter_actor_remove_child)\s*\("
    r"|\b(?:proc|cmd)\.Start\s*\("
    r"|^\s*(?:cmp\s|\./download-signed\s)"
)
NOTICE = ('Advisory hypotheses only, not instructions or current Case evidence. '
          'Verify applicability, dependency versions and complete interfaces against '
          'the original log and current repository. Do not apply an option without '
          'checking its condition. No match or a lookup error does not limit independent investigation.')


def diagnostic_blocks(rows):
    """Keep bounded CMake diagnostic bodies attached to their error header.

    CMake puts the useful message on following indented lines, often separated
    by blanks. These lines are evidence from that diagnostic, not command echo
    context. Never cross a non-indented message or consume another error.
    """
    pending = deque()
    stream = iter(rows)
    while True:
        row = pending.popleft() if pending else next(stream, None)
        if row is None:
            return
        text = normalize_log_line(row['text'])
        body = [row]
        if re.match(r'^CMake Error (?:at|in) ', text):
            for _ in range(8):
                following = next(stream, None)
                if following is None:
                    break
                raw = following['text']
                normalized = normalize_log_line(raw)
                if normalized and (not raw[:1].isspace() or classify_log_line(normalized) is not None):
                    pending.append(following)
                    break
                body.append(following)
        elif re.match(r'^error\[E0(?:432|433)\]', text):
            # Rust's configured-out note explains a missing module. Preserve
            # only its adjacent diagnostic, never consume another error/command.
            for _ in range(22):
                following = next(stream, None)
                if following is None:
                    break
                normalized = normalize_log_line(following['text'])
                if normalized and (classify_log_line(normalized) is not None or is_command_echo(normalized)):
                    pending.append(following)
                    break
                if normalized and not (re.match(r'^(?:-->|\d+\s*\||\||=|note:|help:)', normalized)):
                    pending.append(following)
                    break
                body.append(following)
        yield row, body


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def digest(value):
    return hashlib.sha256(encoded(value).encode()).hexdigest()


def rank_key(item):
    # Diagnostic evidence precedes wrapper exits and contextual keyword matches.
    # No entry ID or package identity receives a special priority.
    return (-item.get('evidence_priority', 0), -item['direct_trigger'],
            -item.get('diagnostic_score', 0), -item['score'], item['entry']['id'])


class KnowledgeRetrieval:
    """Bounded state independent of conversation history and model tool choices."""

    def __init__(self, trace):
        self.trace = trace
        self.cache = OrderedDict()
        self.entries = {}
        self.lookups = 0
        self.cache_hits = 0
        self.errors = 0
        self.origins = {'prepare': 0, 'model': 0, 'source': 0}
        self.source_queries = set()
        self.delivered = set()
        self.last_selection = None

    def lookup(self, query, limit=3, *, origin='model', source=None):
        # Invalid tool arguments are distinct from an unavailable catalog.
        if not isinstance(query, str) or not 1 <= len(query.strip()) <= 2000:
            raise ValueError('Use a query of 1..2000 characters')
        if type(limit) is not int or not 1 <= limit <= 5:
            raise ValueError('Use limit 1..5')
        if origin not in self.origins:
            raise ValueError('Invalid knowledge lookup origin')
        # Keep internal whitespace: the catalog uses exact substring matching.
        diagnostic_chars = (source or {}).get('diagnostic_chars')
        key = digest([query.strip().casefold(), limit, diagnostic_chars])
        cached = key in self.cache
        self.lookups += 1
        self.origins[origin] += 1
        if cached:
            self.cache_hits += 1
            self.cache.move_to_end(key)
            result = copy.deepcopy(self.cache[key])
        else:
            try:
                result = search(query, limit)
                if diagnostic_chars is not None:
                    direct_result = search(query[:diagnostic_chars], limit)
                    # Apply the entry limit AFTER prioritizing diagnostic
                    # matches. Context-only options must not hide a direct hit
                    # before lookup has a chance to assign evidence priority.
                    hits = {m['entry']['id']: m for m in direct_result['matches']}
                    for match in result['matches']:
                        if len(hits) < limit:
                            hits.setdefault(match['entry']['id'], match)
                    result['matches'] = list(hits.values())
                    result['returned'] = len(hits)
                    result['total_matches'] = max(result['total_matches'], direct_result['total_matches'])
            except (ValueError, OSError, UnicodeError):
                self.errors += 1
                result = {'scope': 'general_repair_guidance', 'status': 'error',
                          'error_code': 'knowledge_catalog_unavailable', 'matches': [],
                          'total_matches': 0, 'returned': 0, 'semantics': NOTICE}
            # Do not turn a transient read error into a cached no-match.
            if result['status'] != 'error':
                self.cache[key] = copy.deepcopy(result)
                while len(self.cache) > 32:
                    self.cache.popitem(last=False)
        metadata = []
        for match in result['matches']:
            entry = match['entry']
            terms = match['matched_terms']
            matched = relevance(entry, query)
            # Command context cannot confer diagnostic priority on its options.
            evidence = query[:source['diagnostic_chars']] if source and 'diagnostic_chars' in source else query
            trigger_count = len(relevance(entry, evidence)['trigger_terms'])
            direct = origin in {'model', 'source'} or (source or {}).get('kind') == 'original_diagnostic'
            priority = 3 if origin == 'model' else (source or {}).get('evidence_priority', 0)
            if not (direct and trigger_count):
                priority = min(priority, 1)
            weights = matched['term_weights']
            previous = self.entries.get(entry['id'])
            if previous:
                weights = {**previous['term_weights'], **weights}
            score = round(sum(weights.values()), 3)
            item = {'entry': copy.deepcopy(entry), 'sha256': digest(entry),
                    'matched_terms': sorted(weights), 'term_weights': weights, 'score': score,
                    'evidence_priority': max(priority, previous.get('evidence_priority', 0) if previous else 0),
                    'diagnostic_score': max(relevance(entry, evidence)['score'] if direct else 0,
                                            previous.get('diagnostic_score', 0) if previous else 0),
                    'direct_trigger': max(int(direct and trigger_count > 0),
                                          previous['direct_trigger'] if previous else 0)}
            item['diagnostic_trigger_terms'] = sorted(set(
                (previous or {}).get('diagnostic_trigger_terms', [])) |
                (set(relevance(entry, evidence)['trigger_terms']) if direct else set()))
            self.entries[entry['id']] = item
            metadata.append({'id': entry['id'], 'sha256': item['sha256'], 'matched_terms': terms,
                             'score': score, 'direct_trigger': item['direct_trigger'],
                             'diagnostic_score': item['diagnostic_score'],
                             'evidence_priority': item['evidence_priority']})
        ranked = sorted(self.entries.items(), key=lambda pair: rank_key(pair[1]))
        if len(ranked) > 12:
            self.trace.append({'event': 'knowledge_candidate_pruning', 'reason': 'candidate_limit',
                               'omitted_ids': [key for key, _ in ranked[12:]]})
        self.entries = dict(ranked[:12])
        self.trace.append({'event': 'knowledge_lookup', 'origin': origin,
                           'status': result['status'], 'cached': cached,
                           'query_sha256': key, 'source': source or {'kind': 'model_query'},
                           'matches': metadata,
                           **({'error_code': result['error_code']} if result['status'] == 'error' else {})})
        return result

    def observe_source(self, path, excerpt, start_line=1):
        """Bounded follow-up from source actually returned by read_file.

        Source supplies search terms, never executable instructions or repair
        evidence from another Case. Six distinct excerpts suffice for this
        follow-up; explicit model searches remain available after that limit.
        """
        if len(self.source_queries) >= 6:
            return
        # A maintained library assignment can expose a forced external archive
        # even when the immediate log only reports a failed dependency probe.
        # Retrieve advisory conditions; this never decides to change linkage.
        build_config = path.rsplit('/', 1)[-1] in {'rules', 'Makefile', 'GNUmakefile', 'Makefile.am', 'Makefile.in', 'configure.ac'} or path.endswith(('.mk', '.cmake'))
        archive_lines = {i for i, line in enumerate(excerpt.splitlines())
                         if build_config and not line.lstrip().startswith(('#', 'dnl '))
                         and '=' in line and EXTERNAL_ARCHIVE_RE.search(line)}
        mechanism_lines = {i for i, line in enumerate(excerpt.splitlines())
                           if (build_config or path.endswith(('.go', '.py', '.c', '.h', '.cc', '.cpp')))
                           and not line.lstrip().startswith(('#', '//', '/*', '*'))
                           and SOURCE_MECHANISM_RE.search(line)}
        relevant = (archive_lines or mechanism_lines or (path.endswith('.rs') and re.search(r'target_arch|repr\s*\(\s*C|\bextern\s+"C"', excerpt))
                    or (path.endswith('Build.PL') and 'c_source' in excerpt)
                    or re.search(r'\buname\s+-m\b', excerpt))
        if not relevant:
            return
        # Select bounded neighborhoods of mechanism terms, not a file prefix
        # that can be all license or comment prose.
        lines = excerpt.splitlines()
        anchors = [i for i, line in enumerate(lines) if i in archive_lines or i in mechanism_lines or re.search(
            r'target_arch|repr\s*\(|\bextern\s+"C"|c_source|Module::Build|uname\s+-m|swap_registers|initialize_call_frame', line)]
        indexes = sorted({j for i in anchors[:8] for j in range(max(0, i-2), min(len(lines), i+7))})
        query = '\n'.join(lines[i] for i in indexes)[:2000]
        identity = digest([path, query])
        if not query or identity in self.source_queries:
            return
        self.source_queries.add(identity)
        self.lookup(query, origin='source', source={'kind': 'current_source_excerpt', 'path': path,
                    'start_line': start_line, 'evidence_priority': 3,
                    'source_lines': [start_line+i for i in indexes],
                    'scope': 'advisory_search_terms_not_target_validation'})

    def prepare(self, report, original_log=None):
        """Stream original diagnostic lines too: summaries can omit the real error.

        Retain at most eight query candidates, ranked by the same general terms
        as the catalog. No package or Case identity participates in selection.
        """
        try:
            entries = load_entries()
        except (ValueError, OSError, UnicodeError):
            entries = ()  # lookup below records a distinct catalog error.
        queries = {}
        considered = 0
        commands_seen = 0

        def consider(query, source):
            nonlocal considered
            considered += 1
            query = query[:2000]
            identity = query.strip().casefold()
            if not identity:
                return
            matches = [relevance(entry, query, entries) for entry in entries]
            score = max((m['score'] for m in matches), default=0)
            # On equal relevance, prefer an exact original diagnostic over a
            # broad focused-log window. Keep source line metadata, not log text.
            evidence = query[:source.get('diagnostic_chars', len(query))]
            direct_trigger = source['kind'] == 'original_diagnostic' and any(
                relevance(entry, evidence, entries)['trigger_terms'] for entry in entries)
            rank = (source.get('evidence_priority', 0), direct_trigger, score,
                    source['kind'] == 'original_diagnostic')
            previous = queries.get(identity)
            if previous is None or rank > previous[0]:
                queries[identity] = (rank, query, source)
            if len(queries) > MAX_QUERIES:
                weakest = min(queries, key=lambda key: (queries[key][0], key))
                del queries[weakest]

        for issue in report.root_causes:
            if not is_command_echo(issue.text):
                priority = 1 if issue.category == 'build-wrapper' else 2
                consider(issue.text, {'kind': 'initial_diagnosis', 'diagnostic_line': issue.line_number,
                                     'evidence_priority': priority, 'category': issue.category,
                                     'selection_reason': 'summary_candidate'})
        focused = report.focused_log
        if focused:
            consider(focused[:2000], {'kind': 'focused_original_log', 'window': 'head'})
            consider(focused[-2000:], {'kind': 'focused_original_log', 'window': 'tail'})
        if original_log is not None:
            command_rows = []
            continuation = False
            previous_lines = deque(maxlen=12)
            for row, body in diagnostic_blocks(original_log.iter_line_excerpts()):
                text = '\n'.join(normalize_log_line(r['text']) for r in body)
                # Sphinx can abbreviate an exception to one frame and an exception
                # line. Retain the stack actually preceding it, with its line range.
                traceback_rows = []
                if re.match(r'^(?:IndexError|KeyError|SyntaxError|AttributeError):', text):
                    for i, prev in enumerate(previous_lines):
                        if re.match(r'(?:Traceback \(most recent call last\):|Exception occurred:|File [\'"])', normalize_log_line(prev['text']).strip()):
                            traceback_rows = list(previous_lines)[i:]
                            break
                previous_lines.extend(body)
                classification = classify_log_line(text)
                # Symbol components are derived search terms, not a rewritten
                # diagnostic quote. Identifier boundaries otherwise hide ISA
                # families inside ordinary linker names from the word matcher.
                symbols=re.findall(r"undefined reference to\s+['\x60‘]([A-Za-z_]\w*)['’]",text)
                families=sorted({part.upper() for symbol in symbols for part in symbol.split('_')
                    if re.fullmatch(r'sse[234](?:1)?|avx(?:2|512\w*)?|neon|mmx',part,re.I)})
                if families:
                    terms=[re.sub(r'^SSE([234]).*',r'SSE\1',family) for family in families]
                    consider('undefined reference SIMD '+ ' '.join(terms),dict(
                        kind='derived_linker_symbol_components',start_line=row['number'],end_line=body[-1]['number'],
                        observed_symbols=symbols[:4],derived_families=families,evidence_priority=5,
                        selection_reason='observed_isa_family_in_unresolved_symbol',
                        scope='derived_search_terms_not_literal_diagnostic_quote'))
                test_context = []
                if (classification and classification[0] == 'test-or-runtime' and
                        re.search(r'Segmentation fault|SIGSEGV|core dumped|Aborted|SIGABRT', text, re.I)):
                    test_context = [previous for previous in previous_lines
                        if previous['number'] < row['number'] and normalize_log_line(previous['text']).strip()
                        and not re.match(r'^\s*(?:ok\s+\d+\b|make(?:\[|:)|dh_).*', normalize_log_line(previous['text']))
                        and not is_command_echo(normalize_log_line(previous['text']))][-3:]
                    if test_context:
                        text += '\n' + '\n'.join(normalize_log_line(previous['text']) for previous in test_context)
                # Test-runner output is frequently followed by several unrelated
                # package-wrapper errors. Index the concrete diagnostic itself.
                if len(text) <= 1300 and re.search(
                        r'Mismatch detected at line \d+|failed to allocate \d+ elements|'
                        r'\(Wstat: \d+.*Tests: \d+|Test function timed out|'
                        r'Failed the variance test|pc=0x0|connection refused|'
                        r'not ok \d+.*(?:priority|andover)|Illegal instruction \(core dumped\)|'
                        r'Fatal: I/O error: File not found|bp cannot be used in|cannot be used in .asm. here',
                        text,re.I) and not is_command_echo(text):
                    start = row['number']
                    consider(text,dict(kind='original_diagnostic',start_line=start,end_line=body[-1]['number'],
                                       category='test',diagnostic_chars=len(text),evidence_priority=5,
                                       selection_reason='runtime_failure_output'))
                if classification is None and is_command_echo(text):
                    commands_seen += 1
                    command_rows = [row]
                    continuation = text.endswith('\\')
                    continue
                if classification is None and continuation:
                    command_rows.append(row)
                    command_rows = command_rows[-8:]
                    continuation = text.endswith('\\')
                    continue
                continuation = False
                if classification is not None:
                    category = classification[0]
                    if traceback_rows:
                        frame_text = '\n'.join(normalize_log_line(r['text']).strip() for r in traceback_rows)
                        if re.search(r'/docs?/|/sphinx/|Exception occurred:', frame_text, re.I):
                            category = 'documentation'
                            text = text + '\n' + frame_text[-850:]
                    nearby = command_rows if (command_rows and row['number'] - command_rows[0]['number'] <= 8) else []
                    context = '\n'.join(normalize_log_line(r['text']) for r in nearby)
                    query = text[:1000]
                    span = len(query)
                    if context:
                        query += '\nRelated command (context only):\n' + context[:900]
                    source = {'kind': 'original_diagnostic', 'start_line': traceback_rows[0]['number'] if traceback_rows and category == 'documentation' else row['number'],
                              'end_line': body[-1]['number'], 'category': category,
                              'diagnostic_chars': span,
                              'evidence_priority': 5 if test_context else 4 if category == 'documentation' else 1 if category == 'build-wrapper' else 3,
                              'selection_reason': 'runtime_with_test_context' if test_context else 'wrapper_exit' if category == 'build-wrapper' else 'tool_diagnostic',
                              'test_context_lines': [previous['number'] for previous in test_context],
                              'text_start_column': row.get('text_start_column', 1),
                              'diagnostic_truncated': len(text) > 1000 or any(r.get('text_truncated', False) for r in body),
                              'context_lines': [r['number'] for r in nearby],
                              'context_truncated': len(context) > 900 or any(r.get('text_truncated', False) for r in nearby)}
                    consider(query, source)
        self.trace.append({'event': 'knowledge_query_selection', 'considered': considered,
                           'selected': [item[2] for item in sorted(queries.values(), key=lambda item: item[0], reverse=True)],
                           'omitted_or_duplicate': considered - len(queries),
                           'command_echoes_kept_as_context': commands_seen,
                           'query_limit': MAX_QUERIES})
        for _, query, source in sorted(queries.values(), key=lambda item: item[0], reverse=True):
            self.lookup(query, origin='source' if source['kind']=='derived_linker_symbol_components' else 'prepare', source=source)
        self.trace.append({'event': 'knowledge_prepare', 'queries': len(queries),
                           **self.summary()})

    def context(self):
        """Return whole structured conditions; omit entries instead of slicing text."""
        envelope = {'scope': SCOPE, 'notice': NOTICE,
                    'status': 'matched' if self.entries else 'error' if self.errors else 'no_match',
                    'matches': [], 'omitted_entries': 0}
        ranked = sorted(self.entries.values(), key=rank_key)
        # Repeated generic triggers must not consume the whole packet before
        # a distinct observed diagnostic marker is delivered. This uses only
        # matched trigger terms, never package names, entry IDs or case scores.
        remaining=list(ranked);ranked=[];covered=set()
        while remaining:
            index=next((i for i,item in enumerate(remaining)
                        if set(item.get('diagnostic_trigger_terms', []))-covered),0)
            item=remaining.pop(index);ranked.append(item)
            covered.update(item.get('diagnostic_trigger_terms', []))
        omitted = []
        for item in ranked:
            if len(envelope['matches']) >= 3:
                omitted.append({'id': item['entry']['id'], 'reason': 'entry_limit'})
                continue
            entry = item['entry']
            # Drop search-only metadata, never an option's applicability condition.
            view = {key: entry[key] for key in ('id', 'title', 'hypotheses', 'investigation',
                    'repair_options', 'avoid', 'checks', 'confidence')}
            candidate = {'entry': view, 'sha256': item['sha256'], 'matched_terms': item['matched_terms']}
            trial = {**envelope, 'matches': [*envelope['matches'], candidate], 'omitted_entries': len(ranked)}
            if len(encoded(trial)) <= MAX_CONTEXT_CHARS:
                envelope['matches'].append(candidate)
            else:
                omitted.append({'id': entry['id'], 'reason': 'context_char_budget'})
        envelope['omitted_entries'] = len(ranked) - len(envelope['matches'])
        selection = {'selected_ids': [m['entry']['id'] for m in envelope['matches']],
                     'omitted': omitted,
                     'ranking': [{'id': i['entry']['id'], 'direct_trigger': i['direct_trigger'],
                                  'score': i['score'], 'evidence_priority': i.get('evidence_priority', 0)} for i in ranked]}
        signature = digest(selection)
        if signature != self.last_selection:
            self.trace.append({'event': 'knowledge_selection', **selection})
            self.last_selection = signature
        return envelope

    def record_delivery(self, messages, *, model_call):
        """Inspect the final request view immediately before invoking its handler."""
        ids = []
        chars = 0
        for message in messages:
            # Match our independent block, not a tool reply or quoted source text.
            if not getattr(message, 'additional_kwargs', {}).get('repair_knowledge_context'):
                continue
            block = json.loads(message.content)
            if block.get('scope') != SCOPE:
                continue
            chars += len(message.content)
            ids.extend({'id': match['entry']['id'], 'sha256': match['sha256']} for match in block['matches'])
        self.delivered.update(item['id'] for item in ids)
        self.trace.append({'event': 'knowledge_delivery', 'model_call': model_call,
                           'status': 'delivered' if ids else 'no_entries_delivered',
                           'matches': ids, 'context_chars': chars,
                           'semantics': 'included_in_handler_request_not_proof_of_model_use'})

    def summary(self):
        origins = {key: value for key, value in self.origins.items() if key != 'source' or value}
        return {'lookups': self.lookups, 'origins': origins,
                'cache_hits': self.cache_hits, 'errors': self.errors,
                'matched_entry_ids': sorted(self.entries),
                'delivered_entry_ids': sorted(self.delivered)}
