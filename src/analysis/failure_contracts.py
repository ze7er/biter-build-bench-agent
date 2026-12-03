"""Small current-log/source contracts; no package execution or historical input."""
from __future__ import annotations
import hashlib
import json
import re
from types import SimpleNamespace
from src.analysis.original_log import OriginalLog

MAX_LOG_CHARS = 8 * 1024 * 1024
MAX_LINE_CHARS = 65536
MAX_SOURCE_CHARS = 256 * 1024


def original_lines(toolbox):
    source = toolbox.original_log or OriginalLog.from_text(toolbox.log, toolbox.budget.check_time)
    cached = getattr(toolbox, '_contract_original_log', None)
    if cached and cached['version'] == source.version:
        return cached
    rows = []; count = 0; incomplete = False
    with source._open() as stream:
        while count < MAX_LOG_CHARS and len(rows) < 50000:
            toolbox.budget.check_time()
            line = stream.readline(MAX_LINE_CHARS + 1)
            if not line:
                break
            if len(line) > MAX_LINE_CHARS:
                # Do not join a chopped command to another physical line.
                incomplete = True
                count += len(line)
                while line and not line.endswith('\n'):
                    toolbox.budget.check_time()
                    line = stream.readline(MAX_LINE_CHARS)
                    count += len(line)
                    if count >= MAX_LOG_CHARS:
                        break
                rows.append('')
                continue
            count += len(line)
            if count > MAX_LOG_CHARS:
                incomplete = True; break
            rows.append(line.rstrip('\r\n'))
        else:
            incomplete = True
    text = '\n'.join(rows)
    cached = {'version': source.version, 'lines': rows, 'text': text, 'incomplete': incomplete,
              'symbol_failure': bool(re.search(r'dpkg-gensymbols|#MISSING:', text, re.I))}
    toolbox._contract_original_log = cached
    return cached


def has_symbol_failure(toolbox):
    cached = original_lines(toolbox)
    return cached['symbol_failure']


def inspect(toolbox):
    from src.analysis.setup_cleanup_review import inspect_setup_clean
    from src.analysis.python_build_contracts import inspect_python_build_contracts
    from src.analysis.link_format_contracts import analyze_link_format_contracts, suggested_source_paths
    from src.analysis.linker_failure_evidence import inspect as linker_evidence, source_paths as linker_paths, knowledge_queries
    from src.analysis.extension_source_closure import inspect as extension_closure
    from src.analysis.haskell_dependency_options import inspect as haskell_options
    from src.analysis.dependency_files import rejected_artifact_evidence
    from src.analysis.make_recipe_inputs import inspect as recipe_inputs
    from src.analysis.generated_c_contracts import inspect as generated_c
    from src.analysis.maintainer_flag_contracts import inspect as maintainer_flags
    from src.analysis.recipe_default_contracts import inspect as recipe_defaults
    from src.analysis.autoconf_substitution_closure import inspect as substitution_closure
    from src.analysis.linker_environment_evidence import inspect as linker_environment
    from src.analysis.ifunc_probe_contracts import inspect as ifunc_probes
    from src.analysis.quilt_series_contracts import inspect as quilt_series
    from src.analysis.python_module_contracts import inspect as python_modules
    cached = original_lines(toolbox)
    rows = cached['lines']; log = cached['text']
    active = bool(re.search(r'ModuleNotFoundError|ImportError|objcopy|shared object|relocation|assertion fail|ld terminated with signal|is referenced by DSO|GCS is required', log, re.I))
    if not active:
        result={'scope': 'current_failure_contracts', 'status': 'not_applicable',
                'issues': [], 'facts': [], 'unknown': [], 'next_steps': [], 'proposals': [], 'target_build': 'not_run'}
        if 'debian/rules' in toolbox.modified_paths() and toolbox.path('debian/rules').is_file():
            rules=toolbox.read('debian/rules')
            if len(rules)<=MAX_SOURCE_CHARS:
                flags=maintainer_flags(toolbox,log,{'debian/rules':rules})
                for key in ('issues','facts','unknown','next_steps','proposals'):
                    result[key].extend(flags.get(key,[]))
                if result['issues'] or result['facts']:
                    result['status']='source_error' if result['issues'] else 'observed'
        return result
    paths = list(dict.fromkeys(['debian/rules', 'Makefile', 'makefile', 'GNUmakefile',
                               'SConstruct', 'SConscript', 'Makefile.am', 'tests/Makefile.am',
                               *(['setup.py'] if 'setup.py clean' in log else []),
                               *linker_paths(log), *suggested_source_paths(log), *toolbox.modified_paths()]))[:24]
    sources = {}; unknown = []; total = 0
    for path in paths:
        toolbox.budget.check_time()
        try:
            target = toolbox.path(path)
            if not target.is_file():
                continue
            if target.stat().st_size > MAX_SOURCE_CHARS:
                unknown.append({'path': path, 'reason': 'source_size_limit'}); continue
            content = toolbox.read(path)
            if total + len(content) > 2 * 1024 * 1024:
                unknown.append({'reason': 'source_total_limit'}); break
            total += len(content); sources[path] = content
        except (ValueError, OSError, UnicodeError) as error:
            unknown.append({'path': path, 'reason': type(error).__name__})
    modified = toolbox.modified_paths()
    unobserved_changes = sorted(set(modified) - set(sources))
    source_hashes = {p: hashlib.sha256(s.encode()).hexdigest() for p, s in sources.items()}
    key = (cached['version'], tuple(sorted(source_hashes.items())), toolbox.edit_revision,
           tuple(modified), tuple(unobserved_changes), json.dumps(unknown, sort_keys=True))
    existing = getattr(toolbox, '_failure_contract_cache', None)
    if existing and existing[0] == key:
        return existing[1]
    changes = [SimpleNamespace(path=p, before=(toolbox.before[p] or b'').decode('utf-8'), after=sources[p])
               for p in modified if p in sources]
    # The first-edit snapshot belongs to this invocation's original input.
    # It is not a prior trial, successful patch, or post-build observation.
    original_sources = {}; original_total = 0
    for path, current in sources.items():
        toolbox.budget.check_time()
        saved = toolbox.before.get(path) if path in toolbox.before else current.encode('utf-8')
        if saved is None:
            continue  # A newly created file was not present in the original input.
        if len(saved) > MAX_SOURCE_CHARS:
            unknown.append({'path': path, 'reason': 'original_source_size_limit'}); continue
        try:
            original = saved.decode('utf-8')
        except UnicodeError:
            unknown.append({'path': path, 'reason': 'original_source_decode_error'}); continue
        if original_total + len(original) > 2 * 1024 * 1024:
            unknown.append({'reason': 'original_source_total_limit'}); break
        original_total += len(original); original_sources[path] = original
    def bounded_read(path):
        if path not in sources:
            raise FileNotFoundError('outside bounded contract source set')
        return sources[path]
    reports = [ {'issues': [], 'facts': [dict(kind='original_rejected_dependency_input', **item) for item in rejected_artifact_evidence(toolbox)], 'unknown': [], 'next_steps': []},
               inspect_setup_clean(log, original_sources.get('setup.py'), sources.get('setup.py')),
               linker_environment(toolbox,log,sources),
               ifunc_probes(toolbox,log,sources),
               quilt_series(toolbox,sources),
               python_modules(toolbox,sources),
               recipe_defaults(toolbox,log,sources),
               substitution_closure(toolbox,log,sources),
               generated_c(toolbox,log,sources),
               maintainer_flags(toolbox,log,sources),
               recipe_inputs(toolbox,log,sources),
               linker_evidence(log,sources,toolbox),
               {'issues': [], 'facts': haskell_options(toolbox, log), 'unknown': [], 'next_steps': []},
               extension_closure(toolbox, log, sources),
               inspect_python_build_contracts(changes, log_lines=rows, read=bounded_read,
                                             check_time=toolbox.budget.check_time),
               analyze_link_format_contracts(log, sources, modified_paths=modified,
                                             original_source_files=original_sources,
                                             check_time=toolbox.budget.check_time)]
    result = {'scope': 'current_failure_contracts', 'status': 'no_confirmed_contradiction',
              'issues': [], 'facts': [], 'unknown': unknown, 'next_steps': [], 'proposals': [],
              'target_build': 'not_run', 'log_complete': not cached['incomplete']}
    for report in reports:
        for field in ('issues', 'facts', 'unknown', 'next_steps'):
            result[field].extend(report.get(field, []))
    if cached['incomplete']:
        result['unknown'].append({'reason': 'original_log_incomplete_no_hard_contract_verdict'})
        result['issues'] = []; result['proposals'] = []
    if unobserved_changes:
        # A narrowly scoped proof may explicitly establish that an unobserved
        # generated file is replaced by the observed regeneration step. Other
        # unobserved edits still suppress the verdict, as before.
        count_before=len(result['issues'])
        result['issues']=[issue for issue in result['issues']
                          if set(unobserved_changes).issubset(issue.get('regenerated_paths_ignored_by_proof', []))]
        result['unknown'].append({'reason': 'modified_source_outside_contract_coverage',
                                  'paths': unobserved_changes,
                                  'suppressed_issue_count':count_before-len(result['issues']),
                                  'hard_verdict_suppressed': not bool(result['issues'])})
        result['proposals'] = []
    result['issues'] = [{**issue, 'code': issue.get('code', issue.get('type', issue.get('id', 'failure_contract')))}
                        for issue in result['issues']]
    if result['issues']:
        result['status'] = 'confirmed_source_contradiction'
    elif not any(result[k] for k in ('facts', 'unknown', 'next_steps', 'proposals')):
        result['status'] = 'not_applicable'
    toolbox._failure_contract_cache = (key, result)
    toolbox.last_failure_contracts = result
    if not getattr(toolbox,'_linker_evidence_knowledge_delivered',False):
        toolbox._linker_evidence_knowledge_delivered=True
        for query in knowledge_queries(log):
            toolbox.knowledge.lookup(query,origin='source',source=dict(kind='original_linker_evidence',evidence_priority=3))
    return result


def compact(report, max_chars=5200):
    result = {key: report.get(key) for key in ('scope', 'status', 'target_build', 'log_complete')}
    result['omitted_items'] = 0
    for field in ('issues', 'proposals', 'next_steps', 'facts', 'unknown'):
        result[field] = []
        for item in report.get(field, []):
            result[field].append(item)
            if len(json.dumps(result, ensure_ascii=False)) > max_chars - 150:
                result[field].pop(); result['omitted_items'] += 1
    return result
