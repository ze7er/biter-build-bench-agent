"""Find a newly introduced literal feature flag with no route out of its variable.

This deliberately checks a narrow source relationship, not shell execution or
arbitrary Make evaluation. Indirect/unknown consumers and AC_DEFINE stay unknown.
"""
from pathlib import PurePosixPath
import re

from src.domains.portability.investigation import source_views

ASSIGNMENT = re.compile(r'(?m)^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*(["\'])([^\n]*?)\2[ \t]*$')
DEFINE = re.compile(r'(?:^|\s)-D([A-Za-z_]\w*)(?=\s|=|$)')


def review_autotools_flag_wiring(changes, read, exists, check_time=lambda: None):
    issues, checked = [], []
    sources = [source_views(change.after)[1] for change in changes
               if PurePosixPath(change.path).suffix in {'.c', '.h', '.cc', '.cpp', '.hpp'}]
    for change in changes:
        if PurePosixPath(change.path).name not in {'configure.ac', 'configure.in'}:
            continue
        check_time()
        template = (PurePosixPath(change.path).parent / 'Makefile.in').as_posix()
        if not exists(template):
            continue
        config = '\n'.join(line.split('dnl', 1)[0].split('#', 1)[0] for line in change.after.splitlines())
        make = '\n'.join(line.split('#', 1)[0] for line in read(template).splitlines())
        if len(config) + len(make) > 256_000:
            continue
        checked.append(change.path)
        old_macros = {m[1] for assignment in ASSIGNMENT.finditer(change.before or '')
                      for m in DEFINE.finditer(assignment[3])}
        for assignment in ASSIGNMENT.finditer(config):
            variable, value = assignment[1], assignment[3]
            if '$' in value or '@' in value or re.search(r'@' + re.escape(variable) + r'@', make):
                continue
            # A reference outside assignments/AC_SUBST may forward the value to
            # another variable or command. Do not report a proven disconnection.
            rest = re.sub(r'(?m)^[ \t]*' + re.escape(variable) + r'[ \t]*=.*$', '', config)
            rest = re.sub(r'\bAC_SUBST\(\s*\[?' + re.escape(variable) + r'\]?\s*\)', '', rest)
            if re.search(r'\b' + re.escape(variable) + r'\b', rest):
                continue
            for macro in sorted({m[1] for m in DEFINE.finditer(value)} - old_macros):
                check_time()
                if (re.search(r'\bAC_DEFINE(?:_UNQUOTED)?\(\s*\[?' + re.escape(macro) + r'\b', config)
                        or re.search(r'(?:^|\s)-D' + re.escape(macro) + r'(?=\s|=|$)', make)):
                    continue
                guarded = any(re.search(r'(?m)^\s*#\s*(?:if|ifdef|ifndef|elif)\b[^\n]*\b' + re.escape(macro) + r'\b', text)
                              for text in sources)
                if guarded:
                    issues.append({'type': 'autotools-feature-flag-disconnected', 'path': change.path,
                        'line': config.count('\n', 0, assignment.start()) + 1, 'symbol': macro,
                        'variable': variable, 'template': template,
                        'hint': 'The new source guard uses this literal -D flag, but its shell variable has no consumer outside assignments/AC_SUBST, and its @variable@ slot is absent from the active Make template. Connect the intended compile flags and object selection; commented placeholders do not transmit flags.'})
    return {'scope': 'bounded_autotools_feature_flag_wiring', 'checked': checked,
            'status': 'source_error' if issues else 'observed', 'issues': issues[:24],
            'target_build': 'not_run', 'configuration_execution': 'not_run'}
