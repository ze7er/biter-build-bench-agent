"""Replay a literal uname/sed directory selector tied to an original cd error.

No shell execution. Unknown Make flow, shell expansion and sed syntax decline.
The original failure binds uname's value; target metadata alone is not host proof.
"""
import posixpath
import re
from src.domains.portability.architecture import normalize_architecture


def _selection(text, machine):
    if re.search(r'^\s*(?:ifeq|ifneq|ifdef|ifndef|else|endif)\b|\bmkdir\b', text, re.M):
        return None
    joined = re.sub(r'\\[ \t]*\n', ' ', text)
    pattern = (r"(?P<var>\w+)=`uname\s+-m\s*\|\s*sed\s+'(?P<script>[^'\n]+)'`\s*;"
               r'\s*\(?cd\s+(?P<prefix>[\w./+-]*)\$\$(?P=var)(?=\s|[;)])')
    matches = list(re.finditer(pattern, joined))
    if len(matches) != 1:
        return None
    match = matches[0]
    value = machine
    for part in match['script'].split(';'):
        command = re.fullmatch(r'\s*s/([\w .^$-]+)/([\w .-]*)/(g?)\s*', part)
        if not command:
            return None
        try:
            value = re.sub(command[1], command[2], value, count=0 if command[3] else 1)
        except re.error:
            return None
    selected = match['prefix'] + value
    if not re.fullmatch(r'[\w./+-]+', selected) or '..' in selected.split('/') or selected.startswith('/'):
        return None
    return selected, text.count('\n', 0, min(match.start(), len(text))) + 1


def inspect_backend_paths(root, changes, target_arch, log):
    result = dict(scope='original_failure_bound_backend_directory', items=[], issues=[], target_build='not_run')
    machine = normalize_architecture(target_arch)
    if machine not in {'aarch64', 'x86_64'}:
        return result
    for path, before, after in changes:
        if before is None or before == after or not re.fullmatch(r'(?:GNUmakefile|[Mm]akefile|Make\.[\w.-]+)', posixpath.basename(path)):
            continue
        old, new = _selection(before, machine), _selection(after, machine)
        if old is None or new is None:
            continue
        # Only the actual old failed directory supplies the native-machine fact.
        failure = re.search(r"(?:can't cd to|cannot cd to)\s+[\"']?" + re.escape(old[0]) + r"(?=[\s\"']|$)", log)
        if failure is None:
            continue
        selected = posixpath.join(posixpath.dirname(path), new[0])
        exists = (root / selected).is_dir()
        result['items'].append(dict(path=path, selected_directory=selected, exists=exists,
                                    original_diagnostic=failure[0]))
        if not exists:
            result['issues'].append(dict(path=path, line=new[1], type='selected_backend_directory_missing',
                selected_directory=selected,
                hint='The original failed cd binds this literal uname/sed selector. Its current replacement selects a directory that is absent. Substitute the actual selected spelling into the cd consumer and match the implemented backend directory exactly; an architecture alias does not rename a newly created directory.'))
    return result
