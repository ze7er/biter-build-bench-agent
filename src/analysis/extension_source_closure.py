"""Finite AST/file checks for a newly removed archive's source replacement.

No Python execution. A hard counterexample needs a used original archive,
removed literal library, a new empty source glob and no materialization edit.
Optional globs, existing generators and unsupported expressions remain unknown.
"""
import ast
from pathlib import PurePosixPath
import re


def _call_name(node):
    if isinstance(node, ast.Name):return node.id
    if isinstance(node, ast.Attribute):return _call_name(node.value) + '.' + node.attr
    return ''


def _view(text):
    tree = ast.parse(text)
    extensions = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and _call_name(node.func).split('.')[-1] == 'Extension']
    if len(extensions) != 1:return None
    keywords = {x.arg: x.value for x in extensions[0].keywords}
    if any(not isinstance(keywords.get(key), ast.Name) for key in ('sources', 'libraries')):return None
    src, libs = keywords['sources'].id, keywords['libraries'].id
    patterns = {}; libraries = set(); assignments = 0
    generator = any(x.arg == 'cmdclass' for node in ast.walk(tree) if isinstance(node, ast.Call) for x in node.keywords)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target, value = node.targets[0].id, node.value
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            target, value = node.target.id, node.value
        else:
            target, value = None, None
        if target == libs:
            if not isinstance(value, (ast.List, ast.Tuple)) or any(not isinstance(x, ast.Constant) or not isinstance(x.value, str) for x in value.elts):return None
            libraries.update(x.value for x in value.elts)
            assignments += 1
        if target == src:
            for call in ast.walk(value):
                if (isinstance(call, ast.Call) and _call_name(call.func) in {'glob.glob', 'glob'}
                        and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)):
                    patterns[call.args[0].value] = call.lineno
        if not isinstance(node, ast.Call):continue
        name = _call_name(node.func)
        if name == libs + '.append' and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            libraries.add(node.args[0].value)
        if (name not in {'sys.stderr.write', 'sys.stdout.write'} and re.search(r'cythonize|extract|generate|(?:^|\.)(?:write\w*|copy\w*|mkdir|makedirs|exec|eval)$', name, re.I)
                or name == 'open' and any(isinstance(x, ast.Constant) and isinstance(x.value, str) and re.search('[wax+]', x.value) for x in node.args[1:])):generator = True
        if name.startswith('subprocess.') or name == 'os.system':
            words = node.args[0].elts if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) else []
            words = [x.value for x in words] if words and all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in words) else []
            # A literal flag/config query does not generate implementation files.
            query = bool(words and (words[0].endswith('-config') or words[0] == 'pkg-config')
                         and all(x in {'--libs', '--cflags', '--version', '--ldflags', '--includedir'} for x in words[1:]))
            generator = generator or not query
    return dict(patterns=patterns, libraries=libraries, generator=generator,
                extra_objects=bool({'extra_objects', 'extra_link_args'} & keywords.keys())) if assignments == 1 else None


def inspect(toolbox, log, sources):
    result = dict(issues=[], facts=[], unknown=[], next_steps=[])
    path = 'setup.py'
    if path not in toolbox.before or toolbox.before[path] is None or path not in sources:return result
    try:
        before = _view(toolbox.before[path].decode('utf-8'))
        after = _view(sources[path])
    except (SyntaxError, UnicodeError):return result
    if before is None or after is None:return result
    removed = before['libraries'] - after['libraries']
    used = [name for name in sorted(removed) if any('relocation' in line.lower()
            and re.search(r'\blib' + re.escape(name) + r'\.a\(', line) for line in log.splitlines())]
    if not used:return result
    other_changes = [p for p in toolbox.modified_paths() if p != path and not p.startswith('debian/patches/')
                     and (p.endswith(('.c', '.cc', '.cpp', '.h', '.py', '.sh', '.mk', '.am', '.in')) or p.endswith('/rules'))]
    recipes = '\n'.join(line for p, text in sources.items() if p != path for line in text.splitlines()
                        if not line.lstrip().startswith('#'))
    backend_unknown = False
    try:
        config = toolbox.path('pyproject.toml')
        if config.is_file():
            text = toolbox.read('pyproject.toml')
            declared = re.findall(r'^\s*build-backend\s*=\s*[\'\"]([^\'\"]+)[\'\"]\s*(?:#.*)?$', text, re.M)
            backend_unknown = bool('build-backend' in text and (len(declared) != 1 or declared[0] not in {'setuptools.build_meta', 'setuptools.build_meta:__legacy__'}))
    except (OSError, ValueError, UnicodeError):backend_unknown = True
    materializer = (after['generator'] or after['extra_objects'] or backend_unknown or bool(other_changes)
                    or bool(after['libraries'] - before['libraries'])
                    or bool(re.search(r'\b(?:cp|tar|unzip|rsync|curl|wget|cython|generate\w*)\b', recipes)))
    for pattern in sorted(after['patterns'].keys() - before['patterns'].keys())[:8]:
        parts = PurePosixPath(pattern).parts
        if (not parts or PurePosixPath(pattern).is_absolute() or '..' in parts or '\\' in pattern
                or '**' in pattern or len(pattern) > 200):continue
        try:
            prefix = pattern.split('*', 1)[0].rsplit('/', 1)[0] if '/' in pattern else ''
            if prefix:toolbox.path(prefix)
            matches = []
            for candidate in toolbox.root.glob(pattern):
                toolbox.budget.check_time()
                if candidate.is_file() and not candidate.is_symlink():matches.append(candidate.relative_to(toolbox.root).as_posix())
                if len(matches) >= 200:break
        except (OSError, ValueError):continue
        fact = dict(kind='replacement_extension_source_selection', path=path, line=after['patterns'][pattern],
                    pattern=pattern, current_matching_files=matches[:8], matching_count_at_least=len(matches),
                    removed_used_archive_libraries=used, possible_materialization_or_other_provider_change=materializer)
        result['facts'].append(fact)
        if not matches and not materializer:
            result['issues'].append(dict(code='new_extension_sources_missing', type='new_extension_sources_missing',
                path=path, line=after['patterns'][pattern], pattern=pattern,
                reason='The used original archive was removed, but its new source glob is empty and no source/materialization/provider change supplies its definitions. Inspecting external source did not import it into this worktree.'))
            result['next_steps'].append('Actually import the verified implementation/header/license files or wire a complete source-backed pre-build materializer; then verify the new source selection and required symbol provider. Do not defer source delivery to a later unspecified build step.')
        elif not matches:
            result['unknown'].append(dict(path=path, pattern=pattern, reason='Possible materialization/provider change needs source review; empty glob alone is not a failure proof.'))
    return result
