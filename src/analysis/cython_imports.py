"""Bounded Cython declaration inventory; no build scripts or package code execute.

Only imports already reported missing can become structural issues. Other
unresolved imports are investigation limits, never automatic rewrite requests.
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tokenize

from src.analysis.source_adapter import walk_files, SourceCapabilityError

MISSING = re.compile(r"['\"]([A-Za-z_]\w*(?:[./][A-Za-z_]\w*)*)\.pxd['\"]\s+not found")
IMPORT = re.compile(r'^[ \t]*(?:from\s+([.\w]+)\s+cimport\b|cimport\s+([^#\n]+))', re.M)
MAX_FILES = 512
MAX_BYTES = 4_000_000
MAX_IMPORTS = 2048


def log_evidence(rows):
    modules, callback = set(), False
    for row in rows:
        text = row['text']
        for match in MISSING.findall(text):
            if len(modules) < 64:
                modules.add(match.replace('/', '.'))
        callback |= 'Cannot assign type' in text and 'noexcept' in text
    return {'missing_modules': sorted(modules)[:64], 'callback_mismatch': callback}


def _mask(text):
    """Mask comments and strings while preserving source offsets and line numbers."""
    starts = [0]
    for line in text.splitlines(True):
        starts.append(starts[-1] + len(line))
    output = list(text)
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type not in {tokenize.STRING, tokenize.COMMENT}:
            continue
        start = starts[token.start[0] - 1] + token.start[1]
        end = starts[token.end[0] - 1] + token.end[1]
        for index in range(start, min(end, len(output))):
            if output[index] != '\n':
                output[index] = ' '
    return ''.join(output)


def _configuration(files, read, limitations):
    """Interpret only literal cythonize include_path, not C include_dirs."""
    paths, evidence, dynamic = {''}, [], False
    for path in files:
        if PurePosixPath(path).name not in {'setup.py', 'pyproject.toml', 'setup.cfg', 'rules', 'Makefile', 'meson.build', 'CMakeLists.txt'}:
            continue
        text = read(path)
        if PurePosixPath(path).name != 'setup.py':
            # External/dynamic invocation paths are deliberately not guessed.
            if re.search(r'include_path|cython[^\n]*\s-I|CYTHON.*FLAGS', text):
                dynamic = True
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            dynamic = True
            continue
        constants = {}
        aliases = {'cythonize'}
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module in {'Cython.Build', 'Cython.Build.Dependencies'}:
                aliases.update(alias.asname or alias.name for alias in node.names if alias.name == 'cythonize')
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                try:
                    constants[node.targets[0].id] = ast.literal_eval(node.value)
                except (ValueError, TypeError):
                    pass
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any('sys.path' in ast.unparse(target) or 'include_path' in ast.unparse(target) for target in targets):
                    dynamic = True
            if isinstance(node, ast.Call):
                name = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ''
                if name in {'chdir', 'insert', 'append'} and ('sys.path' in ast.unparse(node) or name == 'chdir'):
                    dynamic = True
                if name not in aliases:
                    if any(kw.arg in {'include_path', 'cython_include_dirs'} for kw in node.keywords):
                        dynamic = True
                    continue
                ancestor = parents.get(node)
                while ancestor is not None:
                    if isinstance(ancestor, (ast.If, ast.For, ast.While, ast.Try)):
                        dynamic = True
                    ancestor = parents.get(ancestor)
                for kw in node.keywords:
                    if kw.arg is None:
                        dynamic = True
                    if kw.arg != 'include_path':
                        continue
                    try:
                        value = constants[kw.value.id] if isinstance(kw.value, ast.Name) else ast.literal_eval(kw.value)
                        if not isinstance(value, (list, tuple)) or not all(isinstance(p, str) for p in value):
                            raise ValueError('nonliteral include path')
                        for entry in value:
                            candidate = PurePosixPath(entry)
                            if len(entry) > 1000 or candidate.is_absolute() or '..' in candidate.parts or '\\' in entry:
                                dynamic = True
                                continue
                            base = PurePosixPath(path).parent / candidate
                            paths.add('' if str(base) == '.' else base.as_posix())
                            evidence.append({'path': path, 'line': node.lineno, 'include_path': entry})
                    except (KeyError, ValueError, TypeError):
                        dynamic = True
    if dynamic:
        limitations.append({'reason': 'dynamic_or_external_cython_search_path'})
    return paths, evidence, dynamic


def inspect_imports(root, read, diagnostics=None, *, check_time=lambda: None):
    diagnostics = diagnostics or {'missing_modules': [], 'callback_mismatch': False}
    files, contents, limitations = [], {}, []
    total_bytes = 0
    try:
        for path in walk_files(root):
            check_time()
            relative = path.relative_to(root).as_posix()
            if path.suffix not in {'.pyx', '.pxd', '.pxi'} and path.name not in {
                    'setup.py', 'pyproject.toml', 'setup.cfg', 'rules', 'Makefile', 'meson.build', 'CMakeLists.txt', '__init__.py'}:
                continue
            if len(files) >= MAX_FILES or total_bytes + path.stat().st_size > MAX_BYTES:
                limitations.append({'reason': 'cython_inventory_limit', 'path': relative})
                break
            try:
                contents[relative] = read(relative)
                files.append(relative)
                total_bytes += len(contents[relative].encode())
            except (ValueError, OSError, UnicodeError):
                limitations.append({'reason': 'source_unreadable', 'path': relative})
    except SourceCapabilityError:
        limitations.append({'reason': 'repository_inventory_limit'})
    cython_files = [p for p in files if PurePosixPath(p).suffix in {'.pyx', '.pxd', '.pxi'}]
    paths, config_evidence, dynamic = _configuration(files, contents.__getitem__, limitations)
    declarations = {p for p in cython_files if p.endswith('.pxd')}
    packages = {str(PurePosixPath(p).parent) for p in files if PurePosixPath(p).name in {'__init__.py', '__init__.pxd'}}
    items, issues = [], []
    missing = set(diagnostics['missing_modules'])
    for path in cython_files:
        check_time()
        if len(items) >= MAX_IMPORTS:
            limitations.append({'reason': 'cimport_reference_limit'})
            break
        try:
            masked = _mask(contents[path])
        except (tokenize.TokenError, IndentationError, SyntaxError):
            limitations.append({'reason': 'unsupported_cython_lexical_form', 'path': path})
            continue
        parent = PurePosixPath(path).parent
        package = parent
        while str(package) in packages and str(package) != '.':
            package = package.parent
        package_parts = parent.parts[len(package.parts):] if str(parent) in packages else ()
        conditional = bool(re.search(r'^\s*(?:IF|ELIF|ELSE|DEF)\b', masked, re.M))
        for match in IMPORT.finditer(masked):
            modules = [match.group(1)] if match.group(1) else [piece.strip().split(' as ')[0] for piece in match.group(2).split(',')]
            for module in modules:
                if len(items) >= MAX_IMPORTS:
                    break
                check_time()
                if len(module) > 512:
                    limitations.append({'reason': 'cimport_name_limit', 'path': path})
                    continue
                if not re.fullmatch(r'\.*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|\.+', module):
                    limitations.append({'reason': 'unsupported_cimport', 'path': path})
                    continue
                line = masked.count('\n', 0, match.start()) + 1
                relative = module.startswith('.')
                target = None
                if relative:
                    dots = len(module) - len(module.lstrip('.'))
                    base = parent
                    for _ in range(dots - 1):
                        base = base.parent
                    if dots > len(package_parts):
                        resolution = 'unknown_relative_package'
                    else:
                        name = module[dots:].replace('.', '/')
                        candidates = [str(base / (name + '.pxd')), str(base / name / '__init__.pxd')]
                        target = next((p for p in candidates if p in declarations), None)
                        resolution = 'local_relative' if target else 'external_or_unknown'
                else:
                    name = module.replace('.', '/')
                    candidates = [str(PurePosixPath(base) / (name + '.pxd')) for base in paths]
                    candidates += [str(PurePosixPath(base) / name / '__init__.pxd') for base in paths]
                    if not package_parts:
                        candidates.append(str(parent / (name + '.pxd')))
                    target = next((p for p in candidates if p in declarations), None)
                    sibling = str(parent / (name + '.pxd'))
                    reported = module in missing or any(m.startswith(module + '.') for m in missing)
                    if target:
                        resolution = 'local_absolute_assuming_literal_paths'
                    elif sibling in declarations and package_parts:
                        indented = bool(match.group(0)[:len(match.group(0)) - len(match.group(0).lstrip(' \t'))])
                        resolution = 'reported_missing_local_import' if reported and not dynamic and not conditional and not indented else 'local_import_needs_review'
                    else:
                        resolution = 'external_or_unknown'
                item = {'path': path, 'line': line, 'module': module,
                        'resolution': resolution, 'declaration': target,
                        'originally_reported_missing': module.lstrip('.') in missing}
                items.append(item)
                if resolution == 'reported_missing_local_import':
                    issues.append({'type': 'cython_reported_import_unresolved', 'path': path,
                        'line': line, 'module': module, 'provider': sibling,
                        'hint': 'Original log reports this top-level declaration missing. Review this remaining .pyx/.pxd reference and actual cythonize search paths; do not add a checker-only include path.'})
                elif resolution in {'unknown_relative_package', 'local_import_needs_review'}:
                    limitations.append({'reason': resolution, 'path': path, 'line': line, 'module': module})
                elif module.lstrip('.') in missing and not target:
                    limitations.append({'reason': 'reported_declaration_resolution_unknown', 'path': path, 'module': module})
    if len(items) >= MAX_IMPORTS and not any(l['reason'] == 'cimport_reference_limit' for l in limitations):
        limitations.append({'reason': 'cimport_reference_limit'})
    fingerprint = hashlib.sha256(json.dumps({p: hashlib.sha256(contents[p].encode()).hexdigest()
                                for p in sorted(contents)}, sort_keys=True).encode()).hexdigest()
    return {'scope': 'cython_declaration_import_review',
            'status': 'source_error' if issues else 'unavailable' if limitations else 'observed' if cython_files else 'not_applicable',
            'items': items, 'total': len(items), 'files': cython_files,
            'issues': issues, 'limitations': limitations, 'signature': fingerprint,
            'include_path_evidence': config_evidence, 'diagnostics': diagnostics,
            'target_build': 'not_run', 'cython_translation': 'not_run',
            'semantics': 'Static path relationships and original failures only; no compiler, import execution or complete language parser.'}


def inventory_page(report, offset=0, limit=10):
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError('Use offset >= 0 and limit 1..20')
    result = {key: report[key] for key in ('scope', 'status', 'total', 'signature', 'target_build', 'cython_translation', 'semantics')}
    result.update(offset=offset, items=[], limitations=report['limitations'][:4],
                  include_path_evidence=report['include_path_evidence'][:4],
                  issue_count=len(report['issues']), limitation_count=len(report['limitations']))
    for item in report['items'][offset:offset + limit]:
        result['items'].append(item)
        if len(json.dumps(result, ensure_ascii=False)) > 9500:
            result['items'].pop()
            break
    result['next_offset'] = min(report['total'], offset + len(result['items']))
    result['has_more'] = result['next_offset'] < report['total']
    return result
