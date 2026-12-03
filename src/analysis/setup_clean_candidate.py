"""Propose a guarded setuptools clean path from the current traceback and syntax tree."""
import ast
import re
import textwrap

from src.analysis.setup_cleanup_review import inspect_setup_clean


def _names(node):
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def cleanup_source(log, source):
    facts = inspect_setup_clean(log, source, source)['facts']
    imports = {fact['dependency'] for fact in facts if fact['kind'] == 'cleanup_eager_import'}
    if len(imports) != 1:
        return None
    module = imports.pop()
    tree = ast.parse(source)
    gate = '_setup_clean_only'
    if gate in _names(tree):
        return None
    statements = tree.body
    setup = statements[-1]
    if not isinstance(setup, ast.Expr) or not isinstance(setup.value, ast.Call) or ast.unparse(setup.value.func) != 'setup':
        return None
    keywords = {kw.arg: kw.value for kw in setup.value.keywords}
    commands = keywords.get('cmdclass')
    if not isinstance(commands, ast.Dict) or [ast.literal_eval(k) if isinstance(k, ast.Constant) else None for k in commands.keys] != ['build_ext']:
        return None
    if 'ext_modules' not in keywords or 'distclass' in keywords or setup.value.args or None in keywords:
        return None

    lines = source.splitlines(keepends=True)
    edits = []
    aliases = set()
    helpers = set()
    first = None
    sys_available = False
    for stmt in statements[:-1]:
        if isinstance(stmt, ast.Import) and any(a.name == 'sys' and not a.asname for a in stmt.names):
            sys_available = True
        children = []
        if isinstance(stmt, ast.Import):
            children = [a for a in stmt.names if a.name.split('.')[0] == module]
            if children and len(children) != len(stmt.names):
                return None
        if isinstance(stmt, ast.ImportFrom) and (stmt.module or '').split('.')[0] == module:
            children = stmt.names
        if children:
            if not sys_available or any(a.name == '*' for a in children):
                return None
            aliases.update(a.asname or a.name.split('.')[0] for a in children)
            start = stmt.lineno - 1
            if first is None:
                first = start
            original = ''.join(lines[start:stmt.end_lineno])
            edits.append((start, stmt.end_lineno, 'if not '+gate+':\n'+textwrap.indent(original, '    ')))
            continue
        dependencies = aliases | helpers
        if isinstance(stmt, ast.FunctionDef):
            eager = [*stmt.decorator_list, stmt.args]
            if stmt.returns:
                eager.append(stmt.returns)
            if any(_names(n) & dependencies for n in eager):
                return None
            if _names(stmt) & dependencies:
                helpers.add(stmt.name)
            continue
        if not _names(stmt) & dependencies:
            continue
        # Only guard optional feature assignments with pre-existing fallback values.
        if not isinstance(stmt, ast.If) or stmt.orelse or not _names(stmt.test) & aliases:
            return None
        if not all(isinstance(n, ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0], ast.Name)
                   and any(isinstance(p, ast.Assign) and any(isinstance(t, ast.Name) and t.id==n.targets[0].id
                       for t in p.targets) for p in statements[:statements.index(stmt)]) for n in stmt.body):
            return None
        if stmt.test.lineno != stmt.test.end_lineno or stmt.lineno != stmt.test.lineno:
            return None
        idx = stmt.lineno-1
        old = lines[idx]
        if not re.fullmatch(r'if .+:\s*', old):
            return None
        edits.append((idx, idx+1, 'if not '+gate+' and ('+ast.get_source_segment(source, stmt.test)+'):\n'))

    for key,node in keywords.items():
        if key not in ('ext_modules','cmdclass'):
            if _names(node) & (aliases | helpers):
                return None
            continue
        original = ast.get_source_segment(source, node)
        start, end = node.lineno-1, node.end_lineno
        segment = ''.join(lines[start:end])
        if not original or segment.count(original) != 1:
            return None
        fallback = '[]' if key=='ext_modules' else '{}'
        edits.append((start,end,segment.replace(original, fallback+' if '+gate+' else ('+original+')')))
    if first is None:
        return None
    previous = len(lines)
    for start,end,replacement in sorted(edits, reverse=True):
        if end > previous:
            return None
        previous = start
        lines[start:end] = [replacement]
    lines.insert(first, gate+" = sys.argv[1:] == ['clean']\n")
    result = ''.join(lines)
    ast.parse(result)
    return result
