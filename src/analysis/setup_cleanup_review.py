"""Bounded source review of eager setup arguments for an observed clean import failure."""
import ast
import re


def _render(node):
    return ast.unparse(node)


def _active_value(node, constants):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return constants.get(node.id)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        value = _active_value(node.operand, constants)
        return None if value is None else not value
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        left = _active_value(node.left, constants)
        right = _active_value(node.comparators[0], constants)
        if left is not None and right is not None and isinstance(node.ops[0], ast.Eq):
            return left == right
    if _render(node) == 'sys.argv[1:]':
        return ['clean']
    if isinstance(node, ast.List) and all(isinstance(x, ast.Constant) for x in node.elts):
        return [x.value for x in node.elts]
    if (isinstance(node, ast.Call) and _render(node.func) == 'os.getenv'
            and len(node.args) == 2 and all(isinstance(x, ast.Constant) for x in node.args)):
        return node.args[1].value
    return None


def inspect_setup_clean(log, original, current):
    result = {'facts': [], 'issues': [], 'next_steps': []}
    if not original or not current or len(log) > 8 * 1024 * 1024:
        return result
    # Identify the dependency from the actual setup.py frame, not an error hint.
    match = re.search(r'python[\d.]*\s+setup\.py clean\s*\nTraceback[^\n]*\n'
                      r'\s*File "[^"\n]*setup\.py", line (\d+), in <module>\s*\n'
                      r'\s*(?:from|import)\s+([\w.]+)', log)
    if not match or 'ImportError:' not in log[match.end():match.end()+3000]:
        return result
    dependency = match[2].split('.')[0]
    try:
        before, tree = (ast.parse(text) for text in (original, current))
    except (SyntaxError, ValueError):
        return result
    def imports(node):
        if isinstance(node, ast.ImportFrom):
            return (node.module or '').split('.')[0] == dependency
        return isinstance(node, ast.Import) and any(a.name.split('.')[0] == dependency for a in node.names)
    if not any(node.lineno == int(match[1]) and imports(node) for node in before.body):
        return result

    constants = {}
    helpers = {}
    conditional_names = set()
    active_names = set()
    visits = 0
    def trace(node, chain, depth=0):
        nonlocal visits
        visits += 1
        if visits > 400 or depth > 6 or len(result['facts']) >= 10:
            return
        if imports(node):
            result['facts'].append(dict(kind='cleanup_eager_import', line=node.lineno, path='setup.py',
                                        chain=chain, dependency=dependency))
            return
        if isinstance(node, ast.Name) and node.id in conditional_names - active_names:
            result['facts'].append(dict(kind='cleanup_conditional_binding', line=node.lineno, path='setup.py',
                                        chain=chain, name=node.id))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        if isinstance(node, (ast.If, ast.IfExp)):
            flag = _active_value(node.test, constants)
            if flag is not None:
                branch = node.body if flag else node.orelse
                for item in branch if isinstance(branch, list) else [branch]:
                    trace(item, chain, depth)
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in helpers:
            if node.func.id not in chain:
                for item in helpers[node.func.id].body:
                    trace(item, chain + [node.func.id], depth+1)
            return
        if isinstance(node, (ast.For, ast.While, ast.Try, ast.comprehension)):
            return
        for child in ast.iter_child_nodes(node):
            trace(child, chain, depth)

    def statements(body):
        for node in body:
            if isinstance(node, ast.FunctionDef):
                helpers[node.name] = node
            elif isinstance(node, ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0], ast.Name):
                constants[node.targets[0].id] = _active_value(node.value, constants)
            elif isinstance(node, ast.If):
                for child in ast.walk(node):
                    if imports(child):
                        conditional_names.update(a.asname or a.name.split('.')[0] for a in child.names)
                flag = _active_value(node.test, constants)
                if flag is not None:
                    statements(node.body if flag else node.orelse)
            elif imports(node):
                active_names.update(a.asname or a.name.split('.')[0] for a in node.names)
                trace(node, ['module'])
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and _render(node.value.func) in ('setup','setuptools.setup'):
                for kw in node.value.keywords:
                    trace(kw.value, ['setup', kw.arg or '**kwargs'])
    statements(tree.body)
    if result['facts']:
        result['next_steps'].append('Under the default environment replay pure clean through these eager expressions. Resolve any still-reachable import or conditionally unbound dependency name, and preserve build commands. Unknown predicates are not proof of failure or success.')
    return result
