"""Compare literal numeric test bounds without executing tests or imports."""
import ast
from collections import defaultdict
from pathlib import PurePosixPath


def number(node):
    if isinstance(node, ast.Constant) and type(node.value) in {int, float}:
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        value = number(node.operand)
        if value is not None:
            return -value if isinstance(node.op, ast.USub) else value
    return None


def bounds(text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    found = defaultdict(list)
    def record(context, condition, label, message, line):
        if not isinstance(condition, ast.Compare) or len(condition.ops) != 1:
            return
        op = condition.ops[0]
        value = number(condition.comparators[0])
        if value is None or not isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
            return
        key = (context, ast.dump(condition.left), type(op).__name__, label,
               ast.dump(message) if message is not None else '')
        found[key].append((value, line))
    def visit(node, context=()):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            context += (node.name,)
        if isinstance(node, ast.Assert):
            record(context, node.test, 'assert', node.msg, node.lineno)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            method = node.func.attr
            message = node.args[1] if len(node.args) > 1 else None
            if method == 'assertTrue' and node.args:
                record(context, node.args[0], method, message, node.lineno)
            elif method in {'assertLess', 'assertLessEqual', 'assertGreater', 'assertGreaterEqual'} and len(node.args) >= 2:
                operations = {'assertLess': ast.Lt, 'assertLessEqual': ast.LtE,
                              'assertGreater': ast.Gt, 'assertGreaterEqual': ast.GtE}
                comparison = ast.Compare(left=node.args[0], ops=[operations[method]()],
                                         comparators=[node.args[1]])
                record(context, comparison, method, node.args[2] if len(node.args) > 2 else None, node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, context)
    visit(tree)
    return found


def relaxed_bound(path, before, after):
    pure = PurePosixPath(path)
    if not path.endswith('.py') or not (pure.name.lower().startswith('test') or
            any(part.lower() in {'test', 'tests'} for part in pure.parts)):
        return None
    old, new = bounds(before), bounds(after)
    for key, previous in old.items():
        revised = new.get(key, [])
        if len(previous) != len(revised):
            continue
        for (prior, _), (current, line) in zip(previous, revised):
            wider = current > prior if key[2] in {'Lt', 'LtE'} else current < prior
            if wider:
                return dict(type='numeric_test_bound_relaxed', path=path, line=line,
                            original_bound=prior, proposed_bound=current, comparison=key[2],
                            reason='The same test expression now accepts a wider numeric range. Preserve the original acceptance criterion and repair the implementation or the resolution of its numerical approximation; a looser assertion cannot establish that the original failure is fixed.')
    return None


def model_shape_conflict(path, before, after):
    """Compare rank-changing edits with an explicit local model/likelihood contract."""
    if not path.endswith('.py'):
        return None
    try:
        old_tree,new_tree=ast.parse(before),ast.parse(after)
    except (SyntaxError,ValueError,RecursionError):
        return None
    import re
    prior={n.name:n for n in ast.walk(old_tree) if isinstance(n,ast.ClassDef)}
    for cls in (n for n in ast.walk(new_tree) if isinstance(n,ast.ClassDef)):
        if cls.name not in prior:
            continue
        contract=ast.get_docstring(prior[cls.name]) or ''
        if not (re.search(r'model:\s*input\.shape[\s\S]{0,200}output\.shape\s*=\s*\(\s*num_samples\s*,\s*num_outputs\s*\)',contract)
                and re.search(r'likelihood:\s*input\.shape\s*=\s*\(\s*num_samples\s*,\s*num_outputs\s*\)',contract)):
            continue
        for node in ast.walk(cls):
            if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):
                test=node.test
                limited=(len(test.ops)==1 and isinstance(test.ops[0],ast.NotEq) and
                         len(test.comparators)==1 and number(test.comparators[0])==1 and
                         isinstance(test.left,ast.Call) and isinstance(test.left.func,ast.Attribute) and
                         test.left.func.attr=='getNumOutputs')
                if limited and any(isinstance(item,ast.Raise) for item in ast.walk(node)):
                    signature=ast.dump(node.test)
                    if not any(isinstance(item,ast.If) and ast.dump(item.test)==signature for item in ast.walk(prior[cls.name])):
                        return dict(type='documented_multi_output_model_restricted',path=path,line=node.lineno,
                            owner=cls.name,documented_model_shape=['num_samples','num_outputs'],
                            reason='The original class explicitly accepts a two-dimensional multi-output model and sends it to a likelihood with the same input shape. This new restriction raises for every sparse-grid model with more than one output, removing an existing API capability. Preserve the original model/likelihood shape contract.')
            if not isinstance(node,ast.Call) or not isinstance(node.func,ast.Attribute) or node.func.attr!='reshape' or len(node.args)!=1:
                continue
            shape=node.args[0];value=node.func.value
            if (isinstance(shape,ast.Tuple) and len(shape.elts)==1 and isinstance(value,ast.Call) and
                    isinstance(value.func,ast.Attribute) and value.func.attr=='evaluateBatch'):
                return dict(type='documented_model_output_rank_collapsed',path=path,line=node.lineno,
                    owner=cls.name,documented_model_shape=['num_samples','num_outputs'],proposed_rank=1,
                    reason='The local class contract says model output and likelihood input are both (num_samples, num_outputs). Flattening evaluateBatch output before the likelihood removes its required output axis. The final posterior density is one-dimensional at a later boundary; do not apply that final shape to the intermediate model.')
    return None
