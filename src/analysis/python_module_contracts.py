"""Narrow top-level standard-library name closure for edited Python inputs."""
import ast

MODULES={'os','sys','glob','re','subprocess','pathlib','shutil','tempfile','json','hashlib'}


def inspect(toolbox,sources):
    report=dict(issues=[],facts=[],unknown=[],next_steps=[],proposals=[])
    for path in toolbox.modified_paths()[:24]:
        saved=toolbox.before.get(path)
        if path not in sources or not path.endswith('.py') or saved is None:continue
        text=sources[path]
        try:tree=ast.parse(text);old=ast.parse(saved.decode())
        except (ValueError,SyntaxError,UnicodeError):continue
        # Dynamic global injection cannot support a hard unbound-name verdict.
        if any(isinstance(n,ast.ImportFrom) and any(a.name=='*' for a in n.names) for n in ast.walk(tree)):continue
        if any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in {'exec','eval','globals','locals','__import__'} for n in ast.walk(tree)):continue
        bound=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Name) and isinstance(node.ctx,ast.Store):bound.add(node.id)
            elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):bound.add(node.name)
            elif isinstance(node,ast.arg):bound.add(node.arg)
            elif isinstance(node,ast.Import):bound.update(a.asname or a.name.split('.')[0] for a in node.names)
            elif isinstance(node,ast.ImportFrom):bound.update(a.asname or a.name for a in node.names)
        old_refs={n.value.id for n in ast.walk(old) if isinstance(n,ast.Attribute) and isinstance(n.value,ast.Name)}
        uses={}
        for statement in tree.body:
            # Only an unconditional module-level expression/assignment proves
            # this new reference is evaluated when the build input is loaded.
            if not isinstance(statement,(ast.Expr,ast.Assign,ast.AnnAssign,ast.AugAssign)):continue
            for node in ast.walk(statement):
                if isinstance(node,ast.Attribute) and isinstance(node.value,ast.Name):
                    name=node.value.id
                    if name in MODULES and name not in bound and name not in old_refs:uses.setdefault(name,node.lineno)
        for name,line in uses.items():
            code='new_python_module_reference_without_binding'
            report['issues'].append(dict(type=code,code=code,path=path,line=line,name=name,
                reason='A newly added unconditional module-level expression uses this standard-library module name, but the entire file contains no import, definition or assignment binding it. Loading this build input raises NameError before the proposed link fix can run.'))
        if uses:report['next_steps'].append('Close the actual Python namespace before reviewing the link change. Bytecode compilation alone does not detect this runtime NameError; inspect imports and preserve source-patch synchronization.')
    return report
