"""Read-only type checks for direct iteration over SCons string variables."""
import ast


def inspect(box, paths):
    issues=[]
    for path in paths:
        if path.rsplit('/',1)[-1] not in {'SConstruct','SConscript'} or not box.path(path).is_file():
            continue
        text=box.read(path)
        try:
            tree=ast.parse(text)
        except SyntaxError:
            continue
        strings=set()
        environments={}
        def string_value(node):
            if isinstance(node,ast.Constant):
                return isinstance(node.value,str)
            if isinstance(node,ast.JoinedStr):
                return True
            if isinstance(node,ast.Name):
                return node.id in strings
            if isinstance(node,ast.BinOp) and isinstance(node.op,ast.Add):
                return string_value(node.left) and string_value(node.right)
            if isinstance(node,ast.BinOp) and isinstance(node.op,ast.Mod):
                return string_value(node.left)
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='get':
                return isinstance(node.func.value,ast.Attribute) and isinstance(node.func.value.value,ast.Name) and node.func.value.value.id=='os' and node.func.value.attr=='environ'
            return False
        for statement in tree.body:
            if isinstance(statement,ast.Assign):
                for target in statement.targets:
                    if not isinstance(target,ast.Name):
                        continue
                    value=statement.value
                    if string_value(value): strings.add(target.id)
                    else: strings.discard(target.id)
                    if isinstance(value,ast.Call) and isinstance(value.func,ast.Name) and value.func.id=='Environment':
                        environments[target.id]={kw.arg for kw in value.keywords if kw.arg and string_value(kw.value)}
                    elif isinstance(value,ast.Call) and isinstance(value.func,ast.Attribute) and value.func.attr=='Clone' and isinstance(value.func.value,ast.Name):
                        environments[target.id]=set(environments.get(value.func.value.id,set()))
            if isinstance(statement,ast.AugAssign) and isinstance(statement.target,ast.Name):
                if statement.target.id in strings and not (isinstance(statement.op,ast.Add) and string_value(statement.value)):
                    strings.discard(statement.target.id)
            for node in ast.walk(statement):
                if not isinstance(node,ast.comprehension) or not isinstance(node.iter,ast.Subscript):
                    continue
                value=node.iter
                if not isinstance(value.value,ast.Name) or not isinstance(value.slice,ast.Constant):
                    continue
                env,key=value.value.id,value.slice.value
                if key in environments.get(env,set()):
                    issues.append(dict(type='construction_flag_string_iterated_as_tokens',path=path,
                        line=value.lineno,environment=env,variable=key,
                        reason="This construction variable is assigned a string, so a comprehension iterates characters rather than command-line options. Normalize the observed variable with the build tool's token-splitting interface before filtering complete flags."))
    return issues
