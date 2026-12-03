"""Finite check for pruning the only selected generated public definition.

Recognizes a Python Makefile emitter, its literal copied script directory and
its unchanged API-driven C dispatcher. No repository code is executed. Other
edits or unknown generator constructs require review instead of a hard verdict.
"""
import ast
import copy
import re
from src.analysis.generated_c_contracts import Render,Unsupported


def selected_configuration(old,new,log):
    """Resolve only a new literal host selector consumed by one emitted word."""
    hosts=set(re.findall(r'(?m)^\s*(?:\./)?configure\b[^\n]*?--host(?:=|\s+)([A-Za-z0-9_.+-]+)(?=\s|$)',log))
    if len(hosts)!=1:return new
    original_names={n.id for n in ast.walk(old) if isinstance(n,ast.Name)}
    for selector in new.body:
        if not isinstance(selector,ast.If) or len(selector.body)!=1 or len(selector.orelse)!=1:continue
        branches=[selector.body[0],selector.orelse[0]]
        if not all(isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)
            and isinstance(n.value,ast.Constant) and isinstance(n.value.value,str) for n in branches):continue
        variable=branches[0].targets[0].id
        if variable in original_names or branches[1].targets[0].id!=variable:continue
        if {n.id for n in ast.walk(selector.test) if isinstance(n,ast.Name)}!={'host'}:continue
        uses=[n for n in ast.walk(new) if isinstance(n,ast.Name) and n.id==variable]
        if len(uses)!=3:continue
        consumers=[n for n in new.body if isinstance(n,ast.AugAssign) and any(
            isinstance(p,ast.Name) and p.id==variable for p in ast.walk(n.value))]
        if len(consumers)!=1:continue
        try:
            renderer=Render({'host':next(iter(hosts))});renderer.statements([selector])
            value=renderer.expr(consumers[0].value)
        except (Unsupported,ValueError,TypeError,IndexError,KeyError,ArithmeticError):continue
        if not isinstance(value,str) or not re.search(r'>\s*\w+',value):continue
        normalized=copy.deepcopy(new)
        normalized.body=[n for n in normalized.body if n.lineno!=selector.lineno]
        for statement in normalized.body:
            if statement.lineno==consumers[0].lineno:
                statement.value=ast.copy_location(ast.Constant(value=value),statement.value)
        return normalized
    return new


def inspect(toolbox,sources,prototypes,log=''):
    result=dict(issues=[],facts=[],unknown=[],next_steps=[])
    modified=toolbox.modified_paths()
    if len(modified)!=1 or not prototypes:return result
    path=modified[0]
    if path not in sources or not toolbox.before.get(path):return result
    try:
        old=ast.parse(toolbox.before[path].decode());new=ast.parse(sources[path])
    except (SyntaxError,UnicodeError):return result
    new=selected_configuration(old,new,log)
    old_literals=[x for x in ast.walk(old) if isinstance(x,ast.Constant) and isinstance(x.value,str)]
    new_literals=[x for x in ast.walk(new) if isinstance(x,ast.Constant) and isinstance(x.value,str)]
    for previous in old_literals:
        directories=re.findall(r'\becho\s+([A-Za-z0-9_-]+)\s*;',previous.value)
        if not directories or not re.search(r'>\s*\w+',previous.value):continue
        for current in new_literals:
            retained=re.findall(r'\becho\s+([A-Za-z0-9_-]+)\s*;',current.value)
            removed=[x for x in directories if x not in retained]
            if len(removed)!=1 or any(x not in directories for x in retained):continue
            if '-' not in removed[0]:continue
            # Prove that this invocation only pruned the selected directory.
            prior=previous.value;previous.value=current.value
            sole_change=ast.dump(old)==ast.dump(new)
            previous.value=prior
            if not sole_change:continue
            family,mode=removed[0].rsplit('-',1)
            modes=[x[len(family)+1:] for x in retained if x.startswith(family+'-')]
            if not modes:continue
            aliases=[]
            for call in ast.walk(new):
                if not isinstance(call,ast.Call) or len(call.args)<2:continue
                name=call.func.id if isinstance(call.func,ast.Name) else call.func.attr if isinstance(call.func,ast.Attribute) else ''
                source=call.args[0]
                destination=next((x.value for x in ast.walk(call.args[1]) if isinstance(x,ast.Constant) and isinstance(x.value,str)),None)
                if name=='copytree' and isinstance(source,ast.Constant) and isinstance(source.value,str) and destination:
                    aliases.append((source.value,destination.rstrip('/').rsplit('/',1)[-1]))
            for directory,alias in aliases:
                command=alias+'/'+family
                if not any(command+' ' in x.value and family+'-%s/' in x.value for x in new_literals):continue
                generator=directory+'/'+family
                try:
                    file=toolbox.path(generator)
                    if not file.is_file() or file.stat().st_size>64000:continue
                    tree=ast.parse(toolbox.read(generator))
                except (ValueError,OSError,UnicodeError,SyntaxError):continue
                functions={x.name:x for x in tree.body if isinstance(x,ast.FunctionDef)}
                emitter_calls=[]
                for function in functions.values():
                    for node in ast.walk(function):
                        if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='print' and any(isinstance(x,ast.Constant) and isinstance(x.value,str) and 'ifunc(' in x.value for x in ast.walk(node)):
                            emitter_calls.append((function.name,node))
                prototype_loop=next((x for x in tree.body if isinstance(x,ast.For) and isinstance(x.iter,ast.Subscript) and isinstance(x.iter.value,ast.Name) and x.iter.value.id=='prototypes'),None)
                if prototype_loop is None:continue
                for function,emission in emitter_calls:
                    selected=False
                    for branch in ast.walk(prototype_loop):
                        if not isinstance(branch,ast.If) or not isinstance(branch.test,ast.Compare):continue
                        test=branch.test
                        if (len(test.ops)==1 and isinstance(test.ops[0],ast.Eq) and isinstance(test.left,ast.Name) and test.left.id=='goal'
                            and len(test.comparators)==1 and isinstance(test.comparators[0],ast.Constant) and test.comparators[0].value==mode
                            and any(isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id==function for n in branch.body for x in ast.walk(n))):selected=True
                    if not selected:continue
                    number,returns,api_symbol,arguments=prototypes[0]
                    for retained_mode in modes:
                        bindings=dict(prototypes={'operation':[(returns,['crypto','operation'],arguments)]},
                            o='operation',p='primitive',goal=retained_mode,allarches=[],impls=[],icarch={},iccompiler={},usedimpls=[])
                        try:
                            renderer=Render(bindings);emitted=renderer.statements([prototype_loop])
                            original=Render(renderer.values);original.expr(emission)
                            declaration='\n'.join(original.output)
                        except (Unsupported,ValueError,TypeError,IndexError,KeyError,ArithmeticError) as error:
                            result['unknown'].append(dict(path=generator,reason='unsupported_retained_generator',detail=str(error)[:120]));continue
                        match=re.search(r'\b([A-Za-z_]\w*)\s*\([^;]*\).*ifunc\(',declaration)
                        if not match:continue
                        symbol=match[1]
                        external=bool(re.search(r'\bextern\b[^;\n]*\b'+re.escape(symbol)+r'\s*\(',emitted))
                        referenced=bool(re.search(r'\breturn\s+'+re.escape(symbol)+r'\s*;',emitted))
                        defined=bool(re.search(r'(?m)^[^;{}\n]*\b'+re.escape(symbol)+r'\s*\([^;\n]*\)\s*\n\{',emitted))
                        if not external or not referenced or defined:continue
                        code='selected_generated_public_provider_removed'
                        result['issues'].append(dict(type=code,code=code,path=path,line=current.lineno,
                            generator=generator,symbol=symbol,removed_directory=removed[0],retained_mode=retained_mode,
                            reason='The sole edit removes the selected IFUNC definition producer. The unchanged retained generator only declares and returns that public entry, with no ordinary definition.'))
                        result['facts'].append(dict(kind='selected_generated_provider_closure',path=path,generator=generator,
                            original_api_line=number,original_api_prototype=f'{returns} {api_symbol}({arguments});',
                            removed_definition=declaration,retained_output=emitted[:4000],
                            semantics='Finite AST string rendering with inert names, not a compiler or resolver execution.'))
                        result['next_steps'].append('Retain actual definitions of the original public entry and its metadata. An extern declaration or a differently named manual selector does not provide them. If selecting a compatibility mode, inspect its emitted API and implement any missing type-correct ordinary definitions in the maintained generator; preserve the existing resolver choices.')
                        return result
    return result
