"""Bounded AST interpretation of changed C-emitting format templates.

This never imports or executes repository Python. It interprets a small pure
assignment/loop/string subset in the changed IFUNC emission block, using real
API type lists and inert representative symbol names. Unknown syntax yields
unknown, not a repair or pass. No compiler, shell, file open or resolver runs.
"""
import ast
import re


class Unsupported(ValueError):
    pass


class Render:
    def __init__(self, bindings):
        self.values=dict(bindings);self.output=[];self.steps=0

    def tick(self):
        self.steps+=1
        if self.steps>4000:raise Unsupported('step_limit')

    def expr(self,node):
        self.tick()
        if isinstance(node,ast.Constant) and isinstance(node.value,(str,int,bool,type(None))):return node.value
        if isinstance(node,ast.Name):
            if node.id not in self.values:raise Unsupported('unbound_template_value:'+node.id)
            return self.values[node.id]
        if isinstance(node,(ast.List,ast.Tuple)):
            values=[self.expr(x) for x in node.elts]
            return tuple(values) if isinstance(node,ast.Tuple) else values
        if isinstance(node,ast.BinOp):
            a,b=self.expr(node.left),self.expr(node.right)
            if isinstance(node.op,ast.Add):value=a+b
            elif isinstance(node.op,ast.Mod):value=a%b
            else:raise Unsupported('operator')
            if isinstance(value,(str,list,tuple)) and len(value)>16000:raise Unsupported('value_limit')
            return value
        if isinstance(node,ast.UnaryOp):
            value=self.expr(node.operand)
            if isinstance(node.op,ast.Not):return not value
            if isinstance(node.op,ast.USub) and isinstance(value,int):return -value
        if isinstance(node,ast.Subscript):
            return self.expr(node.value)[self.expr(node.slice)]
        if isinstance(node,ast.Slice):
            values=[self.expr(x) if x is not None else None for x in (node.lower,node.upper,node.step)]
            if any(x is not None and type(x)!=int for x in values):raise Unsupported('slice')
            return slice(*values)
        if isinstance(node,ast.Compare) and len(node.ops)==1:
            a,b=self.expr(node.left),self.expr(node.comparators[0]);op=node.ops[0]
            if isinstance(op,ast.Eq):return a==b
            if isinstance(op,ast.NotEq):return a!=b
            if isinstance(op,ast.In):return a in b
            if isinstance(op,ast.NotIn):return a not in b
        if isinstance(node,(ast.GeneratorExp,ast.ListComp)) and len(node.generators)==1:
            gen=node.generators[0]
            if gen.is_async:raise Unsupported('comprehension')
            sequence=self.expr(gen.iter)
            if len(sequence)>64:raise Unsupported('iteration_limit')
            result=[]
            for item in sequence:
                self.bind(gen.target,item)
                if all(self.expr(condition) for condition in gen.ifs):
                    result.append(self.expr(node.elt))
            return result
        if isinstance(node,ast.Call):
            if node.keywords:raise Unsupported('keyword_call')
            args=[self.expr(x) for x in node.args]
            if isinstance(node.func,ast.Name):
                if node.func.id=='len' and len(args)==1:return len(args[0])
                if node.func.id=='range' and all(type(x)==int and abs(x)<=64 for x in args):return list(range(*args))
                if node.func.id=='enumerate' and len(args)==1 and len(args[0])<=64:return list(enumerate(args[0]))
                if node.func.id=='print':
                    line=' '.join(str(x) for x in args)
                    if sum(map(len,self.output))+len(line)>16000:raise Unsupported('output_limit')
                    self.output.append(line);return None
            if isinstance(node.func,ast.Attribute):
                receiver=self.expr(node.func.value);name=node.func.attr
                if isinstance(receiver,str) and name in {'split','join','strip','replace','startswith','endswith'}:
                    value=getattr(receiver,name)(*args)
                    if isinstance(value,(str,list)) and len(value)>16000:raise Unsupported('value_limit')
                    return value
                if isinstance(receiver,list) and name=='append' and len(args)==1 and len(receiver)<64:
                    receiver.append(args[0]);return None
        raise Unsupported(type(node).__name__)

    def bind(self,target,value):
        if isinstance(target,ast.Name):self.values[target.id]=value;return
        if isinstance(target,ast.Subscript):
            self.expr(target.value)[self.expr(target.slice)]=value;return
        if isinstance(target,(ast.Tuple,ast.List)) and len(target.elts)==len(value):
            for key,item in zip(target.elts,value):self.bind(key,item)
            return
        raise Unsupported('assignment')

    def statements(self,nodes):
        for node in nodes:
            self.tick()
            if isinstance(node,ast.Expr):self.expr(node.value)
            elif isinstance(node,ast.Assign) and len(node.targets)==1:self.bind(node.targets[0],self.expr(node.value))
            elif isinstance(node,ast.AugAssign) and isinstance(node.op,ast.Add):
                self.bind(node.target,self.expr(node.target)+self.expr(node.value))
            elif isinstance(node,ast.If):self.statements(node.body if self.expr(node.test) else node.orelse)
            elif isinstance(node,ast.For):
                sequence=self.expr(node.iter)
                if len(sequence)>64 or node.orelse:raise Unsupported('loop')
                for value in sequence:self.bind(node.target,value);self.statements(node.body)
            elif isinstance(node,ast.Pass):continue
            else:raise Unsupported(type(node).__name__)
        return '\n'.join(self.output)


def emission_pair(before,after):
    old,new=ast.parse(before),ast.parse(after)
    for function in [x for x in ast.walk(old) if isinstance(x,ast.FunctionDef)]:
        emissions=[x for x in ast.walk(function) if isinstance(x,ast.Call) and isinstance(x.func,ast.Name)
            and x.func.id=='print' and len(x.args)==1 and isinstance(x.args[0],ast.BinOp)
            and isinstance(x.args[0].op,ast.Mod) and isinstance(x.args[0].left,ast.Constant)
            and isinstance(x.args[0].left.value,str) and 'ifunc(' in x.args[0].left.value]
        for emission in emissions:
            values=emission.args[0].right
            if not isinstance(values,ast.Tuple) or len(values.elts)<3 or not all(isinstance(x,ast.Name) for x in values.elts[:3]):continue
            parents=[x for x in ast.walk(function) if isinstance(x,ast.If) and emission in list(ast.walk(x))]
            if not parents:continue
            owner=min(parents,key=lambda x:len(list(ast.walk(x))))
            counterpart=next((x for x in ast.walk(new) if isinstance(x,ast.FunctionDef) and x.name==function.name),None)
            if counterpart is None:continue
            blocks=[x for x in ast.walk(counterpart) if isinstance(x,ast.If) and ast.dump(x.test)==ast.dump(owner.test)]
            if not blocks:continue
            changed=max(blocks,key=lambda node:node.lineno)
            if ast.dump(changed)==ast.dump(owner):continue
            return owner,changed,[x.id for x in values.elts[:3]]
    return None


def c_type(text):
    """Canonicalize simple builtin C parameter types; typedefs stay unknown."""
    if re.search(r'[^A-Za-z0-9_*\s]',text):return None
    tokens=re.findall(r'[A-Za-z_][A-Za-z0-9_]*|\*',text)
    words={'void','char','short','int','long','signed','unsigned','float','double','_Bool',
           'const','volatile','restrict','__restrict','__restrict__','extern','static','inline'}
    if tokens and tokens[-1]!='*' and tokens[-1] not in words:
        tokens.pop()  # the declared parameter name
    if any(x!='*' and x not in words for x in tokens):return None
    tokens=[x for x in tokens if x not in {'extern','static','inline'}]
    sections=[[]]
    for token in tokens:
        if token=='*':sections.append([])
        else:sections[-1].append(token)
    if not sections[0]:return None
    qualifiers={'const','volatile','restrict','__restrict','__restrict__'}
    if len(sections)==1:sections[0]=[x for x in sections[0] if x not in qualifiers]
    else:sections[-1]=[x for x in sections[-1] if x not in qualifiers]
    base=sections[0]
    if any(x in base for x in ('long','short','signed','unsigned')) and 'char' not in base:
        base=[x for x in base if x not in {'int','signed'}]
        if not any(x not in qualifiers for x in base):base.append('int')
    sections[0]=base
    return tuple(tuple(sorted(section)) for section in sections)


def c_findings(text,check_attributes=True,expected=None):
    findings=[]
    # Only a complete ordinary definition followed by a simple generated body
    # is inspected. Nested/custom C is explicitly outside this finite checker.
    for match in re.finditer(r'(?m)^([^;{}\n]+)\n\{\n([^{}]*)\n\}',text):
        header,body=match[1],match[2]
        search_header=header
        for attribute in list(re.finditer(r'\b__attribute__\s*\(',header)):
            depth=0;finish=None
            for position in range(header.index('(',attribute.start()),len(header)):
                depth+=(header[position]=='(')-(header[position]==')')
                if depth==0:finish=position+1;break
            if finish is not None:
                search_header=search_header[:attribute.start()]+' '*(finish-attribute.start())+search_header[finish:]
        call=re.search(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\(',search_header)
        if not call:continue
        start=header.index('(',call.start());depth=0;end=None
        for index in range(start,len(header)):
            depth+=(header[index]=='(')-(header[index]==')')
            if depth==0:end=index;break
        if end is None:continue
        parameters=header[start+1:end]
        used=set(re.findall(r'\barg\d+\b',body))
        declared=set(re.findall(r'\barg\d+\b',parameters))
        local=set(re.findall(r'\b(?:int|long|char|float|double|size_t)\s+\**(arg\d+)\b',body))
        for declaration in re.finditer(r'(?m)^\s*([A-Za-z_][\w ]*)\s+\**(arg\d+)\s*(?:=|;|\[)',body):
            if declaration[1].split()[0] not in {'return','goto','case'}:local.add(declaration[2])
        local.update(re.findall(r'\(\s*\*\s*(arg\d+)\s*\)',body))
        missing=sorted(used-declared-local)
        if missing:findings.append(dict(code='generated_c_parameter_not_declared',symbol=call[1],missing_parameters=missing,header=header,body=body[:1200]))
        if expected and call[1]==expected['symbol']:
            old_params=[] if expected['arguments'].strip() in {'','void'} else expected['arguments'].split(',')
            new_params=[] if parameters.strip() in {'','void'} else parameters.split(',')
            old_types=[c_type(x) for x in old_params];new_types=[c_type(x) for x in new_params]
            if all(x is not None for x in old_types+new_types) and old_types!=new_types:
                findings.append(dict(code='generated_c_parameter_type_changed',symbol=call[1],
                    expected_parameters=expected['arguments'],emitted_parameters=parameters,header=header,
                    reason='The emitted public definition changes the actual API parameter types; adding names must not discard pointer stars or type words.'))
            actual_return=c_type(search_header[:call.start()]);expected_return=c_type(expected['returns'])
            if actual_return is not None and expected_return is not None and actual_return!=expected_return:
                findings.append(dict(code='generated_c_return_type_changed',symbol=call[1],header=header,expected_return=expected['returns']))
        if check_attributes and '__attribute__' in header[end+1:]:
            findings.append(dict(code='generated_c_definition_trailing_attribute',symbol=call[1],header=header,
                reason='GNU C function-definition attributes must precede the declarator (unlike trailing attributes on prototypes).',
                reference='https://gcc.gnu.org/onlinedocs/gcc-13.3.0/gcc/Attribute-Syntax.html'))
    return findings


def inspect(toolbox,log,sources):
    report=dict(issues=[],facts=[],unknown=[],next_steps=[])
    if not re.search(r'assertion fail.+aarch64|BFD .*assertion fail',log,re.I):return report
    legacy_gnu_c=bool(re.search(r'\bgcc(?:-\d+)?_(?:[^\s]*:)?(?:13|14|15)\.',log))
    observed_hosts=set(re.findall(r'(?m)^\s*(?:\./)?configure\b[^\n]*?--host(?:=|\s+)([A-Za-z0-9_.+-]+)(?=\s|$)',log))
    try:
        api=toolbox.path('api')
        if not api.is_file() or api.stat().st_size>64000:return report
        prototypes=[]
        original_api=toolbox.before.get('api') if 'api' in toolbox.before else None
        api_text=original_api.decode('utf-8') if original_api is not None else toolbox.read('api')
        for number,line in enumerate(api_text.splitlines(),1):
            match=re.fullmatch(r'\s*(void|int|long long)\s+([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\);\s*',line)
            if match and (match[1],match[3]) not in {(x[1],x[3]) for x in prototypes}:
                prototypes.append((number,*match.groups()))
            if len(prototypes)>=8:break
    except (OSError,ValueError,UnicodeError):return report
    from src.analysis.generated_provider_closure import inspect as provider_closure
    closure=provider_closure(toolbox,sources,prototypes,log)
    for key in ('issues','facts','unknown','next_steps'):report[key].extend(closure[key])
    for path in toolbox.modified_paths()[:16]:
        if path not in sources or not toolbox.before.get(path):continue
        try:pair=emission_pair(toolbox.before[path].decode('utf-8'),sources[path])
        except (SyntaxError,UnicodeError):continue
        if not pair:continue
        old,new,names=pair
        for number,returns,symbol,arguments in prototypes:
            bindings=dict(zip(names,[returns,'representative_entry',arguments]))
            # Only the unique literal host in the original configure command
            # may select a host branch. No guessed platform or case identity.
            if len(observed_hosts)==1 and re.search(r'(?m)^host\s*=\s*sys\.argv\[\d+\]',sources[path]):
                bindings['host']=next(iter(observed_hosts))
            try:
                original=Render(bindings).statements(old.body)
                candidate=Render(bindings).statements(new.body)
            except (Unsupported,ValueError,TypeError,IndexError,KeyError,ArithmeticError) as error:
                report['unknown'].append(dict(path=path,reason='unsupported_generator_template',detail=str(error)[:120]));break
            original_name=re.search(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\(',original)
            expected=dict(symbol=original_name[1],arguments=arguments,returns=returns) if original_name else None
            old_codes={x['code'] for x in c_findings(original,legacy_gnu_c,expected)}
            issues=[dict(type=item['code'],path=path,line=new.lineno,original_api_line=number,original_api_prototype=f'{returns} {symbol}({arguments});',**item)
                    for item in c_findings(candidate,legacy_gnu_c,expected) if item['code'] not in old_codes]
            if issues:
                report['issues'].extend(issues[:2])
                report['facts'].append(dict(kind='bounded_C_template_render',path=path,line=new.lineno,
                    original_api_line=number,bindings=bindings,rendered_candidate=candidate[:2600],
                    semantics='AST string/loop interpretation only; no repository Python, compiler or resolver executed.'))
                report['next_steps'].append('Correct the emitted definition, not merely Python syntax: name the used arguments without deleting pointer stars or type words, preserve the ORIGINAL API parameter/return types, and use valid GNU C definition attribute placement. Preserve the resolver.')
                break
    return report
