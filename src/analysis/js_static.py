"""A deliberately small, non-executing JS expression/switch reader.

Only literal returns, local assignments, if/switch, boolean/comparison expressions,
named pure helper calls and decimal parseInt are understood. Unsupported syntax
raises Unknown. No eval, subprocess, module loading, filesystem or JS execution.
"""
from __future__ import annotations
from dataclasses import dataclass
import re

class Unknown(ValueError):pass
UNDEFINED=object()

def truthy(value):
    if value is UNDEFINED or value is None:return False
    if isinstance(value,dict):return True
    return bool(value)

@dataclass(frozen=True)
class Token:
    kind: str
    value: object
    offset: int

def tokens(text):
    if len(text)>128_000:raise Unknown('source_limit')
    result=[];i=0
    while i<len(text):
        start=i;c=text[i]
        if c.isspace():i+=1;continue
        if text.startswith('//',i):
            end=text.find('\n',i);i=len(text) if end<0 else end+1;continue
        if text.startswith('/*',i):
            end=text.find('*/',i+2)
            if end<0:raise Unknown('unterminated_comment')
            i=end+2;continue
        if c in "\"'":
            quote=c;value='';i+=1
            while i<len(text) and text[i]!=quote:
                if text[i]=='\\':
                    i+=1
                    if i>=len(text):raise Unknown('string_escape')
                    escapes={'n':'\n','r':'\r','t':'\t','b':'\b','f':'\f','v':'\v','0':'\0',"'":"'",'"':'"','\\':'\\','/':'/'}
                    if text[i] not in escapes:raise Unknown('unsupported_string_escape')
                    value+=escapes[text[i]];i+=1
                else:value+=text[i];i+=1
            if i>=len(text):raise Unknown('unterminated_string')
            i+=1;result.append(Token('string',value,start))
        elif c=='`':raise Unknown('template_literal')
        elif c=='/' and (not result or result[-1].value in {'(',',','=','[',':','return'}):
            i+=1;in_class=False
            while i<len(text):
                if text[i]=='\\':i+=2;continue
                if text[i]=='[':in_class=True
                if text[i]==']':in_class=False
                if text[i]=='/' and not in_class:break
                i+=1
            if i>=len(text):raise Unknown('regex_literal')
            i+=1
            while i<len(text) and text[i].isalpha():i+=1
            result.append(Token('opaque','REGEX',start))
        else:
            match=re.match(r'[A-Za-z_$][A-Za-z0-9_$]*|[0-9]+|!==|===|&&|\|\||==|!=|>=|<=|=>|.',text[i:],re.S)
            value=match[0];i+=len(value)
            if value.isdigit() and len(value)>1 and value.startswith('0'):raise Unknown('legacy_numeric_literal')
            result.append(Token('number' if value.isdigit() else 'word' if re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*',value) else 'punct',int(value) if value.isdigit() else value,start))
        if len(result)>20_000:raise Unknown('token_limit')
    return result

def matching(ts,start,opening='(',closing=')'):
    depth=0
    for i in range(start,len(ts)):
        if ts[i].kind=='punct' and ts[i].value==opening:depth+=1
        if ts[i].kind=='punct' and ts[i].value==closing:
            depth-=1
            if depth==0:return i
    raise Unknown('unbalanced_source')

@dataclass
class Function:
    name: str
    params: list
    body: list
    offset: int

def functions(ts):
    result={};i=0;depth=0
    while i<len(ts):
        if depth==0 and ts[i].value=='function' and i+3<len(ts) and ts[i+1].kind=='word' and ts[i+2].value=='(':
            name=ts[i+1].value;end=matching(ts,i+2)
            params=[t.value for t in ts[i+3:end] if t.value!=',']
            if len(params)>8 or any(not isinstance(p,str) or not re.fullmatch(r'[A-Za-z_$][\w$]*',p) for p in params):raise Unknown('parameters')
            if ts[end+1].value!='{':raise Unknown('function_body')
            close=matching(ts,end+1,'{','}')
            if name in result:raise Unknown('duplicate_function')
            result[name]=Function(name,params,ts[end+2:close],ts[i].offset);i=close+1;continue
        if ts[i].kind=='punct' and ts[i].value=='{':depth+=1
        if ts[i].kind=='punct' and ts[i].value=='}':depth-=1
        i+=1
    return result

class Parser:
    PRECEDENCE={'||':1,'&&':2,'===':3,'!==':3,'==':3,'!=':3,'>':4,'<':4,'>=':4,'<=':4,'+':5,'-':5}
    def __init__(self,ts):self.ts=ts;self.i=0
    def peek(self):return self.ts[self.i].value if self.i<len(self.ts) else None
    def take(self,value=None):
        if self.i>=len(self.ts):raise Unknown('unexpected_end')
        token=self.ts[self.i]
        if value is not None and token.value!=value:raise Unknown('unsupported_syntax')
        self.i+=1;return token
    def expression(self,minimum=0,depth=0):
        if depth>32:raise Unknown('expression_depth')
        token=self.take()
        if token.value=='!':left=('not',self.expression(6,depth+1))
        elif token.value=='(':
            left=self.expression(0,depth+1);self.take(')')
        elif token.kind in {'string','number'}:left=('literal',token.value)
        elif token.value in {'true','false','null','undefined'}:left=('literal',{'true':True,'false':False,'null':None,'undefined':UNDEFINED}[token.value])
        elif token.kind=='word':left=('name',token.value)
        else:raise Unknown('unsupported_expression')
        while self.peek() in {'.','('}:
            if self.peek()=='.':
                self.take('.');attribute=self.take()
                if attribute.kind!='word':raise Unknown('attribute')
                left=('attribute',left,attribute.value)
            else:
                self.take('(');args=[]
                while self.peek()!=')':
                    args.append(self.expression(0,depth+1))
                    if self.peek()!=',':break
                    self.take(',')
                self.take(')');left=('call',left,args)
        while self.peek() in self.PRECEDENCE and self.PRECEDENCE[self.peek()]>=minimum:
            operator=self.take().value;right=self.expression(self.PRECEDENCE[operator]+1,depth+1)
            left=('binary',operator,left,right)
        return left
    def statement(self,depth=0):
        if depth>24:raise Unknown('statement_depth')
        if self.peek()=='{':
            self.take('{');body=self.block('}',depth+1);self.take('}');return ('block',body)
        if self.peek()=='return':
            self.take('return');value=self.expression();self.take(';');return ('return',value)
        if self.peek()=='if':
            self.take('if');self.take('(');condition=self.expression();self.take(')')
            yes=self.statement(depth+1);no=None
            if self.peek()=='else':self.take('else');no=self.statement(depth+1)
            return ('if',condition,yes,no)
        if self.peek()=='switch':
            self.take('switch');self.take('(');value=self.expression();self.take(')');self.take('{');cases=[]
            while self.peek()!='}':
                kind=self.take().value
                if kind=='case':label=self.expression()
                elif kind=='default':label=None
                else:raise Unknown('switch_case')
                self.take(':');body=[]
                while self.peek() not in {'case','default','}'}:body.append(self.statement(depth+1))
                cases.append((label,body))
            self.take('}');return ('switch',value,cases)
        if self.peek()=='var':
            self.take();name=self.take()
            if name.kind!='word':raise Unknown('local_variable')
            self.take('=');value=self.expression();self.take(';');return ('assign',name.value,value)
        if self.i+1<len(self.ts) and self.ts[self.i].kind=='word' and self.ts[self.i+1].value=='=':
            name=self.take().value;self.take('=');value=self.expression();self.take(';');return ('assign',name,value)
        raise Unknown('unsupported_statement')
    def block(self,end=None,depth=0):
        result=[]
        while self.i<len(self.ts) and self.peek()!=end:result.append(self.statement(depth))
        return result

def strict_equal(a,b):return type(a) is type(b) and a==b

class Reader:
    def __init__(self,text,process):
        self.text=text;self.ts=tokens(text);self.functions=functions(self.ts);self.process=process;self.visited=set();self.steps=0;self.runtime_read=False
        # Do not reason through shadowed globals or reassigned helper functions.
        names=set(self.functions)|{'process','parseInt'}
        for i,t in enumerate(self.ts[:-1]):
            if t.kind=='word' and t.value in names and self.ts[i+1].value=='=' and (i==0 or self.ts[i-1].value!='.'):
                raise Unknown('reassigned_helper_or_global')
    def expr(self,node,env,depth):
        self.steps+=1
        if self.steps>4096 or depth>12:raise Unknown('evaluation_limit')
        kind=node[0]
        if kind=='literal':return node[1]
        if kind=='name':
            if node[1]=='process':return self.process
            if node[1] not in env:raise Unknown('nonlocal_value')
            return env[node[1]]
        if kind=='attribute':
            if node==('attribute',('attribute',('name','process'),'versions'),'modules'):
                self.runtime_read=True
            owner=self.expr(node[1],env,depth)
            if not isinstance(owner,dict) or node[2] not in owner:raise Unknown('unknown_attribute')
            return owner[node[2]]
        if kind=='not':return not truthy(self.expr(node[1],env,depth))
        if kind=='binary':
            op=node[1];a=self.expr(node[2],env,depth)
            if op=='||':return a if truthy(a) else self.expr(node[3],env,depth)
            if op=='&&':return self.expr(node[3],env,depth) if truthy(a) else a
            b=self.expr(node[3],env,depth)
            if op in {'===','!=='}:return strict_equal(a,b) if op=='===' else not strict_equal(a,b)
            if op in {'==','!='}:
                if type(a) is not type(b):raise Unknown('coercive_equality')
                return a==b if op=='==' else a!=b
            if type(a) not in {str,int} or type(b) is not type(a):raise Unknown('coercive_operator')
            if op=='-' and type(a) is str:raise Unknown('string_subtraction')
            return {'>':lambda:a>b,'<':lambda:a<b,'>=':lambda:a>=b,'<=':lambda:a<=b,'+':lambda:a+b,'-':lambda:a-b}[op]()
        if kind=='call':
            if node[1][0]!='name':raise Unknown('external_or_method_call')
            name=node[1][1];args=[self.expr(arg,env,depth) for arg in node[2]]
            if name=='parseInt':
                if len(args) not in {1,2} or (len(args)==2 and args[1]!=10):raise Unknown('parseint_radix')
                value=args[0]
                if type(value) not in {str,int} or not re.fullmatch(r'[+-]?[0-9]{1,12}',str(value)):raise Unknown('parseint_value')
                return int(value)
            return self.call(name,args,depth+1)
        raise Unknown('expression_kind')
    def statements(self,body,env,depth):
        for statement in body:
            kind=statement[0]
            if kind=='return':return True,self.expr(statement[1],env,depth)
            if kind=='assign':
                if statement[1] in {'process','parseInt'} or statement[1] in self.functions:raise Unknown('global_assignment')
                env[statement[1]]=self.expr(statement[2],env,depth);continue
            if kind=='block':done,value=self.statements(statement[1],env,depth)
            elif kind=='if':
                chosen=statement[2] if truthy(self.expr(statement[1],env,depth)) else statement[3]
                done,value=self.statements([chosen],env,depth) if chosen else (False,None)
            elif kind=='switch':
                target=self.expr(statement[1],env,depth);selected=None;default=None
                for i,(label,_) in enumerate(statement[2]):
                    if label is None:default=i
                    elif strict_equal(target,self.expr(label,env,depth)) and selected is None:selected=i
                if selected is None:selected=default
                tail=[] if selected is None else [s for _,items in statement[2][selected:] for s in items]
                done,value=self.statements(tail,env,depth)
            else:raise Unknown('statement_kind')
            if done:return done,value
        return False,None
    def call(self,name,args=(),depth=0):
        if depth>12 or name not in self.functions:raise Unknown('unknown_helper')
        fn=self.functions[name]
        if len(fn.body)>2000:raise Unknown('function_limit')
        self.visited.add(name);parser=Parser(fn.body);body=parser.block()
        env={p:args[i] if i<len(args) else UNDEFINED for i,p in enumerate(fn.params)}
        done,value=self.statements(body,env,depth)
        if not done:raise Unknown('no_return')
        return value
