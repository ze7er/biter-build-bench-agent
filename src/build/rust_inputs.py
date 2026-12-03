"""Bounded literal Rust build-input dataflow; no Rust or repository execution.

Handles string/bool bindings, if/match, tuples, concat and PathBuf.push used to
pass a local file to cc::Build. Unsupported expressions propagate unknown.
This is a selected-input consistency check, not a Rust compiler or cfg proof.
"""
import ast
import re
from pathlib import Path
from src.build.module_build import safe_path
from src.domains.portability.architecture import normalize_architecture

UNKNOWN = object()
LEX = re.compile(r'\s+|//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_]\w*|\d+|=>|::|==|!=|&&|\|\||.',re.S)

def tokens(text):
    return [m[0] for m in LEX.finditer(text) if not m[0].isspace() and not m[0].startswith(('//','/*'))]

class Expression:
    def __init__(self,items,values):self.items=items;self.pos=0;self.values=values;self.steps=0
    def take(self,wanted=None):
        self.steps+=1
        if self.steps>4000 or self.pos>=len(self.items):raise ValueError('expression_limit_or_end')
        item=self.items[self.pos];self.pos+=1
        if wanted is not None and item!=wanted:raise ValueError('unsupported_expression')
        return item
    def peek(self):return self.items[self.pos] if self.pos<len(self.items) else ''
    def block(self):
        self.take('{');value=self.expression();self.take('}');return value
    def expression(self):
        left=self.atom()
        while self.peek() in {'==','!=','&&','||'}:
            op=self.take();right=self.atom()
            if left is UNKNOWN or right is UNKNOWN:left=UNKNOWN
            elif op=='==':left=left==right
            elif op=='!=':left=left!=right
            elif op=='&&':left=bool(left and right)
            else:left=bool(left or right)
        return left
    def atom(self):
        word=self.take()
        if word=='if':
            condition=self.expression();yes=self.block();self.take('else')
            no=self.atom() if self.peek()=='if' else self.block()
            value=yes if condition is True else no if condition is False else yes if yes==no else UNKNOWN
        elif word=='match':
            subject=self.expression();self.take('{');value=UNKNOWN;selected=False
            while self.peek()!='}':
                patterns=[]
                while True:
                    pattern=self.take()
                    patterns.append('_' if pattern=='_' else ast.literal_eval(pattern))
                    if self.peek()!='|':break
                    self.take('|')
                self.take('=>')
                branch=self.block() if self.peek()=='{' else self.expression()
                if subject is not UNKNOWN and not selected and ('_' in patterns or subject in patterns):
                    value=branch;selected=True
                if self.peek()==',':self.take(',')
            self.take('}')
        elif word=='!':
            operand=self.atom();value=not operand if operand is not UNKNOWN else UNKNOWN
        elif word in {'[','('}:
            end=']' if word=='[' else ')';items=[]
            while self.peek()!=end:
                items.append(self.expression())
                if self.peek()!=',':break
                self.take(',')
            self.take(end);value=items if word=='[' or len(items)!=1 else items[0]
        elif word.startswith(('"',"'")):value=ast.literal_eval(word)
        elif word in {'true','false'}:value=word=='true'
        elif word.isdigit():value=int(word)
        else:
            value=self.values.get(word,UNKNOWN)
            if self.peek()=='!':
                # A panic/format macro is not interpreted. Consume its balanced
                # arguments so an unselected match arm remains representable.
                self.take('!');opening=self.take();closing={'(':')','[':']','{':'}'}.get(opening)
                if not closing:raise ValueError('unsupported_macro')
                depth=1
                while depth:
                    token=self.take();depth+=(token==opening)-(token==closing)
                if self.peek()==';':self.take(';')
                value=UNKNOWN
        while self.peek()=='.':
            self.take('.');method=self.take();self.take('(');args=[]
            while self.peek()!=')':
                args.append(self.expression())
                if self.peek()!=',':break
                self.take(',')
            self.take(')')
            if value is UNKNOWN or any(a is UNKNOWN for a in args):value=UNKNOWN;continue
            if method in {'unwrap','into','to_str','to_owned','to_string'} and not args:pass
            elif method=='ends_with' and isinstance(value,str) and len(args)==1:value=value.endswith(args[0])
            elif method=='contains' and isinstance(value,str) and len(args)==1:value=args[0] in value
            elif method=='split' and isinstance(value,str) and len(args)==1:value=value.split(args[0])
            elif method=='next' and isinstance(value,list) and not args:value=value[0] if value else UNKNOWN
            elif method=='concat' and isinstance(value,list) and not args and all(isinstance(x,str) for x in value):value=''.join(value)
            else:value=UNKNOWN
        return value

def evaluate(items,values):
    try:
        parser=Expression(items,values);value=parser.expression()
        return value if parser.pos==len(items) else UNKNOWN
    except (ValueError,TypeError,SyntaxError,IndexError,RecursionError):return UNKNOWN

def statement(items,start):
    stack=[]
    for end in range(start,len(items)):
        word=items[end]
        if word==';' and not stack:return items[start:end],end+1
        if word in {'(','[','{'}:stack.append(word)
        elif word in {')',']','}'}:
            if not stack:break
            stack.pop()
    raise ValueError('unsupported_statement')


def known_early_return(items, start, values):
    """Recognize only a literal-true if with an unconditional top-level return.

    Other control flow remains unmodeled; do not manufacture a file selection
    after a return that can be established from the existing string bindings.
    """
    if items[start] != 'if' or items[start+1:start+2] == ['let']:
        return False
    try:
        opening = items.index('{', start+1)
        if evaluate(items[start+1:opening], values) is not True:
            return False
        depth = 1
        for token in items[opening+1:]:
            if token == 'return' and depth == 1:
                return True
            depth += (token == '{') - (token == '}')
            if depth == 0:
                return False
    except ValueError:
        pass
    return False

def inspect_rust_inputs(root,read,path,target_arch,log):
    result=dict(scope='literal_rust_cc_inputs',path=path,status='unavailable',items=[],issues=[],
                target_build='not_run',limitations='Bounded literal dataflow in main; no Rust execution, compiler, macro expansion or global control-flow proof.')
    text=read(path)
    if len(text)>128000 or 'cc::Build::new' not in text:return result
    arch=normalize_architecture(target_arch)
    triples=set(re.findall(r'\b'+re.escape(arch)+r'-(?:unknown|pc|apple)-[a-z0-9]+(?:-[a-z0-9]+)*',log)) if arch else set()
    if len(triples)!=1:result['reason']='unique_observed_target_triple_required';return result
    triple=next(iter(triples));items=tokens(text)
    if len(items)>12000:return result
    try:start=next(i+4 for i in range(len(items)-4) if items[i:i+4]==['fn','main','(',')'])
    except StopIteration:return result
    if items[start]!='{':return result
    values={};builders=set();depth=0;i=start;unknown=0;mutated=set()
    # Conditional mutation of a binding cannot be treated as its initializer.
    for j in range(start,len(items)-2):
        depth+=(items[j]=='{')-(items[j]=='}')
        if depth>1 and re.fullmatch(r'[A-Za-z_]\w*',items[j]):
            if items[j+1]=='=' or items[j+1:j+3]==['.','push']:
                mutated.add(items[j])
    depth=0
    while i<len(items):
        word=items[i]
        if word=='{':depth+=1
        elif word=='}':
            depth-=1
            if depth==0:break
        if depth!=1:i+=1;continue
        try:
            if word=='return' or known_early_return(items,i,values):
                result.update(status='observed',reason='literal_early_return_before_cc_input',
                              bindings={k:v for k,v in values.items() if isinstance(v,(str,bool))})
                return result
            if word=='let' and items[i-1] not in {'if','while'}:
                part,end=statement(items,i+1);eq=part.index('=');lhs=part[:eq];rhs=part[eq+1:]
                if lhs[:1]==['mut']:lhs=lhs[1:]
                names=[lhs[0]] if lhs[:1]!=['('] else [x for x in lhs[1:lhs.index(')')] if x!=',']
                if rhs==['env','::','var','(','"TARGET"',')','.','unwrap','(',')']:
                    value=triple
                elif rhs==['cc','::','Build','::','new','(',')']:
                    builders.add(names[0]);value=UNKNOWN
                else:value=evaluate(rhs,values)
                assigned=value if isinstance(value,list) and len(names)>1 else [value]
                for n,v in zip(names,assigned):values[n]=UNKNOWN if n in mutated else v
                if value is UNKNOWN:unknown+=1
                i=end;continue
            if word in values and items[i+1:i+2]==['=']:
                part,end=statement(items,i+2)
                values[word]=evaluate(part,values) if word not in mutated else UNKNOWN
                i=end;continue
            if re.fullmatch(r'[A-Za-z_]\w*',word) and items[i+1:i+2]==['.']:
                part,end=statement(items,i);method=part[2]
                if part[3:4]!=['('] or part[-1:]!=[')']:raise ValueError('method_shape')
                value=evaluate(part[4:-1],values)
                if method=='push' and isinstance(values.get(word),str) and isinstance(value,str):
                    values[word]=str(Path(values[word])/value) if word not in mutated else UNKNOWN
                elif method=='file' and word in builders:
                    if isinstance(value,str):
                        source=safe_path(root,value)
                        result['items'].append(dict(selected_path=value,exists=source.is_file(),target_triple=triple))
                        if not source.is_file():result['issues'].append(dict(path=path,type='rust_constructed_input_missing',selected_path=value,
                            hint='Trace the actual target/ABI string bindings and file constructor; make the selected local input exist and match the implemented target. A claimed filename does not change these expressions.'))
                    else:unknown+=1
                elif word in values and method not in {'flag','compile'}:values[word]=UNKNOWN
                i=end;continue
        except (ValueError,IndexError,TypeError,OSError):unknown+=1
        i+=1
    result.update(status='observed' if result['items'] else 'unavailable',unknown_expressions=unknown,
                  bindings={k:v for k,v in values.items() if isinstance(v,(str,bool))})
    return result
