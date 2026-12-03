"""Find a guarded success-tail free reached after the same non-null pointer was freed."""
import re
from src.domains.portability.simd_inspection import STRINGS, uncomment


def inspect(box, paths):
    issues = []
    for path in paths:
        if not path.endswith('.c') or not box.path(path).is_file():
            continue
        text=box.read(path)
        code=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(text))
        if re.search(r'(?m)^\s*#\s*define\s+free\b',code):
            continue
        for function in re.finditer(r'(?m)^[\w \t*]+\b(\w+)\s*\([^;{}]*\)\s*\n\{',code):
            start=function.end()-1
            blocks=[dict(start=start,end=None,parent=-1,header='function')]
            stack=[0]
            for pos in range(start+1,len(code)):
                if code[pos]=='{':
                    header=code[max(start,pos-100):pos].rsplit('\n',1)[-1].strip()
                    blocks.append(dict(start=pos,end=None,parent=stack[-1],header=header))
                    stack.append(len(blocks)-1)
                elif code[pos]=='}':
                    blocks[stack.pop()]['end']=pos
                    if not stack:
                        break
            if stack:
                continue
            stop=blocks[0]['end']
            previous=box.before.get(path)
            if previous and text[function.start():stop+1] in previous.decode(errors='replace'):
                continue
            if re.search(r'(?m)^\s*#\s*(?:if|else|elif|endif)\b',code[start:stop]):
                continue
            def block_at(pos):
                for index in range(len(blocks)-1,-1,-1):
                    if blocks[index]['start']<pos<blocks[index]['end']:
                        return index
                return 0
            frees=list(re.finditer(r'\bfree\s*\(\s*(\w+)\s*\)\s*;',code[start:stop]))
            for later in frees:
                variable=later[1]
                second=start+later.start()
                tail=block_at(second)
                if blocks[tail]['parent']!=0 or not re.fullmatch(r'if\s*\(\s*'+re.escape(variable)+r'\s*\)',blocks[tail]['header']):
                    continue
                for earlier in frees:
                    first=start+earlier.start()
                    owner=block_at(first)
                    if earlier[1]!=variable or blocks[owner]['end']>=second:
                        continue
                    between=code[start+earlier.end():second]
                    if re.search(r'\b'+re.escape(variable)+r'\s*=(?!=)|&\s*'+re.escape(variable)+r'\b',between):
                        continue
                    branch=owner
                    guarded=False
                    while branch>0:
                        header=blocks[branch]['header']
                        if re.match(r'(?:for|while|switch)\b',header):
                            break
                        guarded |= bool(re.search(r'if\s*\(\s*'+re.escape(variable)+r'\s*(?:\)|&&)',header))
                        branch=blocks[branch]['parent']
                    if not guarded or branch>0:
                        continue
                    # An enclosing error branch can exit after a nested free.
                    escaping=False
                    ancestor=owner
                    while ancestor>0:
                        exits=re.finditer(r'\b(?:return|goto)\b',code[start+earlier.end():blocks[ancestor]['end']])
                        if any(block_at(start+earlier.end()+out.start())==ancestor for out in exits):
                            escaping=True
                            break
                        ancestor=blocks[ancestor]['parent']
                    if escaping:
                        continue
                    issues.append(dict(path=path,type='freed_pointer_reaches_common_cleanup',
                        function=function[1],pointer=variable,
                        first_line=code.count('\n',0,first)+1,second_line=code.count('\n',0,second)+1,
                        reason="A non-null pointer is freed in a branch that can fall through to the common guarded cleanup, with no reassignment or address-based reinitialization between the two frees."))
                    break
    return issues
