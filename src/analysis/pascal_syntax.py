"""Bounded program-header ordering checks; no Pascal compiler is invoked."""
import re


def masked(text):
    out = list(text)
    index = 0
    while index < len(text):
        start = index
        if text.startswith('//', index):
            end = text.find('\n', index)
            index = len(text) if end < 0 else end
        elif text[index] == "'" or text.startswith(('{', '(*'), index):
            if text[index] == "'":
                index += 1
                while index < len(text):
                    if text[index] == "'":
                        index += 1
                        if index < len(text) and text[index] == "'":
                            index += 1
                            continue
                        break
                    index += 1
            else:
                stack = ['}' if text[index] == '{' else '*)']
                index += 1 if text[index] == '{' else 2
                while stack and index < len(text):
                    if text.startswith(stack[-1], index):
                        index += len(stack.pop())
                    elif text.startswith('(*', index):
                        stack.append('*)'); index += 2
                    elif text[index] == '{':
                        stack.append('}'); index += 1
                    else:
                        index += 1
        else:
            index += 1
            continue
        for at in range(start, index):
            if out[at] not in '\r\n':
                out[at] = ' '
    return ''.join(out)


def uses_after_declaration(path, text):
    if not path.lower().endswith(('.pas', '.pp', '.lpr')):
        return None
    code = masked(text)
    heading = re.search(r'\b(?:program|library)\s+[A-Za-z_]\w*(?:\s*\([^;]*\))?\s*;', code, re.I)
    if not heading:
        return None
    uses = re.search(r'\buses\b', code[heading.end():], re.I)
    if not uses:
        return None
    at = heading.end() + uses.start()
    declaration = re.search(r'\b(?:const|type|var|threadvar|procedure|function|operator)\b',
                            code[heading.end():at], re.I)
    if declaration:
        position = heading.end() + declaration.start()
        return dict(type='pascal_declaration_before_program_uses', path=path,
                    line=text.count('\n', 0, position) + 1, uses_line=text.count('\n', 0, at) + 1,
                    reason='This program puts a declaration before its uses clause. The program header is followed by the optional uses clause and then the declaration block. Place new declarations in that block; comments and compiler directives do not change this order.')
    return None


def help_progress(box, log):
    """Find an unchecked zero-width path to a non-progressing help wrapper."""
    if not re.search(r'help2man', log, re.I):
        return []
    if box.path('debian/rules').is_file():
        rules=re.sub(r'(?m)^\s*#.*$', '', box.read('debian/rules'))
        if 'help2man' not in rules:
            return []
    from src.analysis.source_adapter import walk_files, SourceCapabilityError
    sources={}
    try:
        for file in walk_files(box.root):
            if file.suffix.lower() not in {'.pas','.pp','.lpr'}:
                continue
            box.budget.check_time()
            if len(sources)>=150 or file.stat().st_size>256000:
                continue
            path=file.relative_to(box.root).as_posix()
            sources[path]=box.read(path)
    except SourceCapabilityError:
        return []
    wrappers=[]
    for path,text in sources.items():
        code=masked(text)
        for fn in re.finditer(r'\bfunction\s+(?:\w+\.)?(\w+)\s*\(\s*(\w+)\s*:\s*Integer\s*\)',code,re.I):
            if re.match(r'\s*:\s*\w+\s*;\s*(?:virtual|override|abstract|forward)\b',code[fn.end():],re.I):
                continue
            argument=re.escape(fn[2]); body=code[fn.end():]
            take=re.search(r'\b(\w+)\s*:=\s*'+argument+r'\s*;',body,re.I)
            if not take:
                continue
            size=re.escape(take[1])
            loop=re.search(r'\brepeat\b([\s\S]{1,5000}?)\buntil\s+Length\s*\(\s*(\w+)\s*\)\s*=\s*0\s*;',body,re.I)
            if not loop:
                continue
            chunk=re.search(r'\b(\w+)\s*:=\s*'+size+r'\s*;',loop[1],re.I)
            if not chunk:
                continue
            cursor=re.escape(chunk[1]);line=re.escape(loop[2])
            guard=re.search(r'\bwhile\s*\(\s*'+cursor+r'\s*>\s*0\s*\)\s*do',loop[1],re.I)
            deletion=re.search(r'\bDelete\s*\(\s*'+line+r'\s*,\s*1\s*,\s*'+cursor+r'\s*\)',loop[1],re.I)
            clamp=re.search(r'\b'+argument+r'\s*:=\s*[1-9]\d*\s*;',body[:loop.start()],re.I)
            floor=re.search(r'\bif\s*\(?\s*'+size+r'\s*(?:<\s*1|<=\s*0)\s*\)?\s*then\s*'
                            +size+r'\s*:=\s*[1-9]\d*\s*;',loop[1][:chunk.start()],re.I)
            cursor_floor=(re.search(r'\bif\s*\(?\s*'+cursor+r'\s*(?:<\s*1|<=\s*0)\s*\)?\s*then\s*'
                                   +cursor+r'\s*:=\s*[1-9]\d*\s*;',loop[1][chunk.end():guard.start()],re.I)
                          if guard else None)
            if guard and deletion and not clamp and not floor and not cursor_floor:
                wrappers.append(dict(path=path,function=fn[1],parameter=fn[2],
                    line=text.count('\n',0,fn.start())+1,loop_variable=loop[2]))
    findings=[]
    for path,text in sources.items():
        code=masked(text)
        for call in re.finditer(r'\bfpioctl\s*\([^;\n]*\bTIOCGWINSZ\s*,\s*@(\w+)\s*\)\s*;',code,re.I):
            tail=code[call.end():call.end()+1800]
            assign=re.match(r'\s*(\w+)\s*:=\s*'+re.escape(call[1])+r'\.ws_col\s*;',tail,re.I)
            if not assign:
                continue
            width=assign[1]
            for wrapper in wrappers:
                use=re.search(r'\b'+re.escape(wrapper['function'])+r'\s*\(\s*'+re.escape(width)+r'\s*\)',tail,re.I)
                if not use:
                    continue
                between=tail[assign.end():use.start()]
                if re.search(r'\b'+re.escape(width)+r'\s*:=',between,re.I):
                    continue
                findings.append(dict(type='unchecked_terminal_width_nonprogress',path=path,
                    line=text.count('\n',0,call.start())+1,width_variable=width,
                    wrapper=wrapper,source_observation='The ioctl return value is discarded and ws_col overwrites the positive default before the help call.',
                    counterexample={'terminal_width':0,'input_line_length':1,'inner_while_condition':False,
                                    'delete_characters':0,'until_condition':False},
                    reason='The current help path passes an unchecked terminal width to a repeat-until wrapper. At width zero its inner while does not run, so no text is deleted and the outer loop cannot finish. A non-terminal build command can reach this path; changing fatal-error exit handling does not change this loop.'))
    if findings and hasattr(box,'knowledge'):
        box.knowledge.lookup('TIOCGWINSZ terminal line wrap progress',origin='source',
            source={'kind':'inspected_source','path':findings[0]['path'],'evidence_priority':5,
                    'selection_reason':'observed_unchecked_terminal_width_and_nonprogress_loop'})
    return findings[:2]
