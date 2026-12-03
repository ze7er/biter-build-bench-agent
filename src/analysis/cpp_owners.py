"""Literal move-only ownership contradictions in edited C++ source."""
import re


def mask(text):
    pattern = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*[\s\S]*?\*/|//[^\n]*'
    return re.sub(pattern, lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]), text)


def block_end(code, start):
    depth = 0
    for index in range(start, len(code)):
        if code[index] == '{':
            depth += 1
        elif code[index] == '}':
            depth -= 1
            if depth == 0:
                return index
    return None


def lvalue_copy(path, text):
    if not path.endswith(('.cpp', '.cc', '.cxx', '.hpp', '.h')):
        return None
    code = mask(text)
    for cls in re.finditer(r'\b(?:class|struct)\s+(\w+)[^{;]*\{', code):
        name = cls[1]
        end = block_end(code, cls.end() - 1)
        if end is None:
            continue
        body = code[cls.end():end]
        escaped = re.escape(name)
        if not re.search(r'\b'+escaped+r'\s*\(\s*'+escaped+r'\s*&&', body):
            continue
        copies = list(re.finditer(r'\b'+escaped+r'\s*\(\s*(?:const\s+)?'+escaped+r'\s*&(?!&)[^)]*\)\s*([^;{]*)', body))
        if any(not re.search(r'=\s*delete\b', copy[1]) for copy in copies):
            continue
        parameter = re.compile(r'\b(\w+)\s*\(\s*(?:\w+::)*'+escaped+r'\s+(\w+)\s*\)')
        for ctor in parameter.finditer(code):
            owner, arg = ctor[1], ctor[2]
            member = re.match(r'\s*:\s*(\w+)\s*\(\s*'+re.escape(arg)+r'\s*\)', code[ctor.end():])
            if member and re.search(r'\b(?:\w+::)*'+escaped+r'\s+'+re.escape(member[1])+r'\s*;', code):
                return dict(type='move_only_owner_copied_into_member', path=path,
                            line=code.count('\n', 0, ctor.start()) + 1, owner=name, constructor=owner,
                            reason='This class declares a move constructor and has no usable copy constructor. Its named by-value parameter is an lvalue in the member initializer, which still requires a deleted copy.')
            for call in re.finditer(r'\bnew\s+'+re.escape(owner)+r'\s*\(\s*(\w+)\s*\)', code):
                local = code[code.rfind('{', 0, call.start()) + 1:call.start()]
                if re.search(r'\b(?:const\s+)?(?:\w+::)*'+escaped+r'\s+'+re.escape(call[1])+r'\s*(?:[=(;{])', local):
                    return dict(type='move_only_owner_passed_as_lvalue', path=path,
                                line=code.count('\n', 0, call.start()) + 1, owner=name,
                                constructor=owner, argument=call[1],
                                reason='Adding the move constructor deleted the implicit copy constructor. This new-expression still passes a named local owner as an lvalue to a by-value parameter, requiring that deleted copy. Update actual ownership transfers or retain a valid shared-copy design; a move inside the callee does not fix copying at its call site.')
    return None
