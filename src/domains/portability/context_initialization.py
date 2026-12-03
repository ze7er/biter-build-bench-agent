"""Bounded cross-language check of a zero-initialized context's first return.

Derives offsets from the current repr(C) integer-array structure and actual A64
load operands. No package layout, function name, slot index or patch is stored.
Only a direct initializer with a stack-written assembly entry is recognized.
"""
import ast
import re
from src.domains.portability.context_assembly import functions
from src.domains.portability.rust_modules import views


def integer(expression, constants=None):
    constants = constants or {}
    def visit(node, depth=0):
        if depth > 8:
            raise ValueError('deep_integer')
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Name) and node.id in constants:
            return constants[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
            left, right = visit(node.left, depth+1), visit(node.right, depth+1)
            return left+right if isinstance(node.op, ast.Add) else left-right if isinstance(node.op, ast.Sub) else left*right
        raise ValueError('unknown_integer')
    try:
        result = visit(ast.parse(expression.strip().lstrip('#'), mode='eval').body)
        return result if -4096 <= result <= 4096 else None
    except (ValueError, SyntaxError, TypeError, RecursionError):
        return None


def bodies(code):
    pattern = re.compile(r'\bfn\s+(\w+)\s*\(([^()]*)\)\s*(?:->\s*([^{}]+))?\{')
    for match in pattern.finditer(code):
        depth, cursor = 1, match.end()
        while cursor < len(code) and depth:
            depth += (code[cursor] == '{') - (code[cursor] == '}')
            cursor += 1
        if depth == 0:
            yield match, code[match.end():cursor-1]


def layouts(code):
    for match in re.finditer(r'\bstruct\s+(\w+)\s*\{([^{}]*)\}', code):
        prefix = code[max(0, code.rfind('}', 0, match.start())+1):match.start()]
        if not re.search(r'#\s*\[\s*repr\s*\(\s*C\s*\)\s*\]', prefix):
            continue
        fields, offset, valid = {}, 0, True
        for part in match[2].split(','):
            if not part.strip():
                continue
            field = re.fullmatch(r'\s*(?:pub\s+)?(\w+)\s*:\s*(usize|u64|\[\s*(?:usize|u64)\s*;\s*(\d+)\s*\])\s*', part)
            if not field:
                valid = False; break
            count = int(field[3]) if field[3] else 1
            if not 1 <= count <= 128:
                valid = False; break
            fields[field[1]] = (offset, count, field[3] is not None)
            offset += count*8
        if valid and fields:
            yield match[1], fields


def zero_constructor(code, typename, fields):
    for match, body in bodies(code):
        if match[1] != 'new' or (match[3] or '').strip() != typename:
            continue
        literal = re.fullmatch(r'\s*'+re.escape(typename)+r'\s*\{(.*?)\}\s*', body, re.S)
        if not literal:
            continue
        values = {}
        for part in literal[1].split(','):
            field = re.fullmatch(r'\s*(\w+)\s*:\s*(0|\[\s*0\s*;\s*(\d+)\s*\])\s*', part)
            if field:
                values[field[1]] = int(field[3]) if field[3] else 1
        if values == {name: spec[1] for name, spec in fields.items()}:
            return True
    return False


def context_accesses(body):
    """Literal byte spans through unchanged first/second FFI pointer arguments."""
    lines=[line.strip().lower() for line in body.splitlines() if line.strip()]
    # Pointer reassignment or writeback needs dataflow we do not implement.
    for line in lines:
        if (re.match(r'(?:mov|add|sub|ldr|ldp)\s+x[01]\b',line)
                or re.match(r'ldp\s+\w+\s*,\s*x[01]\b',line)
                or re.search(r'\[\s*x[01]\b[^\]]*\]\s*(?:!|,)',line)):
            return []
    spans=[]
    width={'x':8,'d':8,'q':16,'w':4,'s':4,'h':2,'b':1}
    for line in lines:
        access=re.fullmatch(r'(stp|ldp|str|ldr)\s+([xdqwshb]\d+|fp|lr)\s*'
            r'(?:,\s*([xdqwshb]\d+|fp|lr))?\s*,\s*\[\s*(x[01])\s*'
            r'(?:,\s*([^\]]+))?\s*\]',line)
        if not access:continue
        pair=access[1] in {'stp','ldp'}
        if pair != bool(access[3]):continue
        regs=[r for r in (access[2],access[3]) if r]
        sizes=[8 if r in {'fp','lr'} else width[r[0]] for r in regs]
        if len(set(sizes))!=1:continue
        offset=integer(access[5] or '0')
        if offset is not None:
            spans.append(dict(instruction=line,base=access[4],start=offset,end=offset+sum(sizes)))
    return spans


def inspect_context_initialization(assembly, rust_sources, context_report):
    result = dict(scope='context_storage_and_first_return_slot', status='not_applicable', issues=[], items=[],
                  limitations='Literal unchanged FFI pointer accesses and integer-array repr(C) capacity; direct zero constructor/initializer for first LR. No general layout, alias or ABI proof.', target_build='not_run')
    for item in context_report.get('items', []):
        if item.get('status') != 'observed':
            continue
        asm_path, symbol = item['path'], item['symbol']
        entries = functions(assembly[asm_path]); body = entries.get(symbol, '')
        accesses=context_accesses(body)
        # Capacity is independent of constructor/entry recognition: a valid
        # entry cannot make an out-of-bounds register save safe.
        if accesses:
            for path,text in rust_sources.items():
                try:_,code=views(text)
                except ValueError:continue
                for typename,fields in layouts(code):
                    ty=re.escape(typename)
                    ffi=re.search(r'\bfn\s+'+re.escape(symbol)+r'\s*\(\s*\w+\s*:\s*\*\s*mut\s+'+ty+
                        r'\s*,\s*\w+\s*:\s*\*\s*const\s+'+ty+r'\s*,?\s*\)\s*(?:;|\{)',code)
                    if not ffi:continue
                    capacity=max(offset+count*8 for offset,count,_ in fields.values())
                    invalid=[span for span in accesses if span['start']<0 or span['end']>capacity]
                    result['items'].append(dict(path=path,assembly=asm_path,symbol=symbol,
                        structure=typename,storage_bytes=capacity,max_access_end=max(s['end'] for s in accesses)))
                    if invalid:
                        result['issues'].append(dict(path=path,type='context_storage_too_small',assembly=asm_path,
                            symbol=symbol,structure=typename,storage_bytes=capacity,accesses=invalid[:8],
                            hint='These literal save/load byte ranges exceed the actual repr(C) FFI context object. Reserve storage for every required integer, SP, LR and SIMD register and make the constructor, field offsets and assembly agree. Do not remove required state saves to fit an undersized structure. Initial LR correctness does not prevent this memory corruption.'))
        lr_offsets = []
        for load in re.finditer(r'\b(ldp|ldr)\s+(x\d+|fp|lr)\s*(?:,\s*(x\d+|fp|lr))?\s*,\s*\[\s*x1\s*(?:,\s*([^\]]+))?\]', body, re.I):
            offset = integer(load[4] or '0')
            if offset is None:
                continue
            if load[2].lower() in {'x30', 'lr'}:lr_offsets.append(offset)
            if load[3] and load[3].lower() in {'x30', 'lr'}:lr_offsets.append(offset+8)
        if len(set(lr_offsets)) != 1 or not re.search(r'^\s*ret\s*$', body, re.M):
            continue
        lr_offset = lr_offsets[0]
        for path, text in rust_sources.items():
            try:
                _, code = views(text)
            except ValueError:
                continue
            for typename, fields in layouts(code):
                if not re.search(r'\bfn\s+'+re.escape(symbol)+r'\s*\([^)]*\*\s*mut\s+'+re.escape(typename)+r'\b', code):
                    continue
                if not zero_constructor(code, typename, fields):
                    continue
                for match, init in bodies(code):
                    param = re.search(r'\b(\w+)\s*:\s*&\s*mut\s+'+re.escape(typename)+r'\b', match[2])
                    if not param:
                        continue
                    name = param[1]
                    constants = {m[1]: int(m[2]) for m in re.finditer(r'\bconst\s+(\w+)\s*:\s*usize\s*=\s*(\d+)\s*;', init)}
                    assignment = re.compile(r'\b'+re.escape(name)+r'\s*\.\s*(\w+)\s*(?:\[([^\]]+)\])?\s*=(?!=)[^;]*;')
                    writes, zero_writes, spans, supported = set(), set(), [], True
                    for write in assignment.finditer(init):
                        spans.append((write.start(), write.end()))
                        spec = fields.get(write[1]); index = integer(write[2], constants) if write[2] else 0
                        if not spec or index is None or not 0 <= index < spec[1]:
                            supported = False; break
                        offset = spec[0]+index*8
                        writes.add(offset)
                        if re.search(r'=\s*0(?:usize|u64)?\s*;',write[0]):
                            zero_writes.add(offset)
                        else:
                            zero_writes.discard(offset)
                    # A helper, alias or whole-structure write might initialize
                    # the register: decline inference instead of guessing.
                    if any(not any(ref.start() == a for a, b in spans) for ref in re.finditer(r'\b'+re.escape(name)+r'\b', init)):
                        supported = False
                    stack_entries = [m[1] for m in re.finditer(r'\*[^;=]+\s*=\s*(\w+)\s+as\s+usize\s*;', init) if m[1] in entries]
                    if not supported or not writes or not stack_entries:
                        continue
                    result['items'].append(dict(path=path, initializer=match[1], assembly=asm_path,
                        return_register_offset=lr_offset, written_offsets=sorted(writes), stack_entries=stack_entries))
                    for entry in stack_entries:
                        entry_body = entries[entry]
                        # A callback entered via RET after copying its pointer
                        # into LR receives its own entry as a fictitious caller.
                        # Normal execution can work while panic backtraces use
                        # that invalid return PC and walk unrelated frames.
                        lines = [line.strip().lower() for line in entry_body.splitlines()
                                 if line.strip() and not line.strip().startswith('.')]
                        if (lines and lines[-1] == 'ret'
                                and not re.search(r'^\s*(?:bl|blr|b|br)\b', entry_body, re.M | re.I)):
                            writes_lr = [line for line in lines if re.match(r'(?:mov|adr|adrp|add|sub|ldr|ldp)\s+(?:x30|lr)\s*,',line)
                                         or re.match(r'ldp\s+\w+\s*,\s*(?:x30|lr)\s*,',line)]
                            if writes_lr and re.fullmatch(r'mov\s+(?:x30|lr)\s*,\s*x(?:[0-9]|[12][0-9])',writes_lr[-1]):
                                result['issues'].append(dict(path=asm_path,type='context_entry_self_link_return',
                                    symbol=entry,initializer=match[1],
                                    hint='This newly initialized context entry copies the callback pointer to LR and uses RET to enter it. RET does not push or create a return address: the callback still sees its own entry as its caller. Loading arguments from stack slots or changing comments does not fix that control flow. After argument setup, BLR through the callback register can create a real return PC in the trampoline; give that root frame valid CFI and terminate if a nonreturning callback unexpectedly returns. Keep initial context LR pointing at the trampoline, preserve stack alignment, and do not disable backtraces or panic tests.'))
                    if lr_offset in zero_writes:
                        result['issues'].append(dict(path=path,line=code.count('\n',0,match.start())+1,
                            type='context_initial_return_slot_zero',assembly=asm_path,return_register_offset=lr_offset,
                            hint='The first switch restores LR from this slot and RET uses it before the trampoline executes. This initializer explicitly leaves that slot zero. Initial context LR must enter the trampoline; a root callback unwind boundary is established only after entering it. A zero caller sentinel or CFI in the trampoline does not justify a zero first-entry address.'))
                    elif lr_offset not in writes:
                        result['issues'].append(dict(path=path, line=code.count('\n', 0, match.start())+1,
                            type='context_initial_return_slot_unassigned', assembly=asm_path, return_register_offset=lr_offset,
                            hint='The current zero constructor leaves the x30/LR slot zero, and this direct initializer never assigns it. The switch restores that slot and ret branches through LR before any trampoline runs. Writing an entry address on the stack does not supply LR on A64. Initialize the actual restored return-address slot and keep the complete structure/assembly/argument layout consistent.'))
    if result['items']:
        result['status'] = 'observed'
    return result
