"""Necessary-state checks for a newly written, straight-line A64 context swap.

The role comes from a same-symbol, read x86 sibling implementation that both
saves and restores RSP. Unknown macros, calls and branches are not interpreted.
Presence of the required state is NOT an ABI, layout or runtime correctness proof.
"""
import re
from src.domains.portability.architecture import normalize_architecture


def inspect_a64_operands(changes, target_arch, check_time=lambda: None):
    """Recognize only literal SP operands forbidden by A64 logical forms.

    Arm's A64 ISA permits SP as the destination of non-flag-setting logical
    immediate forms, never as their source. It is not a general X register.
    Macro/assembler conditional expansion and the rest of the ISA are unknown.
    """
    result = dict(scope='literal_a64_logical_operands', status='not_applicable', issues=[],
                  target_build='not_run', limitations='Literal logical SP operands only; not an assembler or full ISA proof.')
    if normalize_architecture(target_arch) != 'aarch64':
        return result
    from src.domains.portability.policy import target_line_activity
    for path, text in changes.items():
        if not re.search(r'\b[wx](?:[0-9]|[12][0-9]|30)\b', text, re.I):
            continue
        if re.search(r'^\s*\.(?:macro|if\w*|arch\s+arm)\b', text, re.M | re.I):
            continue
        register_macros = {}
        for number, line, active in target_line_activity(text, 'aarch64', check_time):
            if active is not True:
                uncertain = re.match(r'\s*#\s*(?:define|undef)\s+(\w+)', line)
                if active is None and uncertain:
                    register_macros.pop(uncertain[1], None)
                continue
            macro = re.fullmatch(r'\s*#\s*define\s+((?:[xwdq](?:[0-9]|[12][0-9]|3[01])|sp|wsp|fp|lr))\s+([0-9]+)\s*', line)
            if macro and path.endswith('.S'):
                register_macros[macro[1]] = (number, macro[2])
                continue
            undef = re.match(r'\s*#\s*undef\s+(\w+)', line)
            if undef:
                register_macros.pop(undef[1], None)
                continue
            instruction = re.match(r'\s*(?:stp|ldp|str|ldr|mov|add|sub|blr|br|ret)\s+([^#\[\n]+)', line)
            if instruction:
                collisions = sorted(set(re.findall(r'\b\w+\b', instruction[1])) & set(register_macros))
                if collisions:
                    result['issues'].append(dict(path=path, line=number, type='a64_register_name_macro_collision',
                        macros={name:dict(line=register_macros[name][0],replacement=register_macros[name][1]) for name in collisions},
                        hint='A preprocessed .S file replaces these register tokens with numeric object-like macros, including the register operands. Use separate offset names such as OFF_X19 or literal offsets; do not define a machine register name as an offset.'))
            match = re.fullmatch(r'\s*(and|ands|orr|eor|bic|bics|orn|eon)\s+([^;]+?)\s*', line, re.I)
            if not match:
                continue
            operands = [x.strip().lower() for x in match[2].split(',')]
            if len(operands) < 3 or not any(x in {'sp', 'wsp'} for x in operands):
                continue
            immediate_destination = match[1].lower() in {'and','orr','eor'} and operands[2].startswith('#')
            invalid = any(x in {'sp','wsp'} for x in operands[1:]) or (
                operands[0] in {'sp','wsp'} and not immediate_destination)
            if invalid:
                result['issues'].append(dict(path=path,line=number,type='a64_invalid_stack_pointer_operand',
                    instruction=line.strip(),
                    hint='A64 logical instructions cannot read SP as a general integer source register. Non-flag-setting AND/ORR/EOR immediate may write SP, but their source must be a general register. Preserve the stack value through a permitted general-register operation, or rely on alignment already established by the initializer; keep the actual stack and call alignment consistent.'))
    if result['issues']:
        result['status'] = 'observed'
    return result


def functions(text):
    text = re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.S)
    labels = list(re.finditer(r'^\s*([A-Za-z_]\w*):\s*$', text, re.M))
    return {m[1]: re.split(r'^\s*\.size\s', text[m.end():labels[i+1].start() if i+1 < len(labels) else len(text)], maxsplit=1, flags=re.M)[0]
            for i, m in enumerate(labels)}


def inspect_context_assembly(changes, known_sources, target_arch):
    result = dict(scope='straight_line_context_state', status='not_applicable', issues=[], items=[],
                  limitations='Necessary state only; offsets, structure layout, initial entry and runtime behavior remain unverified.',
                  target_build='not_run')
    if normalize_architecture(target_arch) != 'aarch64':
        return result
    roles = {}
    for path, text in known_sources.items():
        for symbol, body in functions(text).items():
            if (re.search(r'\bmov\w*\s+%rsp\s*,[^\n]*\(', body)
                    and re.search(r'\bmov\w*\s+[^\n]*\([^\n]*,\s*%rsp\b', body)):
                roles[symbol] = path
    for path, text in changes.items():
        for symbol, body in functions(text).items():
            if symbol not in roles or not re.search(r'\b[wx](?:[0-9]|[12][0-9]|30)\b', body):
                continue
            lines = [line.strip().lower() for line in body.splitlines() if line.strip()]
            # No macro expansion, alternate flow, conditional preprocessing or
            # helper calls: absence is conclusive only in this limited grammar.
            instructions = [line for line in lines if not line.startswith(('.size ', '.section ', '.text', '.cfi_'))]
            allowed = {'mov', 'add', 'sub', 'str', 'ldr', 'stp', 'ldp', 'ret', 'nop'}
            if not instructions or any(line.split()[0] not in allowed for line in instructions):
                result['items'].append(dict(path=path, symbol=symbol, status='unavailable', reason='non_straight_line_or_unknown_assembly'))
                continue
            saved, restored = set(), set()
            for line in instructions:
                op, *rest = line.split(None, 1)
                operands = rest[0] if rest else ''
                if op in {'str', 'stp', 'ldr', 'ldp'}:
                    regs = set(re.findall(r'\b(?:x\d+|d\d+|q\d+|fp|lr)\b', operands.split('[')[0]))
                    regs = {'x29' if r == 'fp' else 'x30' if r == 'lr' else r for r in regs}
                    regs |= {'d'+r[1:] for r in regs if r.startswith('q')}
                    (saved if op in {'str', 'stp'} else restored).update(regs)
            required = {'x'+str(i) for i in range(19, 31)} | {'d'+str(i) for i in range(8, 16)}
            missing = []
            for direction, present in [('save', saved), ('restore', restored)]:
                missing.extend(direction+':'+r for r in sorted(required-present))
            if not re.search(r'\b(?:mov|add)\s+x\d+\s*,\s*sp\b', body, re.I):
                missing.append('read outgoing SP')
            if not re.search(r'\b(?:mov|add)\s+sp\s*,\s*x\d+\b', body, re.I):
                missing.append('restore incoming SP')
            result['items'].append(dict(path=path, symbol=symbol, status='observed', role_evidence=roles[symbol],
                                       saved=sorted(saved), restored=sorted(restored)))
            if missing:
                result['issues'].append(dict(path=path, type='context_switch_required_state_missing', symbol=symbol,
                    missing=missing, role_evidence=roles[symbol],
                    hint='This interface switches stacks in the existing backend. Preserve outgoing/incoming SP, x19-x29, x30/LR and low 64 bits of d8-d15. Assign non-overlapping structure slots and match every save/load byte offset, initializer index and trampoline input. An x86 return address placed on the stack does not initialize A64 LR. Recheck inline and external implementations together.'))
    if result['items']:
        result['status'] = 'observed' if any(i['status'] == 'observed' for i in result['items']) else 'unavailable'
    return result
