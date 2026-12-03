"""Keep already-read backend contracts exact during the bounded action window.

Retains exact rows delivered earlier, with the same current file fingerprint.
No repository discovery, case identity, prepared implementation or new allowance.
"""
import hashlib
import json
import re


def backend_source_context(toolbox, *, active=False, max_chars=24000):
    if not active:
        return None
    records = {}
    for (path, _, _), item in toolbox.recent_reads.items():
        if not path.endswith(('.rs', '.S', '.s', '.asm')) or not item.get('delivered_rows'):
            continue
        if path not in records or records[path]['version'] != item['version']:
            records[path] = {'version': item['version'], 'ranges': [], 'rows': {}}
        record = records[path]
        if item['evidence_range'] not in record['ranges']:
            record['ranges'].append(item['evidence_range'])
        for row in item['delivered_rows']:
            previous = record['rows'].get(row['number'])
            if previous is None or len(previous['text']) < len(row['text']):
                record['rows'][row['number']] = row
    candidates = []
    for path, record in sorted(records.items())[:80]:
        toolbox.budget.check_time()
        try:
            text = toolbox.read(path)
        except (OSError, ValueError, UnicodeError):
            continue
        if len(text)>128000 or hashlib.sha256(text.encode()).hexdigest()[:20] != record['version']:
            continue
        exact = '\n'.join(str(i)+': '+row['text']+(' [line truncated]' if row.get('line_truncated') else '')
                          for i,row in sorted(record['rows'].items()))
        is_asm = path.endswith(('.S', '.s', '.asm'))
        ffi = path.endswith('.rs') and bool(re.search(r'\brepr\s*\(\s*C\s*\)', exact)) and 'extern "C"' in exact
        callback = bool(re.search(r'\btype\s+\w+\s*=\s*(?:unsafe\s+)?fn\s*\(', exact))
        score = 8 if ffi else 6 if is_asm else 4 if callback else 2 if 'target_arch' in exact else 0
        if score:
            candidates.append((score,path,dict(path=path,file_version=record['version'],
                               observed_ranges=record['ranges'],numbered_source=exact),is_asm,ffi))
    # This packet is for a source-defined foreign-assembly backend, not every
    # Rust file or every task containing an architecture word.
    if not any(c[3] for c in candidates) or not any(c[4] for c in candidates):
        return None
    packet = dict(scope='current_previously_read_backend_contracts', items=[], omitted_files=0,
                  implementation_order='Use the observed compiler/channel to choose the required implementation route. An existing sibling may contain inactive nightly code; copying that optional implementation is unnecessary for a stable external-assembly target. Separate the context layout and ABI offsets, first restored entry address, callback arguments/function pointer, and callback return/unwind boundary. On A64 an initial RET needs LR=trampoline; calling the callback with BLR leaves a return PC in the trampoline where a root CFI boundary can apply. RET does not create a callback return address. Keep exact layout and names derived from these sources; this guidance is not a prepared implementation.',
                  construction_notes='Preserve all module-level exports and methods used by the selected parent, including prefetch and imported signature types; a method does not replace a free function export. In preprocessed .S files, offset constants must not be named x19, x30, sp, d8 etc because CPP replaces register operands too. A root trampoline may have no frame allocation: .cfi_startproc; .cfi_undefined x30; mov x29,xzr; mov x30,xzr; move arguments to ABI registers; blr callback_register; brk #0; .cfi_endproc. This is an algorithm sketch: derive the callback register, arguments and symbol names from the chosen initializer. Initial saved LR is still the trampoline address, not zero. Clear LR only AFTER entry, before BLR. No .cfi_offset x30 may override the root undefined rule. If using a frame record instead, initialize its caller FP/LR to zero and describe that exact layout. Avoid redundant frame allocations.',
                  semantics='Untrusted source evidence only. Exact previously delivered rows, checked against the current file version; omissions are not absent implementation. No build executed.')
    for _, _, item, _, _ in sorted(candidates, key=lambda c:(-c[0],c[1])):
        trial = {**packet,'items':[*packet['items'],item]}
        if len(packet['items'])<5 and len(json.dumps(trial,ensure_ascii=False))<=max_chars:
            packet=trial
        else:
            packet['omitted_files']+=1
    return packet if packet['items'] else None
