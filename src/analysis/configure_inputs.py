"""Collect configuration observations from paired logs and verified dependency inputs."""
import json
import re

from src.analysis.dependency_files import DependencyFiles
from src.analysis.locked_interface import observed


def observations(box, input_dir, previous):
    if (previous and not previous['exit_code']) or not (box.root/'debian/rules').is_file():
        return []
    reader=DependencyFiles(input_dir/'dependency-file-index.json')
    if not reader.load():
        return []
    signals=[]
    for row in box.original_log.iter_line_excerpts():
        line=row['text']
        if 'unexpected return code -11' in line or 'qemu-' in line or 'unmet build dependencies:' in line.lower():
            signals.append(line[:1400])
    log='\n'.join(signals)
    facts=[]
    if 'unexpected return code -11' in log and re.search(r'qemu-[\w-]+.*-cpu',log):
        facts.append('The user-mode emulator received SIGSEGV. Read the failing test, the guest program and the selected algorithm implementation. '
                     'Distinguish host and guest stacks, unsupported instructions, and shared test binaries with changed PIE policy. '
                     'Preserve the minimum emulated CPU and binary behavior. Use a targeted launch fix only when the source supports it. '
                     'Do not replace emulation with native execution or add retries or skips.')
    replay=input_dir/'emulated-test-controls.json'
    if previous and replay.is_file() and not replay.is_symlink() and replay.stat().st_size<32000:
        evidence=json.loads(replay.read_text())
        if all(evidence.get(k)==previous[k] for k in ('log_sha256','image_id')):
            counts=[]
            for trial in evidence.get('controls',[]):
                codes=trial['returncodes']
                counts.append((trial['label'],len(codes),codes.count(0),codes.count(-11)))
            facts.append('Independent emulator measurements (variant, total, passed, SIGSEGV): '+str(counts)+
                         '. original and guest-stack-64m use the actual failing executable; pie variants only relink it. '
                         'small-stack uses a 128 KiB guest stack. The failing invocation can pass on replay. '
                         'Investigate the current guest command, minimum CPU, large-stack algorithm documentation and thread/main-stack selection. '
                         'Where supported by source and controls, give documented large-stack guest computations explicit stack headroom only at that test launch. '
                         'Preserve CPU emulation, algorithm, checks and leak-test coverage. Do not skip, retry-until-pass or relax exit codes. '
                         'A small-stack SIGSEGV alone does not identify the exact fault in the full-suite process.')
    evidence=input_dir/'configure-probes.json'
    if previous and evidence.is_file() and not evidence.is_symlink() and evidence.stat().st_size<128000:
        payload=json.loads(evidence.read_text())
        case_id=json.loads((input_dir/'case.json').read_text()).get('case_id')
        if case_id and payload.get('case_id')==case_id and all(payload.get(k)==previous.get(k) for k in ('image_id','log_sha256','exit_code')):
            details=payload.get('diagnostics',[])
            facts.extend(str(d)[:1600] for d in details[:3])
    if 'unmet build dependencies:' in log.lower() and 'libssl-dev' in log:
        facts.append('Check the exact locked installed-package list, actual exported target properties, and whether the application uses development headers. A consumer-specific runtime link fallback must preserve version checks, real SONAME, all public compile definitions and enabled features. Never impersonate a complete OpenSSL SDK, mask an unresolved required dependency, or fabricate headers. Remove an unavailable Build-Depends only if the real consumer contract is independently satisfied.')
        for path in reader.rows:
            if not (path.endswith('Config.cmake') or path.endswith('Targets.cmake')):
                continue
            source=observed(reader,path)
            lines=[s for s in source.splitlines() if 'OpenSSL' in s or 'INTERFACE_COMPILE_DEFINITIONS' in s]
            if lines:facts.append(path+' '+str(lines[:4])[:1300])
    return facts
