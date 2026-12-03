"""Distinct preprocessing consumers from complete original include-chain evidence."""
import re
from pathlib import PurePosixPath
from src.analysis.original_log import OriginalLog

def inspect_consumers(box):
    cached=getattr(box,'_preprocessor_consumers',None)
    if cached is not None:return cached
    original=box.original_log or OriginalLog.from_text(box.log,box.budget.check_time)
    roots={};current=None;chain=[];units={};macros=set();after_error=0
    for row in original.iter_line_excerpts():
        text=row['text'];n=row['number']
        m=re.search(r'In file included from (.+?):(\d+)',text)
        if m:
            current=dict(path=m[1],source_line=int(m[2]),log_line=n,text=text)
            chain=[current]
        else:
            continuation=re.search(r'^\s+from (.+?):(\d+)',text)
            if continuation:chain.append(dict(path=continuation[1],source_line=int(continuation[2]),log_line=n,text=text))
        if re.search(r'error:.*pasting.*(?:token|valid)',text):
            after_error=n+12
            if current and current['path'] not in roots:
                roots[current['path']]={**current,'error_log_line':n,'error':text}
            if current:
                for site in reversed(chain):
                    if not re.search(r'\.(?:c|cc|cpp|cxx|C)$',site['path']):continue
                    parts=PurePosixPath(site['path']).parts;resolved=None
                    for i in range(len(parts)):
                        relative='/'.join(parts[i:])
                        try:
                            if box.path(relative).is_file():resolved=relative;break
                        except (ValueError,OSError):continue
                    if resolved:
                        unit=units.setdefault(resolved,dict(path=resolved,source_line=site['source_line'],consumers=[]))
                        if not any(c['header']==current['path'] for c in unit['consumers']):
                            unit['consumers'].append(dict(header=current['path'],log_line=current['log_line'],error_log_line=n,source_line=site['source_line']))
                        break
        if n<=after_error:
            macros.update(re.findall(r'\b__[A-Za-z]\w*\b',text))
    report=dict(status='observed' if roots else 'not_applicable',consumers=list(roots.values()),
        translation_units=list(units.values()),translation_unit_count=len(units),
        consumer_count=len(roots),macro_tokens=sorted(macros),target_build='not_run',
        instruction='These are distinct table-expanding include consumers AND every project translation unit diagnosed in ORIGINAL errors. Deduplicated headers do not deduplicate the affected source files. A macro undef in one .cc/.cpp affects only that translation unit; cover all diagnosed units or the actual shared compile input. A .def/.inc can expand repeatedly: keep isolation through every affected consumer, or prove the expansion unreachable. Source evidence only.')
    box._preprocessor_consumers=report
    return report


def source_inclusion_possible(box,modified):
    """Defer if a modified source might be included, or bounded scan is incomplete."""
    from src.analysis.source_adapter import walk_files
    basenames={PurePosixPath(p).name for p in modified};count=0;size=0
    for file in walk_files(box.root):
        if file.suffix not in {'.c','.cc','.cpp','.cxx','.C','.h','.hpp','.hxx','.inc'}:continue
        count+=1
        if count>500:return True
        box.budget.check_time()
        try:text=box.read(file.relative_to(box.root).as_posix())
        except (ValueError,OSError,UnicodeError):return True
        size+=len(text)
        if size>2000000:return True
        for match in re.finditer(r'^\s*#\s*include\s+([^\n]+)',text,re.M):
            operand=re.match(r'["<]([^">]+)[">]',match[1])
            if not operand or PurePosixPath(operand[1]).name in basenames:return True
    return False


def scope_gaps(box,report):
    """Narrow scope omission when edits only affect other standalone units."""
    units=report.get('translation_units',[]);paths={u['path'] for u in units}
    modified=set(box.modified_paths());missing=paths-modified
    if len(paths)<2 or not modified or not missing or not modified<=paths:return []
    if source_inclusion_possible(box,modified):return []
    return [dict(type='original_preprocessor_translation_unit_uncovered',path=u['path'],line=u['source_line'],
        log_line=u['consumers'][0]['error_log_line'],scope='original_diagnostic_coverage',
        hint='This separate translation unit has ORIGINAL token-paste diagnostics and remains unchanged. The only changes are in other separately compiled source units, with no source inclusion found. Their local undef cannot protect this unit. Cover its full diagnosed include chain or change the real shared header/build input. This scope check does not run a preprocessor.')
        for u in units if u['path'] in missing]
