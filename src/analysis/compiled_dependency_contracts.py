"""Narrow metadata-only counterexample for already installed compiled libraries."""
import re
from src.analysis.original_log import OriginalLog

def strip_build_depends(text):
    return re.sub(r'(?m)^Build-Depends(?:-Arch|-Indep)?:[^\n]*(?:\n[ \t]+[^\n]*)*', '', text)

def gaps(box):
    if set(box.modified_paths()) != {'debian/control'}:
        return []
    old = box.before.get('debian/control')
    if not old:
        return []
    try:
        old = old.decode('utf-8')
        current = box.read('debian/control')
    except (UnicodeError, OSError, ValueError):
        return []
    if old == current or strip_build_depends(old) != strip_build_depends(current):
        return []
    source = box.original_log or OriginalLog.from_text(box.log, box.budget.check_time)
    for row in source.iter_line_excerpts():
        text = row['text'].strip()
        if (re.fullmatch(r'Compiled library .+\(in file /[^)]+\) makes inconsistent assumptions over library .+',text)
                or re.fullmatch(r'Error: The file /.+ is not a compilation unit description',text)):
            line = next((n for n,t in enumerate(current.splitlines(),1) if t.startswith('Build-Depends')),1)
            return [dict(type='compiled_dependency_metadata_only',path='debian/control',line=line,log_line=row['number'],
                hint='The original command rejected an already installed compiled library. The ONLY changes are dependency declarations; no source, producer, compiler or load path changes. In the provided fixed dependency environment, constraints neither rewrite that artifact nor rebuild it. Already satisfied bounds are ineffective, unavailable bounds introduce a prerequisite failure. Supply an actual supported input change or report unresolved; do not claim target build success.')]
    return []
