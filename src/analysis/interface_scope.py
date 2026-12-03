"""Model-authored build-selection decisions with versioned source citations."""
import hashlib
from pathlib import PurePosixPath
from src.tools.errors import ToolFailure

def decision(box,directory):
    record=getattr(box,'_interface_scope_decisions',{}).get(directory)
    if not record:return None
    for path,expected in record['versions'].items():
        if not box.path(path).is_file() or hashlib.sha256(box.read(path).encode()).hexdigest()!=expected:
            return None
    return record

def record_scope(box,directory,selection,reason,evidence):
    from src.analysis.interface_coverage import original_sites,sibling_directories
    directory=box.path(directory).relative_to(box.root).as_posix()
    families=sibling_directories(box,original_sites(box))
    if directory not in families:raise ValueError('Choose a directory present in same_build_family_directories.')
    if selection not in {'enabled','excluded'} or not 30<=len(reason)<=1000 or not 1<=len(evidence)<=4:
        raise ValueError('Supply enabled/excluded, concrete configuration reasoning, and 1..4 read source ranges.')
    versions={};citations=[];build_fact=False
    for raw in evidence:
        row=raw.model_dump() if hasattr(raw,'model_dump') else raw
        path=box.path(row['path']).relative_to(box.root).as_posix()
        text=box.read(path);lines=text.splitlines();start=row['start_line'];end=row['end_line']
        if not 1<=start<=end<=len(lines) or end-start>=120:raise ValueError('Cite at most 120 existing lines per range.')
        digest=hashlib.sha256(text.encode()).hexdigest()
        if not any(k[0]==path and v['version']==digest[:20] and k[1]<=start and v.get('next_line',k[1])>end
                   for k,v in box.recent_reads.items()):
            raise ToolFailure('interface_scope_source_not_read','Read the exact current configuration range first.',details={'path':path})
        versions[path]=digest;citations.append(dict(path=path,start_line=start,end_line=end))
        build_fact |= PurePosixPath(path).name in {'CMakeLists.txt','rules','Makefile'} or path.endswith('.cmake')
    if not build_fact:raise ValueError('Selection requires build-configuration evidence, not just a source signature.')
    records=getattr(box,'_interface_scope_decisions',{})
    records[directory]=dict(selection=selection,reason=reason,evidence=citations,versions=versions,
        provenance='model_assessment_not_cmake_execution')
    box._interface_scope_decisions=records
    return dict(directory=directory,**records[directory],target_build='not_run')
