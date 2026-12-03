"""Bounded development evidence for dependency lookups and repository edits."""
import hashlib
import re

from src.tools.capabilities import WORKTREE_TOOLS


def replacement_arguments(arguments):
    """Compare exact submitted strings without storing source in the trace."""
    old, new = arguments.get('old_text'), arguments.get('new_text')
    if not isinstance(old, str) or not isinstance(new, str):
        return {'status': 'unavailable'}
    return {'old_chars': len(old), 'new_chars': len(new),
            'old_sha256': hashlib.sha256(old.encode('utf-8')).hexdigest(),
            'new_sha256': hashlib.sha256(new.encode('utf-8')).hexdigest(),
            'old_new_equal': old == new}


def text(value,limit=2048):
    if not isinstance(value,str):return None
    return ''.join(c for c in value if c.isprintable())[:limit]


def mappings(content):
    rows=[]
    total=unsupported=0
    for number,line in enumerate(content.splitlines(),1):
        body=line.split('#',1)[0].strip()
        if not body:continue
        parts=body.split()
        if len(parts)!=3 or parts[0] not in {'replace','deduplicate','embed','embed-weakdep'}:
            unsupported+=1
            continue
        total+=1
        if len(rows)<12:
            rows.append(dict(line=number,action=parts[0],source=text(parts[1],256),destination=text(parts[2],256),
                paths_truncated=len(parts[1])>256 or len(parts[2])>256))
    return dict(items=rows,total=total,omitted=max(0,total-len(rows)),unsupported_lines=unsupported)


def snapshot(toolbox,relative):
    try:
        target=toolbox.path(relative)
        result=dict(path=target.relative_to(toolbox.root).as_posix(),exists=target.is_file())
        if not target.is_file():return result
        content=toolbox.read(relative)
        result['sha256']=hashlib.sha256(content.encode('utf-8')).hexdigest()
        if target.suffix=='.linktrees':result['resource_mappings']=mappings(content)
        return result
    except (ValueError,OSError,UnicodeError,TypeError,AttributeError):
        return dict(status='unavailable',path=text(relative,256))


def begin_audit(toolbox,name,arguments):
    if name in WORKTREE_TOOLS:
        return snapshot(toolbox,arguments.get('path',''))
    return None


def finish_audit(toolbox,name,arguments,before,response,entry):
    """response is the JSON actually delivered after output compaction."""
    try:
        _finish_audit(toolbox,name,arguments,before,response,entry)
    except (ValueError,TypeError,KeyError,AttributeError,OSError):
        entry['development_audit']=dict(status='unavailable',reason='audit_format_error')


def _finish_audit(toolbox,name,arguments,before,response,entry):
    if name=='inspect_dependency_files':
        request={k:text(arguments.get(k,''),2048 if k=='path' else 160) for k in ('query','path','package')}
        request.update({k:arguments[k] for k in ('offset','limit') if isinstance(arguments.get(k),int)})
        request.update({k:arguments[k] for k in ('include_content','start_line','line_count') if k in arguments})
        returned=[]
        for row in response.get('matches',[])[:20]:
            summary=row.get('ownership_summary',{})
            returned.append({k:v for k,v in summary.items() if k in {
                'queried_path','queried_path_ownership','queried_path_owner_packages',
                'resolved_path','resolved_path_ownership','resolved_path_owner_packages',
                'registered_file_path','alias_child_without_direct_ownership','scope'}})
        entry['dependency_audit']=dict(request=request,status=response.get('status'),
            returned=returned,next_offset=response.get('next_offset'),has_more=response.get('has_more'),
            observation_source='exact_compacted_tool_response')
        entry['dependency_audit']['artifact_formats']=[dict(path=r.get('path'),compiler_magic_strings=r.get('archive_facts',{}).get('compiler_magic_strings',[])) for r in response.get('matches',[]) if r.get('archive_facts',{}).get('compiler_magic_strings')]
        entry['dependency_audit']['related_inputs']=response.get('related_inputs',{})
        if response.get('content'):
            content=response['content']
            entry['dependency_audit']['content_page']={k:content[k] for k in ('path','sha256','text_status','next_line','has_more') if k in content}
    elif name == 'inspect_dependency_source':
        request={k:text(arguments.get(k,''),500 if k=='path' else 160)
                 for k in ('source_package','source_version','query','path')}
        request.update({k:arguments[k] for k in ('offset','limit','start_line','line_count')
                        if isinstance(arguments.get(k),int)})
        entry['dependency_source_audit']=dict(request=request,status=response.get('status'),
            error_code=response.get('error_code'),source_text_logged=False,
            descriptor_sha256=response.get('provenance',{}).get('descriptor_sha256'))
    elif name in WORKTREE_TOOLS:
        after=snapshot(toolbox,arguments.get('path',''))
        known=before is not None and 'exists' in before and 'exists' in after
        changed=(before['exists']!=after['exists'] or before.get('sha256')!=after.get('sha256')) if known else None
        entry['edit_audit']=dict(before=before,after=after,
            applied=changed if entry['status']=='ok' else False,reported_applied=response.get('applied'),source_text_logged=False)
        if name == 'replace_text_group':
            entry['edit_audit']['groups'] = [replacement_arguments(item if isinstance(item,dict) else item.model_dump()) for item in arguments.get('replacements',[])][:32]
            entry['edit_audit']['replacement_count'] = response.get('replacement_count')
        if name == 'replace_text':
            entry['edit_audit']['replacement_arguments'] = replacement_arguments(arguments)
