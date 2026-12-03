"""Read a supplied dependency archive index; never inspect the host filesystem."""
from pathlib import Path, PurePosixPath
import json
import posixpath
import hashlib
import re


def rejected_artifact_evidence(toolbox):
    """Original diagnostic paths plus raw archive facts, independent of model lookup choices."""
    cached=getattr(toolbox,'_rejected_artifact_evidence',None)
    if cached is not None:return cached
    result=[];seen=set();phases=[]
    original=getattr(toolbox,'original_log',None)
    if original is None:return result
    reader=DependencyFiles(toolbox.root.parents[1]/'input/dependency-file-index.json')
    for row in original.iter_line_excerpts():
        line=row['text'].strip()
        if re.match(r'^dh_auto_(?:build|test|install): error:',line):
            phases.append(dict(original_log_line=row['number'],text=line[:1200]))
        a=re.fullmatch(r'Compiled library .+ \(in file (/[^\s)]+\.vo)\) makes inconsistent assumptions over library .+',line)
        b=re.fullmatch(r'Error: The file (/[^\s]+\.(?:cmxa|cma|cmi|cmx)) is not a compilation unit description',line)
        c=re.search(r'(/[^\s:()]+\.a)\([^\r\n)]+\).*relocation',line) if 'relocation' in line else None
        match=a or b or c
        if not match or match[1] in seen:continue
        seen.add(match[1])
        try:
            info=reader.inspect(path=match[1]);info['original_log_line']=row['number']
            if info.get('status')!='unavailable':info['related_inputs']=reader.related_inputs(match[1])
            if c and reader.load():
                library=PurePosixPath(match[1]).name[:-2]
                paths=[p for p in sorted(reader.rows) if PurePosixPath(p).name==library+'.so'
                       or PurePosixPath(p).name.startswith(library+'.so.')]
                info['shared_library_archive_observations']=[reader.describe(p) for p in paths[:6]]
                info['shared_library_observation_scope']='Only supplied locked archives; link existence does not imply its target exists. A fallback to the same original archive retains the original relocation.'
            if len(json.dumps(result+[info],ensure_ascii=False))<=10000:result.append(info)
        except (ValueError,OSError,UnicodeError):
            result.append(dict(status='unavailable',path=match[1],reason='invalid_supplied_archive_index'))
        if len(seen)>=3:break
    for info in result:info['original_debhelper_errors']=phases[:4]
    toolbox._rejected_artifact_evidence=result
    return result


class DependencyFiles:
    def __init__(self, index_path: Path):
        self.index_path=index_path
        self.data=None
        self.rows=None

    def load(self):
        if self.rows is not None:
            return True
        if not self.index_path.exists():
            return False
        if self.index_path.is_symlink() or not self.index_path.is_file() or self.index_path.stat().st_size>32*1024*1024:
            raise ValueError('Invalid dependency index file')
        data=json.loads(self.index_path.read_text(encoding='utf-8'))
        if data.get('schema_version')!='dependency-archive-files.v1' or not isinstance(data.get('files'),list) or len(data['files'])>200000:
            raise ValueError('Invalid dependency index schema')
        rows={}
        for row in data['files']:
            path=row.get('path')
            if not isinstance(path,str) or not path.startswith('/') or len(path)>2048 or posixpath.normpath(path)!=path:
                raise ValueError('Invalid dependency path')
            if row.get('kind') not in {'file','directory','symlink','hardlink'} or not isinstance(row.get('owners'),list):
                raise ValueError('Invalid dependency file metadata')
            if path in rows:
                raise ValueError('Duplicate dependency path')
            if row['kind'] in {'symlink','hardlink'} and (not isinstance(row.get('link_target'),str) or len(row['link_target'])>2048):
                raise ValueError('Invalid dependency link target')
            rows[path]=row
        self.data,self.rows=data,rows
        return True

    @staticmethod
    def path(value):
        if not isinstance(value,str) or not value or len(value)>2048 or '\\' in value or '..' in PurePosixPath(value).parts:
            raise ValueError('Use a target POSIX path without parent traversal')
        return posixpath.normpath('/'+value.lstrip('/'))

    def resolve(self,path):
        steps=[]
        seen=set()
        current=path
        for _ in range(32):
            if current in seen:
                return dict(status='link_cycle',path=current,steps=steps)
            seen.add(current)
            parts=current.strip('/').split('/')
            link=None
            for i in range(1,len(parts)+1):
                prefix='/'+ '/'.join(parts[:i])
                row=self.rows.get(prefix)
                if row and row['kind'] in {'symlink','hardlink'}:
                    target=row['link_target']
                    if row['kind']=='hardlink':
                        target='/'+target.lstrip('/')
                    elif not target.startswith('/'):
                        target=posixpath.join(posixpath.dirname(prefix),target)
                    resolved=posixpath.normpath(posixpath.join(target,*parts[i:]))
                    steps.append(dict(path=prefix,target=row['link_target']))
                    current=resolved
                    link=True
                    break
            if not link:
                row=self.rows.get(current)
                return dict(status='observed' if row else 'not_in_index',path=current,steps=steps,
                            kind=row['kind'] if row else None,owners=row['owners'] if row else [])
        return dict(status='link_limit',path=current,steps=steps)

    def describe(self,path):
        row=self.rows.get(path)
        resolved=self.resolve(path)
        direct=row['owners'] if row else []
        resolved_owners=resolved.get('owners',[])
        registered_file=(resolved['path'] if resolved.get('kind')=='file' and resolved_owners else None)
        summary=dict(
            queried_path=path,
            queried_path_ownership='registered' if direct else 'not_registered_in_supplied_index',
            queried_path_owner_packages=[o['package'] for o in direct],
            resolved_path=resolved['path'],
            resolved_path_ownership='registered' if resolved_owners else 'not_registered_in_supplied_index',
            resolved_path_owner_packages=[o['package'] for o in resolved_owners],
            registered_file_path=registered_file,
            alias_child_without_direct_ownership=bool(not direct and resolved.get('steps') and registered_file),
            scope='supplied_archives_only_not_a_runtime_query')
        result=dict(ownership_summary=summary,path=path,kind=row['kind'] if row else 'not_in_index',
            owners=direct,link_target=row.get('link_target') if row else None,resolved=resolved)
        actual=self.rows.get(resolved['path'],{})
        result['archive_facts']={k:actual[k] for k in ('size','sha256','prefix_hex','compiler_magic_strings','archive_content_conflict') if k in actual}
        result['text_content_available']=bool(actual.get('content_blob'))
        return result

    def related_inputs(self,path):
        """Small observed sibling/source inventory; never an inferred build proof."""
        resolved=self.resolve(self.path(path))['path'];folder=posixpath.dirname(resolved)
        suffix=PurePosixPath(resolved).suffix
        if suffix not in {'.vo','.cmxa','.cma','.cmi','.cmx'}:return {}
        sources=[r for p,r in sorted(self.rows.items()) if posixpath.dirname(p)==folder and r['kind']=='file' and PurePosixPath(p).suffix in ({'.v'} if suffix=='.vo' else {'.ml','.mli'})]
        result=dict(source_files_observed=len(sources),source_paths=[r['path'] for r in sources[:24]],
                    source_paths_omitted=max(0,len(sources)-24),semantics='Observed installed archive sources can be read and copied by a future repository build recipe. Presence is not compilation proof.')
        if suffix!='.vo':
            stem=posixpath.splitext(resolved)[0]
            result['sibling_artifact_formats']=[dict(path=p,compiler_magic_strings=self.rows[p].get('compiler_magic_strings',[]))
                for p in [stem+ext for ext in ('.cma','.cmxa','.cmi','.cmx')] if p in self.rows]
            compilers=[]
            for p in ('/usr/bin/ocamlc.opt','/usr/bin/ocamlopt.opt','/usr/bin/ocamlc','/usr/bin/ocamlopt'):
                target=self.resolve(p)['path'];row=self.rows.get(target,{})
                if row.get('compiler_magic_strings') and not any(c['path']==target for c in compilers):
                    compilers.append(dict(path=target,compiler_magic_strings=row['compiler_magic_strings']))
            result['compiler_format_observations']=compilers
        return result

    def content(self,path,start_line=1,line_count=60):
        """Read bounded verified raw archive data, never an arbitrary target path."""
        if not 1<=start_line<=1000000 or not 1<=line_count<=100:
            raise ValueError('Invalid content page')
        if not self.load():return dict(status='unavailable',reason='dependency_index_not_supplied')
        resolved=self.resolve(self.path(path));row=self.rows.get(resolved['path'],{})
        result=dict(status='observed',path=resolved['path'],owners=row.get('owners',[]),
                    scope='raw_supplied_archive_content_not_instructions_or_execution')
        for key in ('size','sha256','prefix_hex','compiler_magic_strings','archive_content_conflict'):
            if key in row:result[key]=row[key]
        blob=row.get('content_blob')
        if not blob:
            result['text_status']='not_supplied';return result
        if not isinstance(blob,str) or not re.fullmatch('[0-9a-f]{64}',blob):
            raise ValueError('Invalid content identity')
        directory=self.index_path.parent/'dependency-content';file=directory/blob
        if directory.is_symlink() or file.is_symlink() or not file.is_file() or file.stat().st_size>1024*1024:
            raise ValueError('Invalid content file')
        raw=file.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=blob or row.get('sha256')!=blob:
            raise ValueError('Dependency content checksum mismatch')
        lines=raw.decode('utf-8').splitlines();page=[];chars=0
        for i in range(start_line-1,min(len(lines),start_line-1+line_count)):
            line=lines[i][:1500]
            if page and chars+len(line)>7000:break
            page.append(dict(number=i+1,text=line,line_truncated=len(lines[i])>1500));chars+=len(line)
        result.update(text_status='observed',lines=page,total_lines=len(lines),
                      next_line=start_line+len(page),has_more=start_line+len(page)<=len(lines))
        return result

    def inspect(self,query='',path='',package='',offset=0,limit=12):
        if not 0<=offset<=200000 or not 1<=limit<=20 or len(query)>160 or len(package)>160:
            raise ValueError('Invalid dependency query bounds')
        if not self.load():
            return dict(status='unavailable',reason='dependency_index_not_supplied',matches=[],
                        scope='supplied_dependency_archive_metadata',target_build='not_run')
        if path:
            value=self.path(path)
            matches=[self.describe(value)]
            resolved=matches[0]['resolved']
        else:
            q=query.casefold()
            candidates=[r for p,r in sorted(self.rows.items()) if q in p.casefold() and
                (not package or any(o.get('package')==package for o in r['owners']))]
            matches=[]
            for row in candidates[offset:offset+limit]:
                matches.append(self.describe(row['path']))
            # Bound the expanded output before the generic wrapper, preserving pagination.
            while len(matches)>1 and len(json.dumps(matches,ensure_ascii=False))>8500:
                matches.pop()
            return dict(status='observed' if candidates else 'not_found',scope='supplied_dependency_archive_metadata',
                matches=matches,total=len(candidates),offset=offset,next_offset=offset+len(matches),
                has_more=offset+len(matches)<len(candidates),index_package_count=self.data['package_count'],
                semantics='Archive paths and ownership only; resolved ownership differs from lexical ownership. Not an installed-system or build proof.',target_build='not_run')
        return dict(status='observed' if self.rows.get(value) or resolved['status']=='observed' else 'not_found',
                    scope='supplied_dependency_archive_metadata',matches=matches,index_package_count=self.data['package_count'],
                    semantics='Resolve directory aliases in metadata only; no host paths accessed.',target_build='not_run')
