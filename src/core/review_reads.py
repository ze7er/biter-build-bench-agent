"""Fulfil bounded requests from the independent reviewer using read-only inputs."""
import hashlib
import json
from pathlib import PurePosixPath


def requested_excerpts(box, requests, remaining):
    if not isinstance(requests,list) or not 1<=len(requests)<=3:
        return [],['expected 1 to 3 requests']
    excerpts=[]
    missing=[]
    for index,request in enumerate(requests):
        if not isinstance(request,dict):
            missing.append('invalid request')
            continue
        path=request.get('path')
        anchor=request.get('anchor','')
        line=request.get('line',0)
        if (not isinstance(path,str) or not 1<=len(path)<=220 or not isinstance(anchor,str)
                or len(anchor)>150 or '\n' in anchor or type(line) is not int or not 0<=line<=1000000
                or not (anchor or line)):
            missing.append('invalid path, line or anchor')
            continue
        try:
            if path=='@log':
                log=box.original_log
                if anchor:
                    hits=log.search(anchor,limit=4)['matches']
                    if not hits:
                        raise ValueError
                    line=min((r['line'] for r in hits),key=lambda n:abs(n-line))
                page=log.read(max(1,line-5),15,max_chars=3500)
                rows=[dict(number=r['number'],text=r['text'][:350]) for r in page['lines']]
                side,version,total='original_log',log.version,page['total_lines']
            else:
                name=PurePosixPath(path)
                if (any(part.startswith('.') for part in name.parts) or
                        not (name.suffix.lower() in {'.c','.h','.cc','.cpp','.hpp','.l','.y','.py','.pyi','.pyx',
                            '.sh','.pl','.mk','.in','.am','.ac','.cmake','.cfg','.toml','.rst','.install','.patch'}
                            or name.name.lower() in {'makefile','rules','configure','cmakelists.txt','doxyfile','control','series'})):
                    raise ValueError
                source=box.read(path)
                lines=source.splitlines()
                if anchor:
                    hits=[n for n,s in enumerate(lines,1) if anchor in s]
                    if not hits:
                        raise ValueError
                    line=min(hits,key=lambda n:abs(n-line))
                if not 1<=line<=len(lines):
                    raise ValueError
                rows=[dict(number=n,text=lines[n-1][:350]) for n in range(max(1,line-10),min(len(lines),line+17)+1)]
                side,version,total='after',hashlib.sha256(source.encode()).hexdigest(),len(lines)
            if not rows:
                raise ValueError
        except (ValueError,OSError,UnicodeError):
            missing.append(path[:200]+' unavailable at requested location')
            continue
        excerpt=dict(excerpt_id=f'reviewer-read-{index+1}',path=path,side=side,file_version=version[:20],
                     start_line=rows[0]['number'],end_line=rows[-1]['number'],total_lines=total,lines=rows)
        cost=len(json.dumps(excerpt,ensure_ascii=False))+8
        if cost<=remaining:
            excerpts.append(excerpt)
            remaining-=cost
        else:
            missing.append(path[:200]+' exceeds remaining read budget')
    return excerpts,missing
