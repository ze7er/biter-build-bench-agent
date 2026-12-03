"""Literal interface coverage and guarded, caller-authored grouped edits.

No ABI inference, target execution, regex patching, or case-specific templates.
"""
from collections import Counter
import hashlib
import json
from pathlib import PurePosixPath
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field
from src.analysis.source_adapter import walk_files, SourceCapabilityError
from src.tools.errors import ToolFailure


class TextReplacement(BaseModel):
    model_config = ConfigDict(extra='forbid')
    old_text: str = Field(min_length=1, max_length=12000)
    new_text: str = Field(max_length=12000)
    expected_count: int = Field(strict=True, ge=1, le=500)

class ScopeEvidence(BaseModel):
    model_config = ConfigDict(extra='forbid')
    path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)


def inventory(box, terms, prefix='', view='files', offset=0, limit=12):
    if not 1 <= len(terms) <= 6 or any(not t or len(t)>160 or '\n' in t for t in terms):
        raise ValueError('Use 1..6 distinct single-line literal terms, up to 160 characters each')
    if len(set(terms)) != len(terms) or view not in {'files', 'occurrences'} or not 0<=offset<=200000 or not 1<=limit<=20:
        raise ValueError('Invalid terms, view or pagination bounds')
    if prefix:
        box.path(prefix)  # Apply the same repository boundary as other tools.
    rows=[]; totals=Counter(); matched_files=0; scanned=0; skipped=0; ignored=0
    complete=True; identity=hashlib.sha256(); selected=[]
    suffixes={'.c','.h','.cc','.cxx','.cpp','.hpp','.hh','.rs','.in','.cmake','.mk','.py','.toml','.def','.inc'}
    try:
        for path in walk_files(box.root):
            box.budget.check_time()
            name=path.relative_to(box.root).as_posix()
            if not name.startswith(prefix):
                continue
            if path.suffix.lower() not in suffixes and path.name.lower() not in {'makefile','cmakelists.txt','rules'}:
                ignored+=1; continue
            try:
                content=box.read(name)
            except (ValueError,OSError,UnicodeError):
                skipped+=1;complete=False;continue
            scanned+=1
            digest=hashlib.sha256(content.encode()).hexdigest()
            identity.update(json.dumps([name,digest]).encode())
            counts=Counter(); occurrences=[]
            for number,line in enumerate(content.splitlines(),1):
                found={term:line.count(term) for term in terms if term in line}
                if not found:continue
                counts.update(found)
                if view=='occurrences':
                    # One row per matching line; counts retain repeated hits.
                    at=min(line.find(t) for t in found);start=max(0,at-80)
                    occurrences.append(dict(path=name,line=number,counts=found,text=line[start:start+360],
                        start_column=start+1,line_truncated=start>0 or len(line)>start+360,file_version=digest[:20]))
            totals.update(counts)
            if counts:
                matched_files+=1
                rows_for_file=[dict(path=name,counts=dict(counts),file_version=digest[:20])] if view=='files' else occurrences
                for row in rows_for_file:
                    if offset<=len(rows)<offset+limit:selected.append(row)
                    rows.append(None)  # Only exact totals and the requested page are retained.
    except SourceCapabilityError:
        complete=False
    result=dict(scope='repository_literal_interface_inventory',status='observed' if complete else 'partial',
        terms=terms,prefix=prefix,view=view,total=len(rows),counts=dict(totals),matched_files=matched_files,
        scanned_files=scanned,unreadable_files=skipped,ignored_non_source_files=ignored,
        scan_complete=complete,snapshot=identity.hexdigest(),offset=offset,items=selected,
        semantics='Literal text includes comments and disabled code. No declaration parsing, cfg/build reachability, ABI proof or target compilation. Check module/build selection independently.',target_build='not_run')
    while len(json.dumps(result,ensure_ascii=False))>11000 and len(selected)>1:selected.pop()
    result.update(returned=len(selected),next_offset=offset+len(selected),has_more=offset+len(selected)<len(rows))
    return result


def replace_group(box,path,replacements,file_version):
    if not 1<=len(replacements)<=32:
        raise ValueError('Use 1..32 explicit replacement groups')
    before=box.read(path)
    from src.build.source_patches import preflight_applied_patch_edit
    preflight_applied_patch_edit(box,path,before)
    digest=hashlib.sha256(before.encode()).hexdigest()[:20]
    if digest!=file_version:
        raise ToolFailure('group_edit_stale_source','Read the current file version before grouped editing.',
                          details={'path':path,'file_version':digest})
    spans=[];counts=[];items=[];mismatches=[]
    for index,raw in enumerate(replacements):
        item=TextReplacement.model_validate(raw) if isinstance(raw,dict) else raw
        old,new=item.old_text,item.new_text
        count=before.count(old)
        items.append(item)
        if count!=item.expected_count or old==new:
            mismatches.append(dict(replacement_index=index,match_count=count,expected_count=item.expected_count,
                code='no_text_change' if old==new else 'replacement_count_mismatch'))
    if mismatches:
        raise ToolFailure('group_edit_count_mismatch','No edit applied: every old_text must match its explicit expected_count and change text.',
            details={'path':path,**mismatches[0],'file_version':digest,'issues':mismatches},
            hint='Review every reported replacement index together; narrow old_text or correct each verified count in one retry. Do not merely fix the first group or assume all matches should change.')
    for item in items:
        old,new=item.old_text,item.new_text;count=before.count(old)
        start=0
        while True:
            at=before.find(old,start)
            if at<0:break
            spans.append((at,at+len(old),new));start=at+len(old)
        counts.append(count)
    spans.sort(key=lambda value:value[0])
    if any(a[1]>b[0] for a,b in zip(spans,spans[1:])):
        raise ToolFailure('group_edit_overlap','No edit applied: all old_text spans must be disjoint in the original file.',details={'path':path})
    after=before
    for start,end,new in reversed(spans):after=after[:start]+new+after[end:]
    # All normal cumulative policy, source alignment and lexical checks apply;
    # one write means a rejected group cannot leave a partially modified file.
    box.write(path,after)
    return dict(modified=path,applied=True,group_count=len(counts),replacement_count=sum(counts),
                counts=counts,file_version=hashlib.sha256(after.encode()).hexdigest()[:20],target_build='not_run')


def insert_at_anchor(box,path,anchor,text_to_insert,file_version,position='before'):
    before=box.read(path)
    from src.build.source_patches import preflight_applied_patch_edit
    preflight_applied_patch_edit(box,path,before)
    digest=hashlib.sha256(before.encode()).hexdigest()[:20]
    if digest!=file_version:
        raise ToolFailure('insert_stale_source','Read the current file version before inserting.',details={'path':path,'file_version':digest})
    if not anchor or len(anchor)>6000 or not text_to_insert.strip() or len(text_to_insert)>12000 or position not in {'before','after'}:
        raise ValueError('Use a nonempty unique anchor and insertion; position is before or after.')
    count=before.count(anchor)
    if count!=1:
        raise ToolFailure('insert_anchor_not_unique','No edit applied: choose an anchor occurring exactly once.',details={'path':path,'match_count':count})
    at=before.index(anchor)+(len(anchor) if position=='after' else 0)
    if (position=='before' and before[:at].endswith(text_to_insert)) or (position=='after' and before[at:].startswith(text_to_insert)):
        raise ToolFailure('no_text_change','The requested insertion is already adjacent to this anchor.',details={'path':path})
    box.write(path,before[:at]+text_to_insert+before[at:])
    return dict(modified=path,applied=True,inserted_chars=len(text_to_insert),
        file_version=hashlib.sha256(box.read(path).encode()).hexdigest()[:20],target_build='not_run')

def build_tools(box):
    def record_interface_boundary_review(path: str,lines: Annotated[list[int],Field(min_length=1,max_length=20)],
            reason: Annotated[str,Field(min_length=40,max_length=1400)],
            evidence: Annotated[list[ScopeEvidence],Field(min_length=1,max_length=4)]) -> dict:
        """仅在原始报错语句保留 i8 指针但当前接收方确实兼容时，登记逐行依据。

        先读当前参数行及接收方声明，解释为什么无需修改；不能用修改共享包装类或检查器零错误代替此处证据。
        是模型评估，不是编译通过；引用文件变化后失效。真正不匹配应修改源码。
        """
        from src.analysis.interface_boundary_review import record_review
        return record_review(box,path,lines,reason,evidence)

    def record_interface_scope(directory: str,selection: Literal['enabled','excluded'],
                               reason: Annotated[str,Field(min_length=30,max_length=1000)],
                               evidence: Annotated[list[ScopeEvidence],Field(min_length=1,max_length=4)]) -> dict:
        """登记同一构建的目录启用判断；先读配置原文，引用行范围，说明默认值、依赖条件和原日志覆盖参数。

        enabled 后核对该目录所有当前同因声明；excluded 必须有实际禁用依据，首个日志没显示不是排除证据。
        这是模型判断，不是 CMake 执行；证据文件改变后失效，未知不能假装排除。
        """
        from src.analysis.interface_scope import record_scope
        return record_scope(box,directory,selection,reason,evidence)

    def insert_text(path: str,anchor: Annotated[str,Field(min_length=1,max_length=6000)],
                    text_to_insert: Annotated[str,Field(min_length=1,max_length=12000)],
                    file_version: Annotated[str,Field(pattern=r'^[0-9a-f]{20}$')],
                    position: Literal['before','after']='before') -> dict:
        """在已读取文件的唯一锚点前/后插入自己编写的完整文本；只提供新增内容，不重复粘贴 old/new。

        用于兼容函数、include 或宏保护等。先核对正确作用域与当前 file_version。
        不生成实现，不执行代码；相同权限、版本校验及累计检查，一次写入，歧义/过期则不改。
        """
        return insert_at_anchor(box,path,anchor,text_to_insert,file_version,position)

    def inspect_interface_contracts(offset: Annotated[int,Field(ge=0,le=2000)]=0,
                                    limit: Annotated[int,Field(ge=1,le=12)]=8,
                                    path: str='',view: Literal['remaining','ledger']='remaining') -> dict:
        """分页读取原日志接口诊断覆盖和当前源码反例，包括原始 E0600 常量和同目录 C 声明/定义差异。

        所有记录来自当前输入；未修改文件不自动判错。按实际编译集合核对相关签名，不能只检查首个失败文件。
        这是静态证据，不执行构建，也不生成补丁；返回精确总数与 next_offset。
        """
        from src.analysis.interface_coverage import inspect
        report=inspect(box)
        if path:box.path(path)
        items=(box._interface_ledger_rows if view=='ledger' else
               report['issues']+report['related_signatures']+report['unchanged_original_sites'])
        if path:items=[r for r in items if r['path']==path]
        return {**{k:v for k,v in report.items() if k not in {'issues','related_signatures','unchanged_original_sites'}},
            'items':items[offset:offset+limit],'total':len(items),'offset':offset,
            'next_offset':offset+len(items[offset:offset+limit]),'has_more':offset+limit<len(items)}

    def inspect_interface_occurrences(
            terms: Annotated[list[str],Field(min_length=1,max_length=6)],
            prefix: str='',view: Literal['files','occurrences']='files',
            offset: Annotated[int,Field(ge=0,le=200000)]=0,
            limit: Annotated[int,Field(ge=1,le=20)]=12) -> dict:
        """按 1..6 个字面术语统计仓库源码的同族引用。files 分页列文件和数量，occurrences 分页列匹配行。

        查询 c_char、*const i8、函数名或宏名等当前接口事实；默认扫描源码/头文件/Rust/构建规则。
        保留精确总数与 next_offset，修改后重新查询；snapshot 改变表示清单基线变化。
        包括注释和禁用代码，不分析实际编译集合、不判断 ABI、不证明已修复。
        """
        return inventory(box,terms,prefix,view,offset,limit)

    def replace_text_group(path: str,
            replacements: Annotated[list[TextReplacement],Field(min_length=1,max_length=32)],
            file_version: Annotated[str,Field(pattern=r'^[0-9a-f]{20}$')]) -> dict:
        """单文件成组精确编辑：先 read_file，提交它的 file_version 和逐组 old_text/new_text/expected_count。

        所有匹配针对编辑前同一版本，不能相互重叠；数量/版本不符则整个文件不改。
        适合已经逐组确认语义的重复声明、调用或常量；禁止把不同 ABI 类型一律改为同一类型。
        与 replace_text 相同权限和累计检查，一次原子写入。无正则、无 shell、无自动修复模板。
        """
        return replace_group(box,path,replacements,file_version)

    def replace_read_lines(path: str, file_version: str,
                           start_line: Annotated[int, Field(ge=1)],
                           end_line: Annotated[int, Field(ge=1)],
                           replacement: Annotated[str, Field(max_length=18000)]) -> dict:
        """Replace previously read, complete numbered lines in the exact file version, using model-authored text. Empty text deletes the range."""
        relative = box.path(path).relative_to(box.root).as_posix()
        text = box.read(relative)
        from src.build.source_patches import preflight_applied_patch_edit
        preflight_applied_patch_edit(box,relative,text)
        sha = hashlib.sha256(text.encode()).hexdigest()
        if len(file_version) != 20 or sha[:20] != file_version:
            raise ToolFailure('stale_file_version','The file version no longer matches the read receipt.')
        lines = text.splitlines(keepends=True)
        delivered = {r['number'] for key, receipt in box.recent_reads.items()
                     if key[0] == relative and receipt['version'] == file_version
                     for r in receipt.get('delivered_rows',[]) if not r.get('line_truncated') and
                     lines[r['number']-1].rstrip('\r\n') == r['text']}
        if not (start_line <= end_line <= len(lines) and end_line-start_line < 120 and
                all(i in delivered for i in range(start_line,end_line+1))):
            raise ToolFailure('read_range_required','No current read receipt covers this complete range.')
        prior = ''.join(lines[start_line-1:end_line])
        if not prior or prior == replacement:
            raise ToolFailure('no_text_change','The proposed range does not change any bytes.')
        if replacement and not replacement.endswith('\n') and prior.endswith('\n'):
            replacement += '\r\n' if prior.endswith('\r\n') else '\n'
        if prior == replacement:
            raise ToolFailure('no_text_change','The proposed range does not change any bytes.')
        box.write(relative,''.join(lines[:start_line-1])+replacement+''.join(lines[end_line:]),expected_source_sha256=sha)
        return dict(path=relative, replaced_lines=[start_line,end_line],file_version=hashlib.sha256(box.read(relative).encode()).hexdigest()[:20])

    return dict(record_interface_boundary_review=record_interface_boundary_review,record_interface_scope=record_interface_scope,insert_text=insert_text,inspect_interface_contracts=inspect_interface_contracts,inspect_interface_occurrences=inspect_interface_occurrences,replace_text_group=replace_text_group,replace_read_lines=replace_read_lines)
