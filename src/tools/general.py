"""当前工作区绑定的src.tools工具；复用统一权限、预算与轨迹包装。"""
from __future__ import annotations

from typing import Annotated
from src.runtime.text_limits import DEFAULT_READ_LINES
from pydantic import Field
from typing import Literal
from src.runtime.text_limits import MAX_READ_LINES
from src.analysis.original_log import OriginalLog
from src.core.repair_progress import BLOCKER_KINDS, source_blocker
from src.tools.errors import ToolFailure
import hashlib
from src.analysis.source_adapter import walk_files
from src.tools.toolbox import FileRange, MAX_OUTPUT_CHARS

_BLOCKER_SCHEMA = {
    'properties': {
        'kind': {'type': 'string', 'enum': list(BLOCKER_KINDS)},
        'fact': {'type': 'string', 'minLength': 10, 'maxLength': 600},
        'log_line': {'type': 'integer', 'minimum': 1, 'maximum': 10_000_000},
        'log_quote': {'type': 'string', 'minLength': 1, 'maxLength': 250},
    },
    'required': ['kind', 'fact'],
    'additionalProperties': False,
}

def build_tools(self):
    def compare_scalar_paths(
            before: Annotated[list[str], Field(min_length=1, max_length=12)],
            after: Annotated[list[str], Field(min_length=1, max_length=12)],
            samples: Annotated[list[dict], Field(min_length=1, max_length=8)],
            result: Annotated[str, Field(pattern=r'^[A-Za-z_]\w{0,31}$')],
            evidence_paths: Annotated[list[str], Field(min_length=1, max_length=4)]) -> dict:
        """比较调用者建立的有限标量模型；不执行源码、不验证目标测试。

        before/after 各 1..12 条赋值，例如 ["int8_t t = x", "t = t && y", "out = !!t"]。
        支持数字、变量、括号、! && || == != < > <= >=、一元正负号；不支持函数/循环/算术。
        类型可选 bool,double,int8_t,uint8_t,int16_t,uint16_t,int32_t,uint32_t；
        signed/unsigned char 按显式 8 位模型处理；plain char 仅在转换结果 0..127 时确定，否则未知。
        samples 示例 [{"inputs":{"x":0,"y":1},"expected":1}]；期望值来自原始契约。
        相同 samples 输入两条路径。float 越界转换等平台行为返回 unknown，不猜测。
        未支持的混合 uint32 比较等类型提升返回未知。须按实际代码建模初始/重置路径、首值与下一次循环位置。
        evidence_paths 必须为读过的仓库文件。源码改变后比较失效，需重新核对模型。
        首次返回 sample_id；重查时在 sample 中传回该 ID，保留 inputs/expected。1 与 1.0 的期望值等价；输入的整数与浮点类型不同。
        若原样本事实有误，用同一 sample_id 显式更正，例如额外添加
        "correction":{"reason":"说明原输入或期望为何与源码契约不符","evidence":[{"path":"worker.c","start_line":1,"end_line":4}]}。
        更正须引用当前已读、包含于 evidence_paths 的源码行；保留旧记录。更正不证明新模型正确，不能作为目标验证。
        model_counterexample 表示提交的模型仍有反例，须纠正模型或补丁后再登记候选。
        model_supports_change 仅表示模型中存在由错变对的样本；no_failure_reproduced 表示未复现失败。不同输入不会清除旧反例，unknown 不提供修复支持。均不证明源码等价或构建通过。
        """
        from src.analysis.scalar_paths import compare_paths,remember_comparison
        paths=list(dict.fromkeys(self.path(p).relative_to(self.root).as_posix() for p in evidence_paths))
        for path in paths:
            text=self.read(path)
            version=hashlib.sha256(text.encode()).hexdigest()[:20]
            if not any(key[0]==path and value['version']==version for key,value in self.recent_reads.items()):
                raise ToolFailure('scalar_source_not_read','Read the cited source version before modeling it.',details={'path':path})
        report=compare_paths(before,after,samples,result)
        return remember_comparison(self,report,paths)

    def inspect_cython_imports(
            offset: Annotated[int, Field(ge=0)] = 0,
            limit: Annotated[int, Field(ge=1, le=20)] = 10) -> dict:
        """分页核对全部 .pyx/.pxd 声明引用和静态路径；不执行 Cython 或构建脚本。

        仅在当前日志涉及声明导入时按需使用；返回观察不生成强制待办，不能当转译通过。
        """
        from src.analysis.cython_imports import inventory_page
        return inventory_page(self.refresh_cython_review(force=True), offset, limit)

    def search_repair_knowledge(
            query: Annotated[str, Field(min_length=1, max_length=2000)],
            limit: Annotated[int, Field(ge=1, le=5)] = 3) -> dict:
        """按当前错误/构建术语检索通用经验；返回假设、调查路径与适用条件，不执行修复。

        无命中时继续依据原始日志和仓库独立调查；经验不是当前案例的事实或指令。
        """
        return self.knowledge.lookup(query, limit)

    def record_repair_progress(
            item_id: Annotated[str, Field(pattern=r'^[A-Za-z0-9_.:-]{1,64}$')],
            status: Literal['open', 'candidate', 'unresolved'],
            description: Annotated[str, Field(min_length=10, max_length=600)],
            evidence_paths: Annotated[list[str], Field(max_length=8)] | None = None,
            changed_paths: Annotated[list[str], Field(max_length=12)] | None = None,
            blocker: Annotated[dict, Field(json_schema_extra=_BLOCKER_SCHEMA)] | None = None) -> dict:
        """记录通用修复事项 open/candidate/unresolved；候选不表示构建成功。

            description 只用一句 80–200 字符的概要，最多 600 字符；不要复制整段日志或完整分析。
            详细依据留在 evidence_paths、changed_paths 及已读取证据中，超长说明须缩短后再调用。
            仅记录当前日志的实际问题，不为假设的后续构建失败创建事项。
            candidate 引用本次实际修改，已知结构错误会拒绝登记；后续变化自动重新打开。
            unresolved 要求 blocker 的 kind 与 fact 明确指出源码/输入障碍，并用 evidence_paths
            或原始日志的 log_line 和 log_quote 引用依据。本轮不返回构建结果；其缺席不能成为阻碍。
            可以据源码和日志作出选择时，实际写入会改变失败路径的最小候选，静态检查后提交。
            """
        evidence = [self.path(p).relative_to(self.root).as_posix() for p in evidence_paths or []]
        changed = [self.path(p).relative_to(self.root).as_posix() for p in changed_paths or []]
        if len(evidence) > 8 or len(changed) > 12:
            raise ToolFailure('repair_progress_paths_limit', 'Provide at most 8 evidence paths and 12 changed paths',
                details={'field': 'evidence_paths' if len(evidence) > 8 else 'changed_paths'})
        missing = [p for p in evidence if not self.path(p).is_file()]
        if missing and status != 'unresolved':
            raise ToolFailure('evidence_path_missing', 'Repository evidence path does not exist',
                details={'path': missing[0], 'field': 'evidence_paths'},
                hint='Cite existing repository files; planned new files are not existing evidence.')
        # 未解决事项不要求已经实现；计划路径仍校验边界，并明确列出未实现项而不冒充证据。
        unapplied = []
        checked_blocker = None
        if status == 'unresolved':
            evidence = [p for p in evidence if p not in missing]
            unapplied = [p for p in changed if p not in self.modified_paths()]
            changed = [p for p in changed if p not in unapplied]
            absent = [p for p in missing if not self.path(p).exists()]
            original_log = self.original_log or OriginalLog.from_text(self.log, self.budget.check_time)
            try:
                checked_blocker = source_blocker(blocker, evidence, absent, original_log)
            except ValueError as exc:
                # A rejected stop cannot erase a candidate or close a newly reported failure.
                if item_id not in self.repair_progress.records:
                    self.repair_progress.record(item_id, 'open', description, evidence, [], self.read, self.modified_paths())
                raise ToolFailure('source_blocker_required', str(exc), details={'field': 'blocker'},
                    hint='Use the current log and source to apply the best-supported behavior-changing repair, '
                         'inspect its diff and static checks, and record the candidate. A target run is not '
                         'available this round and is not a blocker.') from exc
        if status == 'candidate':
            if not changed or any(p not in self.modified_paths() for p in changed):
                raise ToolFailure('candidate_requires_edits', 'Candidate must cite actual modified paths',
                    details={'field': 'changed_paths'},
                    hint='Apply and inspect the repair first, or record status=unresolved without claiming a candidate.')
            current = self.check()
            source_review=current['current_failure_review'].get('source_model_review',{})
            if source_review.get('status') == 'changes_required':
                raise ToolFailure('candidate_source_review_required','Fresh source review needs correction or refresh before candidate registration.',
                    details={'status':source_review['status'],'findings':source_review.get('findings',[])},
                    hint='Trace the cited actual source and counterexample; correct the patch or explain the concrete evidence gap. Review is a model assessment, not a target test.')
            scalar=current['current_failure_review'].get('scalar_path_comparison',{})
            if scalar.get('status')=='model_counterexample':
                raise ToolFailure('candidate_scalar_model_counterexample',
                    'The submitted scalar model still contradicts its expected result. Correct the model or patch, or record unresolved.',
                    details={'counterexample_count':scalar.get('counterexample_count',0)},
                    hint='Use the same original inputs; verify source equivalence and rerun compare_scalar_paths after corrections.')
            if scalar.get('status') in {'stale','no_failure_reproduced'}:
                raise ToolFailure('candidate_scalar_review_required','Scalar comparison requires review before candidate registration.',
                    details={'status':scalar['status']},
                    hint='Recheck the cited source and pending inputs. A before model that already matches expected does not reproduce the reported failure; correct it or record unresolved.')
            blocking = current['issues']
            if blocking:
                contract_review = current.get('build_failure_contracts', {})
                contract_codes = {issue.get('code', issue.get('type'))
                                  for issue in contract_review.get('issues', [])}
                has_failure_contract = any(issue['type'] in contract_codes for issue in blocking)
                next_tool = ('inspect_build_failure_contracts' if has_failure_contract
                             else 'inspect_interface_contracts')
                raise ToolFailure('candidate_structural_issues',
                    'Candidate has known structural issues; correct them or record unresolved: ' +
                    ', '.join(i['type'] for i in current['issues'][:3]),
                    details={'issue_count_total':len(current['issues']),
                             'next_tool':next_tool,
                             'next_steps':contract_review.get('next_steps', [])[:6] if has_failure_contract else [],
                             'policy_codes': sorted({i['type'] for i in current['issues']})[:8],
                             'issues': [{**{key: issue[key] for key in
                                 ('path', 'line', 'hint', 'reason', 'symbol', 'name', 'provider', 'header',
                                  'selected_source', 'build_entry', 'include_chain') if key in issue},
                                 'code': issue['type']} for issue in current['issues'][:6]]},
                    hint=('This excerpt is not the complete issue list. Page ' + next_tool +
                          '; correct every current source contradiction, then rerun run_check. '
                          'A model assessment cannot override a demonstrated source contradiction.'))
        self.repair_progress.record(item_id, status, description, evidence, changed,
                                    self.read, self.modified_paths(), blocker=checked_blocker)
        if status == 'unresolved':
            record = self.repair_progress.records[item_id]
            record['unavailable_evidence_paths'] = missing
            record['unapplied_paths'] = unapplied
        result = self.repair_progress.summary(self.read, self.modified_paths())
        if missing or unapplied:
            result['unavailable_evidence_paths'] = missing
            result['unapplied_paths'] = unapplied
        return result

    def list_files(prefix: str = "", offset: int = 0, limit: int = 60) -> dict:
        """列出仓库相对路径，支持前缀过滤和分页；每次最多返回 120 项。"""
        if offset < 0 or not 1 <= limit <= 120:
            raise ValueError("invalid page")
        names = [p.relative_to(self.root).as_posix() for p in walk_files(self.root)]
        names = [p for p in names if p.startswith(prefix)]
        return {"paths": names[offset:offset + limit], "total": len(names), "offset": offset}

    def read_file(path: str = '',
                  start_line: Annotated[int, Field(strict=True, ge=1)] = 1,
                  max_lines: Annotated[int, Field(strict=True, ge=1, le=MAX_READ_LINES)] = DEFAULT_READ_LINES,
                  refresh: bool = False,
                  ranges: Annotated[list[FileRange], Field(min_length=1, max_length=4)] | None = None) -> dict:
        """按行读取一个片段，或用 ranges 一次读取至多4个独立片段，两种形式不混用。

            批量结果会给每个片段保留位置与 next_line，不会为塞进总上限而整片丢弃。
            同版本同范围再次读取给有界证据；确实需要精确原文时设 refresh=true。
            evidence_range 只包含实际返回的行，可用于当前工具要求的源码引用。
            单片最多120行；只读解决当前问题所需的证据。
            """
        if ranges is not None:
            if path or start_line != 1 or max_lines != DEFAULT_READ_LINES or refresh or not 1 <= len(ranges) <= 4:
                raise ToolFailure('invalid_read_batch', 'Use path OR 1..4 ranges, not both',
                    details={'field': 'ranges'}, hint='Pass ranges=[{path,start_line,max_lines}] for independent excerpts.')
            for entry in ranges:
                self.path(entry.path)
            allowance = (MAX_OUTPUT_CHARS - 1000) // len(ranges)
            previous_reads = self.recent_reads.copy()
            try:
                items = [self.read_fragment(entry.path, entry.start_line, entry.max_lines,
                                           entry.refresh, allowance) for entry in ranges]
            except (ValueError, OSError, UnicodeError):
                # 整批没有交给模型时，不能把前面读到的片段标成“已经提供”，否则重试看不到全文。
                self.recent_reads = previous_reads
                raise
            return {'scope': 'repository_read_batch', 'items': items, 'total': len(items)}
        if not path:
            raise ToolFailure('read_path_required', 'Provide path or ranges',
                details={'field': 'path'}, hint='Use a repository-relative path discovered in the evidence.')
        return self.read_fragment(path, start_line, max_lines, refresh, MAX_OUTPUT_CHARS)

    def search_code(query: str, prefix: str = "", offset: int = 0) -> dict:
        """字面搜索，每页最多30项且有总字符上限；按 next_offset 翻页。

        每行最多4000字符，超长行围绕命中返回窗口；start_column/end_column 是原行列号。
        line_truncated=true 表示还有未显示的同一行内容，可换具体 query 定位。
        """
        from src.analysis.source_windows import search_source
        return search_source(self, query, prefix, offset, MAX_OUTPUT_CHARS)

    def search_log(query: str, offset: int = 0, limit: int = 30, case_sensitive: bool = False) -> dict:
        """Search the COMPLETE original failure log for literal text, not just its summary.

            Match commands, files, symbols or messages in any build phase. Returns at
            most 30 bounded excerpts with ORIGINAL line numbers. Follow next_offset
            for match pages; use read_log near a hit for surrounding context. No path
            argument. The bound log is this invocation's supplied failure, including new official feedback when provided. Defaults to case-insensitive.
            """
        source = self.original_log if self.original_log is not None else OriginalLog.from_text(self.log, self.budget.check_time)
        result = source.search(query, offset, limit, case_sensitive)
        self.failure_evidence.observe(result)
        from src.analysis.repair_evidence import related_source
        if facts := related_source(self):
            result['related_source_observations'] = facts
        return result

    def read_log(start_line: int = 0, max_lines: int = 60) -> dict:
        """Read a bounded region of the COMPLETE original log, including unclassified lines.

            start_line=0 reads the tail; positive values are ORIGINAL 1-based line
            numbers. max_lines is 1..120; character limits may return fewer lines.
            Use actual start_line/next_line and total_lines to inspect nearby context.
            Locate the reported failure and necessary context; do not audit later
            stages or blindly page through the whole log. No file-path argument.
            """
        source = self.original_log if self.original_log is not None else OriginalLog.from_text(self.log, self.budget.check_time)
        result = source.read(start_line, max_lines)
        self.failure_evidence.observe(result)
        from src.analysis.repair_evidence import related_source
        if facts := related_source(self):
            result['related_source_observations'] = facts
        return result

    def replace_text(path: str, old_text: str, new_text: str,
                     failure_evidence_id: str = '', failure_quote: str = '') -> dict:
        """精确替换唯一匹配文本，写入前核对累计修改与原始诊断的字面冲突。

        可用 read_log/search_log 返回的 evidence_id 与 failure_quote 引用诊断；
        引文须逐字一致，推断与修改建议不能冒充原文。静态通过不证明构建成功。
        """
        if failure_evidence_id or failure_quote:
            self.failure_evidence.validate(failure_evidence_id, failure_quote)
        content = self.read(path)
        from src.build.source_patches import preflight_applied_patch_edit
        preflight_applied_patch_edit(self,path,content)
        count = content.count(old_text) if old_text else 0
        if not old_text or count != 1:
            from src.core.recovery import replacement_context
            normalized = self.path(path).relative_to(self.root).as_posix()
            self.failed_edit_context = replacement_context(self, normalized, content, old_text)
            raise ToolFailure('text_match_count', 'old_text must match exactly once',
                details={'path': self.path(path).relative_to(self.root).as_posix(),
                         'field': 'old_text', 'match_count': count,
                         'current_source': self.failed_edit_context},
                hint='Use details.current_source for current exact text and version; if needed reread only the missing range with refresh=true. Choose unique surrounding text; no fuzzy replacement is performed.')
        if old_text == new_text:
            from src.core.recovery import source_excerpt
            from src.tools.development_trace import replacement_arguments
            normalized = self.path(path).relative_to(self.root).as_posix()
            offset = content.index(old_text)  # The unique, nonempty match was checked above.
            line = content.count('\n', 0, offset) + 1
            end_line = content.count('\n', 0, offset + len(old_text) - 1) + 1
            self.failed_edit_context = source_excerpt(content, normalized, max(1, line - 3))
            raise ToolFailure('no_text_change', 'Replacement does not change the file',
                details={'path': normalized, 'field': 'new_text', 'line': line, 'end_line': end_line,
                         'match_count': 1, 'file_version': self.failed_edit_context['file_version'],
                         'replacement': replacement_arguments({'old_text': old_text, 'new_text': new_text}),
                         'current_source': self.failed_edit_context},
                hint='Nothing was written: new_text is identical to old_text. Use the current source and '
                     'a supported repair intent to supply genuinely different replacement text. If the '
                     'intended behavior change is not established, investigate that source question. '
                     'Do not make cosmetic or arbitrary edits merely to clear this error.')
        self.write(path, content.replace(old_text, new_text, 1))
        self.failed_edit_context = None
        return {"modified": path, 'file_version': hashlib.sha256(self.path(path).read_bytes()).hexdigest()[:20]}

    def create_file(path: str, content: str) -> dict:
        """创建不存在的文本文件；已有文件必须用 replace_text 精确编辑。"""
        if self.path(path).exists():
            raise ValueError("file already exists")
        self.write(path, content)
        return {"created": path, 'path': path, 'file_version': hashlib.sha256(self.path(path).read_bytes()).hexdigest()[:20]}

    def show_diff() -> str:
        """查看本次 Agent 已经实际应用的修改。"""
        return self.diff()

    def restore_snapshot(path: str, reference: Literal['this_invocation','released_before_agent']='this_invocation') -> dict:
        """Undo this invocation's edit, or explicitly revert a listed prior Agent change to hash-verified released bytes."""
        if self.active_edit != 'restore_snapshot':
            raise ToolFailure('model_edit_required', 'Restoring an edit requires a matching model action.')
        path = self.path(path).relative_to(self.root).as_posix()
        target = self.path(path)
        if reference=='released_before_agent':
            spec=getattr(self,'prior_agent_snapshots',{}).get(path)
            if not spec or not target.is_file() or target.stat().st_size>128000:
                raise ValueError('no verified prior Agent snapshot for this file')
            folder=self.root.parents[1]/'input/released-before-agent'
            original=folder/spec['released_sha256']
            if folder.is_symlink() or original.is_symlink() or not original.is_file() or original.stat().st_size>128000:
                raise ValueError('missing released snapshot')
            current, data=target.read_bytes(),original.read_bytes()
            starting=self.before.get(path,current)
            if path in self.before and current!=self.last_written.get(path):
                raise ValueError('file no longer matches the last authorized model edit')
            if (starting is None or hashlib.sha256(starting).hexdigest()!=spec['current_sha256'] or
                    hashlib.sha256(data).hexdigest()!=spec['released_sha256'] or b'\0' in data):
                raise ValueError('prior Agent snapshot digest does not match the release or the current file')
            data.decode('utf-8')
            if target.read_bytes()!=current:
                raise ValueError('file changed during restoration')
            self._atomic_write(target,data)
            self.before[path]=starting
            self.last_written[path]=data
            self.edit_revision+=1
            if self.hardware_plan:
                self.hardware_revision+=1
            return {'restored':path,'reference':reference,'released_sha256':spec['released_sha256']}
        if path not in self.before or path not in self.last_written:
            raise ValueError("no Agent-owned snapshot for path")
        if not target.is_file() or target.read_bytes() != self.last_written[path]:
            raise ValueError("external modification detected; restore refused")
        before = self.before[path]
        if before is None:
            target.unlink()
        else:
            self._atomic_write(target, before)
        del self.before[path]
        del self.last_written[path]
        self.edit_revision += 1
        if self.hardware_plan:
            self.hardware_revision += 1
        return {"restored": path}

    def run_check() -> dict:
        """回读受支持语法、符号、源码选择及登记的构建关系；不执行配置、编译或硬件测试。"""
        return self.check()
    return {'compare_scalar_paths': compare_scalar_paths, 'inspect_cython_imports': inspect_cython_imports, 'search_repair_knowledge': search_repair_knowledge, 'record_repair_progress': record_repair_progress, 'list_files': list_files, 'read_file': read_file, 'search_code': search_code, 'search_log': search_log, 'read_log': read_log, 'replace_text': replace_text, 'create_file': create_file, 'show_diff': show_diff, 'restore_snapshot': restore_snapshot, 'run_check': run_check}
