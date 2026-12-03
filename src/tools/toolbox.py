"""工具执行层：把模型的意图转换为有边界、可追踪的文件操作。

源码工具只收到相对于 repo 的路径；日志工具只读预先绑定的原始日志。
没有通用 shell，没有 Docker，也不能读取
环境变量。编辑使用首次修改前的快照，恢复只影响本次 Agent 自己触及的文件。
LangChain 可能并行执行同一轮工具，所以所有实际工具调用经过同一把锁。
"""
from __future__ import annotations

import ast
import difflib
import functools
import hashlib
import inspect
import json
import os
import re
import stat
import tempfile
import time
from pathlib import Path, PurePosixPath
from threading import RLock

from pydantic import BaseModel, ConfigDict, Field

from langchain.tools import tool

from src.runtime.budget import Budget
from src.analysis.original_log import OriginalLog
from src.analysis.current_failure_review import current_failure_review
from src.knowledge.retrieval import KnowledgeRetrieval
from src.analysis.cython_imports import inspect_imports as inspect_cython_imports
from src.domains.portability.investigation import source_findings
from src.build.make_configuration import inspect_make_configuration as inspect_make
from src.build.make_configuration import check_expectations
from src.build.shell_compatibility import inspect_shell_compatibility as inspect_shell
from src.build.autotools_selection import inspect_autotools_selection as inspect_autotools
from src.build.module_build import inspect_module_sources
from src.build.module_build import single_include
from src.tools.edit_policy import ProposedFileChange
from src.tools.edit_policy import review_file_changes
from src.domains.portability.policy import review_migration_changes
from src.domains.portability.policy import PORT_MNEMONIC
from src.core.repair_progress import RepairProgress
from src.domains.hardware.integration import inspect_backend_integration as inspect_backend
from src.domains.hardware.dependencies import analyze_backend_dependencies
from src.domains.hardware.dependencies import literal_target_defines as backend_literal_defines
from src.domains.hardware.sensors import review_sensor_contracts
from src.analysis.c_lexical import review_c_comments
from src.analysis.c_preprocessor import review_c_preprocessor
from src.build.autotools_wiring import review_autotools_flag_wiring
from src.domains.hardware.plan import plan_summary
from src.core.investigation import InvestigationMemory
from src.tools.capabilities import CORE, TOOL_GROUP, TEXT_EDIT_TOOLS, WORKTREE_TOOLS
from src.tools.errors import ToolFailure
from src.tools.errors import error_feedback
from src.tools.errors import trace_error
from src.domains.symbols.format import inspect_symbols
from src.domains.symbols.format import is_symbols_path
from src.domains.symbols.ledger import SymbolLedger
from src.domains.symbols.lto import inspect_maint_options
from src.domains.symbols.lto import scan_lto_commands
from src.analysis.source_adapter import EXCLUDED

# 文件处理上限统一管理；每次给模型的片段仍受 MAX_OUTPUT_CHARS 限制。
from src.runtime.text_limits import MAX_FILE_BYTES
from src.runtime.text_limits import DEFAULT_READ_LINES
from src.runtime.text_limits import MAX_READ_LINES
MAX_OUTPUT_CHARS = 16000
MAX_CHANGED_FILES = 32


def concise_plan_observation(plan: dict) -> dict:
    """工具回复不重复整份方案说明；内部仍保存完整原文和证据指纹。"""
    result = dict(plan)
    for field in ('data_flow', 'error_flow', 'build_selection', 'preserved_behavior'):
        value = result.get(field)
        if isinstance(value, str) and len(value) > 160:
            result[field] = value[:160] + ' [note shortened in tool reply]'
    return result


def concise_plan_execution(value: dict) -> dict:
    """Keep an exact actionable path and honest counts under context pressure."""
    result = dict(value)
    for field in ('missing_paths', 'modified_paths'):
        paths = list(value.get(field, []))
        result[field + '_count'] = value.get(field + '_count', len(paths))
        result[field] = paths[:2]
    result['next_action'] = {**value['next_action'], 'paths': value['next_action']['paths'][:1]}
    result['truncated'] = bool(value.get('truncated')) or any(len(value.get(field, [])) > 2 for field in ('missing_paths', 'modified_paths')) or len(value['next_action']['paths']) > 1
    while len(json.dumps(result, ensure_ascii=False)) > 4000 and (result['missing_paths'] or result['modified_paths']):
        (result['modified_paths'] if result['modified_paths'] else result['missing_paths']).pop()
        result['truncated'] = True
    return result


def concise_check_observation(report: dict) -> dict:
    """Bound the *whole* check reply without mutating its full stored report.

    Issues are ordered by kind, with exact totals and original JSON pointers.
    Nested coverage/review lists must shrink too: removing only top-level issues
    can leave a reply over budget, and must never abort an otherwise valid edit.
    Output limits affect evidence detail, never the underlying check verdict.
    """
    encode = lambda value: json.dumps(value, ensure_ascii=False)
    raw = encode(report)
    issues = report.get('issues', [])
    counts, examples, remaining = {}, [], []
    for index, issue in enumerate(issues):
        kind = issue.get('code', issue.get('type', 'unclassified')) if isinstance(issue, dict) else 'unclassified'
        kind = str(kind)
        (examples if kind not in counts else remaining).append((index, issue))
        counts[kind] = counts.get(kind, 0) + 1
    ordered = examples + remaining
    priority = ('status', 'scope', 'target_build', 'target_tests',
                'is_source_counterexample', 'source_counterexample', 'type', 'code', 'reason',
                'path', 'line', 'source_pointer', 'issue_count', 'issue_count_total',
                'unknown_count', 'unresolved', 'open', 'pending', 'required', 'supported',
                'source_model_review', 'branch_check', 'scalar_path_comparison',
                'symbol_completion', 'symbol_definition_ownership',
                'current_failure_review', 'candidate_obligations', 'build_failure_contracts',
                'repair_progress', 'symbol_coverage', 'changed_statement_coverage')

    def preview(value, *, depth, limit, text_limit, keys=24):
        if isinstance(value, str):
            return value if len(value) <= text_limit else value[:text_limit] + f' [omitted {len(value) - text_limit} chars]'
        if isinstance(value, list):
            return [preview(item, depth=depth - 1, limit=limit, text_limit=text_limit, keys=keys)
                    for item in value[:limit if depth >= 0 else 0]]
        if not isinstance(value, dict):
            return value
        selected = [key for key in priority if key in value]
        selected += [key for key in value if key not in selected]
        selected = selected[:keys]
        result, omissions = {}, {}
        for key in selected:
            item = value[key]
            result[key] = preview(item, depth=depth - 1, limit=limit, text_limit=text_limit, keys=keys)
            if isinstance(item, list) and len(result[key]) != len(item):
                omissions[key] = {'total': len(item), 'returned': len(result[key]),
                                  'omitted': len(item) - len(result[key])}
            if isinstance(item, str) and len(item) > text_limit:
                omissions[key] = {'original_chars': len(item), 'omitted_chars': len(item) - text_limit}
        if len(selected) < len(value):
            omissions['dictionary_keys'] = {'total': len(value), 'returned': len(selected),
                                             'omitted': len(value) - len(selected)}
        if omissions:
            result['_summary_omissions'] = omissions
        return result

    # Separate decision metadata prevents an aggressively shortened nested
    # preview from hiding e.g. changes_required beneath a source-review object.
    decisions = []
    def collect_decisions(value, pointer=''):
        if isinstance(value, dict):
            if isinstance(value.get('status'), str):
                entry = {'source_pointer': pointer + '/status', 'status': value['status']}
                for field in ('issues', 'findings', 'unknown'):
                    if isinstance(value.get(field), list):
                        entry[field + '_count'] = len(value[field])
                decisions.append(entry)
            for key, item in value.items():
                if isinstance(item, (dict, list)):
                    collect_decisions(item, pointer + '/' + str(key).replace('~', '~0').replace('/', '~1'))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                collect_decisions(item, pointer + '/' + str(index))
    collect_decisions(report)
    blockers = {'source_error', 'repair_incomplete', 'changes_required', 'confirmed_counterexample',
                'confirmed_source_contradiction', 'blocked', 'fail', 'failed', 'stale'}
    decisions.sort(key=lambda item: (item['status'] not in blockers,
                                    item['status'] in {'passed', 'clear', 'succeeded'},
                                    item['source_pointer'].count('/')))
    base = {'status': report.get('status'), 'target_build': report.get('target_build', 'not_run'),
            'truncated': True, 'issue_count_total': len(issues), 'issue_type_count_total': len(counts),
            'source_report_sha256': hashlib.sha256(raw.encode()).hexdigest(),
            'summary_semantics': 'Detail omitted from tool reply only; counts/status refer to the full check result. Unknown is not passed.',
            'issue_counts_by_type': {}, 'issues': [], 'decision_statuses': [],
            'blocking_decision_count_total': sum(item['status'] in blockers for item in decisions)}
    # Count/index information has priority over bulky evidence. In the extreme
    # case even category names exceed the budget, preserve aggregate totals and
    # explicitly account for every omitted category/instance.
    for kind, count in counts.items():
        base['issue_counts_by_type'][kind] = count
        if len(encode(base)) > MAX_OUTPUT_CHARS // 4:
            del base['issue_counts_by_type'][kind]
    base['issue_types_omitted'] = len(counts) - len(base['issue_counts_by_type'])
    base['issue_instances_in_omitted_types'] = sum(counts[k] for k in counts if k not in base['issue_counts_by_type'])
    for item in decisions:
        base['decision_statuses'].append(item)
        if len(encode(base)) > MAX_OUTPUT_CHARS // 3:
            base['decision_statuses'].pop()
    base['decision_statuses_omitted'] = len(decisions) - len(base['decision_statuses'])
    for index, issue in ordered:
        item = preview(issue, depth=3, limit=1, text_limit=320, keys=18)
        if not isinstance(item, dict):
            item = {'detail': item}
        item.update(source_pointer=f'/issues/{index}',
                    source_issue_sha256=hashlib.sha256(encode(issue).encode()).hexdigest())
        base['issues'].append(item)
        if len(encode(base)) > MAX_OUTPUT_CHARS * 2 // 3:
            base['issues'].pop()
            if isinstance(issue, dict):
                compact_issue = {key: preview(issue[key], depth=0, limit=0, text_limit=160, keys=4)
                                 for key in ('code', 'type', 'path', 'line', 'message', 'reason') if key in issue}
                compact_issue.update(source_pointer=f'/issues/{index}', source_issue_sha256=item['source_issue_sha256'],
                                     details_omitted=True)
                base['issues'].append(compact_issue)
                if len(encode(base)) > MAX_OUTPUT_CHARS * 2 // 3:
                    base['issues'].pop()
    base['issues_omitted'] = len(issues) - len(base['issues'])
    base['issue_inventory_complete'] = not base['issues_omitted']
    # Try progressively smaller nested previews while retaining familiar field
    # locations. Each attempt constructs fresh containers, including lists.
    details = {key: value for key, value in report.items() if key not in base and key != 'issues'}
    for depth, limit, text_limit, keys in ((5, 2, 240, 24), (3, 1, 120, 16), (2, 0, 80, 8)):
        result = {**preview(details, depth=depth, limit=limit, text_limit=text_limit, keys=keys), **base}
        if len(encode(result)) <= MAX_OUTPUT_CHARS:
            return result
    # Every full-report field still has a traceable pointer/hash above; a reply
    # consisting only of decision/index metadata is preferable to throwing.
    base['detail_fields_omitted'] = len(details)
    return base


class FileRange(BaseModel):
    """一次批量读取中的一个片段；字段约束直接呈现在模型的工具结构中。"""

    model_config = ConfigDict(extra='forbid', strict=True)
    path: str = Field(min_length=1, max_length=1000, description='Repository-relative ordinary text file')
    start_line: int = Field(default=1, ge=1, description='First line, numbered from 1')
    max_lines: int = Field(default=DEFAULT_READ_LINES, ge=1, le=MAX_READ_LINES, description='Bounded number of lines')
    refresh: bool = Field(default=False, description='Reread unchanged text when exact details are needed')


def compact_observation(value) -> tuple[str, int, bool]:
    """裁剪过长的工具结果，同时始终返回完整 JSON 和明确的截断标记。"""
    original = json.dumps(value, ensure_ascii=False)
    if len(original) <= MAX_OUTPUT_CHARS:
        return original, len(original), False
    if isinstance(value, dict) and all(key in value for key in ('checks', 'hardware_plan', 'repair_progress')):
        value = concise_check_observation(value)
        compacted = json.dumps(value, ensure_ascii=False)
        return compacted, len(original), True
    if isinstance(value, dict) and 'plan_execution' in value and 'next_step' in value:
        value = {**value, 'plan_execution': concise_plan_execution(value['plan_execution']),
                 'source_version_count': len(value.get('source_versions', {})), 'source_versions': {}, 'truncated': True}
        for field in ('implementation_paths', 'build_paths', 'evidence'):
            value[field + '_count'] = len(value.get(field, []))
            value[field] = value.get(field, [])[:1]
        compacted = json.dumps(value, ensure_ascii=False)
        if len(compacted) <= MAX_OUTPUT_CHARS:
            return compacted, len(original), True

    if isinstance(value, list):
        field, prefix = "items", {"total": len(value), "truncated": True}
    elif isinstance(value, dict):
        field = next((key for key in ("lines", "paths", "matches", "issues", "checked", "items") if isinstance(value.get(key), list)), None)
        prefix = {key: item for key, item in value.items() if key != field}
        prefix["truncated"] = True
        if field is None:
            # 目前没有无列表的大字典；明确报错，避免把半个 JSON 交给模型。
            raise ValueError("tool result cannot be compacted safely")
    elif isinstance(value, str):
        note = "\n[output truncated; inspect a smaller range]"
        low, high, best = 0, len(value), ""
        while low <= high:
            middle = (low + high) // 2
            candidate = json.dumps(value[:middle] + note, ensure_ascii=False)
            if len(candidate) <= MAX_OUTPUT_CHARS:
                best, low = candidate, middle + 1
            else:
                high = middle - 1
        return best, len(original), True
    else:
        raise ValueError("tool result cannot be compacted safely")

    sequence = value if isinstance(value, list) else value[field]
    low, high, best = 0, len(sequence), ""
    while low <= high:
        middle = (low + high) // 2
        candidate_data = {**prefix, field: sequence[:middle], "returned": middle}
        if field == "lines":
            candidate_data["next_line"] = sequence[middle - 1]["number"] + 1 if middle else value.get("start_line", 1)
            # 引用范围必须与最终可见片段一致，不能引用裁剪掉的行。
            if "evidence_range" in candidate_data:
                if middle:
                    candidate_data["evidence_range"] = {**candidate_data["evidence_range"],
                        "start_line": sequence[0]["number"], "end_line": sequence[middle - 1]["number"]}
                else:
                    candidate_data.pop("evidence_range")
        if field == "items" and prefix.get("scope") in {"architecture_dependency_clues", "platform_io_clues"} and middle < len(sequence):
            # offset 按文件计数；输出裁剪后从最后实际返回的文件继续，不能跳过隐藏项。
            candidate_data["next_offset"] = sequence[middle - 1]["file_index"] + 1 if middle else value["offset"]
            candidate_data["has_more"] = True
            candidate_data["status"] = value["status"] if middle else "output_truncated"
        if field == "matches" and middle < len(sequence):
            candidate_data["has_more"] = True
        candidate = json.dumps(candidate_data, ensure_ascii=False)
        if len(candidate) <= MAX_OUTPUT_CHARS:
            best, low = candidate, middle + 1
        else:
            high = middle - 1
    if not best:
        raise ValueError("tool result cannot fit output limit")
    return best, len(original), True


class Toolbox:
    """一次案例的工具集合、变更基线和脱敏轨迹；不会跨案例共享。"""

    def __init__(self, root: Path, log: str, budget: Budget, *, trace=None, save_edit_trace=None):
        self.root = root.resolve()
        self.log = log
        # log 留给诊断摘要；模型的日志查询使用独立绑定的完整原始文件。
        self.original_log: OriginalLog | None = None
        from src.analysis.repair_alignment import FailureEvidence
        self.failure_evidence = FailureEvidence()
        self.budget = budget
        self.before: dict[str, bytes | None] = {}
        self.current_failure_evidence: list[dict] = []
        self.current_source_paths: list[str] = []
        self.last_written: dict[str, bytes] = {}
        from src.tools.reviewed_candidates import CandidateReview
        self.candidate_review = CandidateReview()
        self.pending_model_edits = {}
        self.active_edit = None
        self.edit_revision = 0
        self.failed_edit_context = None
        from src.core.recovery import RepairRecovery
        self.recovery = RepairRecovery()
        self.recent_reads: dict[tuple[str, int, int], dict] = {}
        # 调查记录独立于被压缩的聊天历史；工具反馈和内层循环使用同一份有界记录。
        self.investigation = InvestigationMemory()
        self.trace: list[dict] = [] if trace is None else trace
        self.save_edit_trace=save_edit_trace
        self.knowledge = KnowledgeRetrieval(self.trace)
        self.cython_diagnostics = {'missing_modules': [], 'callback_mismatch': False}
        self.cython_review = None
        self.lock = RLock()
        self.symbol_ledger = SymbolLedger([])
        self.build_evidence = {}
        self.lto_evidence = scan_lto_commands(())
        self.symbol_tools_loaded = False
        self.lto_inspected_rules: str | None = None
        self.build_entries: dict = {}
        # 保存模型已经确认需保留的实现路径；检查时重新读取当前源码，不能靠旧结果通过。
        self.module_build_requirements: dict[str, list[str]] = {}
        self.module_build_forbidden: dict[str, list[str]] = {}
        self.rust_module_investigations: set[str] = set()
        self.make_target_expectations: dict[tuple, dict] = {}
        self.shell_investigations: set[str] = set()
        # 仅登记模型确认的配置假设；不自动把调查线索升级为错误。
        self.autotools_expectations: dict[tuple, dict] = {}
        # 目标来自案例元数据；绝不能用运行 Agent 的宿主机架构代替。
        self.target_arch: str | None = None
        self.target_os: str = ''
        self.source_arch: str | None = None
        self.architecture_priority_paths: list[str] = []
        self.repair_progress = RepairProgress()
        self.hardware_investigated = False
        self.backend_candidates: set[str] = set()
        self.backend_contracts: dict[str, dict] = {}
        self.hardware_plan: dict | None = None
        self.hardware_revision = 0
        self.simd_inspected = False
        self.imported_dependency_files = {}
        from src.tools.capabilities import ToolCapabilities
        self.capabilities = ToolCapabilities(self)

    def path(self, relative: str) -> Path:
        """校验每一级路径，不允许绝对路径、父目录、链接或保留目录。"""
        normalized = PurePosixPath(relative.replace("\\", "/"))
        if not normalized.parts or normalized.is_absolute() or any(p in EXCLUDED or p == ".." or ":" in p for p in normalized.parts):
            raise ToolFailure('repository_path_invalid', 'path must be a relative repository path',
                details={'field': 'path'}, hint='Use a repository-relative path; parent traversal and reserved directories are forbidden.')
        target = self.root
        for part in normalized.parts:
            target = target / part
            if target.is_symlink():
                raise ToolFailure('repository_symlink_forbidden', 'symbolic links are not editable/readable tools paths',
                    details={'field': 'path'}, hint='Use an ordinary repository file without following links.')
        if not target.resolve().is_relative_to(self.root):
            raise ToolFailure('repository_path_invalid', 'path escaped repository', details={'field': 'path'})
        return target

    def read(self, relative: str) -> str:
        """只读取大小受限的 UTF-8 普通文本；禁止读取设备、管道和二进制。"""
        path = self.path(relative)
        if not path.is_file():
            raise ValueError("file missing or not regular")
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            raise ValueError(f"file too large: {size} bytes; text limit is {MAX_FILE_BYTES} bytes")
        # 限长读取也防止检查大小后文件突然增长；不会一次读取任意大的文件。
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise ValueError(f"file grew beyond text limit: {MAX_FILE_BYTES} bytes")
        if b"\0" in data:
            raise ValueError("binary file is not supported")
        return data.decode("utf-8")

    def read_fragment(self, relative: str, start_line: int, max_lines: int,
                      refresh: bool, max_chars: int) -> dict:
        """按实际返回行生成可直接引用的范围；字符裁剪和缓存都保留准确位置。"""
        if start_line < 1 or not 1 <= max_lines <= MAX_READ_LINES:
            raise ToolFailure('invalid_read_range', 'invalid line range',
                details={'field': 'start_line' if start_line < 1 else 'max_lines'},
                hint=f'Use start_line>=1 and 1..{MAX_READ_LINES} max_lines; follow next_line when truncated.')
        target = self.path(relative)
        metadata = target.stat()
        key = (target.relative_to(self.root).as_posix(), start_line, max_lines)
        signature = (metadata.st_mtime_ns, metadata.st_size)
        previous = self.recent_reads.get(key)
        if not refresh and previous and previous['signature'] == signature:
            result = {'path': key[0], 'start_line': start_line, 'max_lines': max_lines,
                      'file_version': previous['version'], 'already_read': True,
                      'total_lines': previous['total_lines'], 'next_line': previous['next_line'],
                      'truncated': previous['truncated'],
                      'evidence_excerpt': previous['excerpt'],
                      'hint': 'Unchanged range was already read. Use retained evidence; set refresh=true for exact text needed by a new question or edit.'}
            if previous.get('evidence_range'):
                result['evidence_range'] = dict(previous['evidence_range'])
            # 批次大小可能改变字符预算；超限时重新提供精确片段，而不隐去引用边界。
            if len(json.dumps(result, ensure_ascii=False)) <= max_chars:
                return result
        text = self.read(relative)
        version = hashlib.sha256(text.encode('utf-8')).hexdigest()[:20]
        lines = text.splitlines()
        result = {'path': key[0], 'start_line': start_line, 'max_lines': max_lines,
                  'file_version': version, 'total_lines': len(lines), 'lines': []}
        requested_end = min(len(lines), start_line - 1 + max_lines)

        def update_range():
            # 仅引用确实交给模型的行；空片段绝不伪造证据。
            rows = result['lines']
            next_line = rows[-1]['number'] + 1 if rows else start_line
            result.update(returned=len(rows), next_line=next_line, truncated=next_line <= requested_end)
            if rows:
                result['evidence_range'] = {'path': key[0], 'start_line': rows[0]['number'],
                                            'end_line': rows[-1]['number']}
            else:
                result.pop('evidence_range', None)

        update_range()
        from src.runtime.text_limits import MAX_SOURCE_LINE_CHARS
        for index in range(start_line - 1, requested_end):
            row = {'number': index + 1, 'text': lines[index][:MAX_SOURCE_LINE_CHARS]}
            if len(lines[index]) > MAX_SOURCE_LINE_CHARS:
                row['line_truncated'] = True
            result['lines'].append(row)
            update_range()
            # 把最终分页与引用元数据一起计入输出长度，避免多报未返回的行。
            if len(json.dumps(result, ensure_ascii=False)) > max_chars:
                if len(result['lines']) == 1:
                    # A long first line must not make a batch fragment unable to
                    # advance. Fit its prefix with exact JSON overhead accounted.
                    row['line_truncated'] = True
                    low, high = 0, len(row['text'])
                    while low < high:
                        middle = (low + high + 1) // 2
                        row['text'] = lines[index][:middle]
                        if len(json.dumps(result, ensure_ascii=False)) <= max_chars:
                            low = middle
                        else:
                            high = middle - 1
                    row['text'] = lines[index][:low]
                    break
                result['lines'].pop()
                update_range()
                break
        if len(json.dumps(result, ensure_ascii=False)) > max_chars:
            raise ValueError('read metadata cannot fit output limit; use a shorter path or smaller batch')
        excerpt = [{'number': row['number'], 'text': row['text'][:240]}
                   for row in result['lines'][:4]]
        self.recent_reads.pop(key, None)
        self.recent_reads[key] = {'signature': signature, 'version': version, 'excerpt': excerpt,
                                  'delivered_rows': [dict(row) for row in result['lines']],
                                  'total_lines': len(lines), 'next_line': result['next_line'],
                                  'truncated': result['truncated'],
                                  'evidence_range': result.get('evidence_range')}
        if len(self.recent_reads) > 128:
            self.recent_reads.pop(next(iter(self.recent_reads)))
        observed = '\n'.join(row['text'] for row in result['lines'])
        self.knowledge.observe_source(relative, observed, start_line)
        return result

    def write(self, relative: str, text: str, *, expected_source_sha256: str | None = None) -> None:
        """检查完整候选后原子替换；既保留用户初始状态，也检查并发修改。"""
        if self.active_edit not in TEXT_EDIT_TOOLS and not (
                self.active_edit == 'review_repair_candidate' and expected_source_sha256 is not None):
            raise ToolFailure('model_edit_required', 'A repair requires a model edit or approval of an exact candidate.')
        path = self.path(relative)
        relative = path.relative_to(self.root).as_posix()
        if path.suffix.lower() in {".dsc", ".changes", ".buildinfo"}:
            raise ValueError("source package metadata requires a verified package adapter")
        data = text.encode("utf-8")
        if b"\0" in data or len(data) > MAX_FILE_BYTES:
            raise ValueError("replacement is binary or too large")
        current = path.read_bytes() if path.is_file() else None
        if current and self.active_edit in TEXT_EDIT_TOOLS:
            from src.analysis.repair_evidence import edit_contradiction
            conflict = edit_contradiction(self,relative,current.decode('utf-8',errors='replace'),text)
            if conflict:
                raise ToolFailure('source_contract_conflict',conflict['reason'],details=conflict)
        if self.active_edit in TEXT_EDIT_TOOLS and relative.startswith('debian/patches/'):
            from src.build.source_patches import effective_edit_preview
            preview = effective_edit_preview(self,relative,current,text)
            if preview:
                raise ToolFailure('edit_targets_applied_patch',
                    'This released patch is already applied. Editing only its metadata does not change the source used by this invocation.',
                    details=preview)
        if expected_source_sha256 is not None and (
                current is None or hashlib.sha256(current).hexdigest() != expected_source_sha256):
            raise ToolFailure('stale_candidate', 'Source changed after preview. Request a fresh candidate.')
        self.candidate_review.check_text_edit(self.active_edit, relative, current, data)
        if current and path.suffix in {'.c','.h'}:
            from src.analysis.generated_member import guarded_literal_replacement
            macro=guarded_literal_replacement(current.decode('utf-8'),text)
            if macro:
                raise ValueError("This edit replaces an existing backend-dependent member selector in shared source with one literal layout. Retain ->"+macro+" or implement branches covering both types.")
        if relative in self.last_written and current != self.last_written[relative]:
            raise ValueError("file changed outside this Agent; refusing to overwrite")
        if relative not in self.before:
            if len(self.before) >= MAX_CHANGED_FILES:
                raise ValueError("changed file limit reached")
        # 用首次快照检查累计变化，防止拆成多次编辑绕过规则检查。
        baseline = self.before.get(relative, current)
        old_text = baseline.decode("utf-8") if baseline is not None else None
        pending = ProposedFileChange(relative, path, old_text, text)
        from src.analysis.repair_alignment import alignment
        peers_for_alignment = [ProposedFileChange(name, self.path(name),
            self.before[name].decode('utf-8') if self.before[name] is not None else None,
            self.read(name)) for name in self.modified_paths() if name != relative]
        alignment_report = alignment([*peers_for_alignment, pending], self.failure_evidence)
        self.trace.append({'event': 'prewrite_alignment', 'path': relative,
                           'status': alignment_report['status'], 'issues': alignment_report['issues'][:4]})
        if alignment_report['issues']:
            raise ToolFailure('failure_edit_mismatch', 'The proposed edit contradicts an observed failure literal.',
                details={'path': relative, 'issues': alignment_report['issues'][:4]},
                hint='Use the original diagnostic spelling and its actual source; a similar option is not the same token. No edit was applied.')
        structure = review_c_preprocessor([pending], check_time=self.budget.check_time)
        if structure['issues']:
            raise ToolFailure('c_preprocessor_rejected',
                'The complete proposed file has unbalanced conditional directives.',
                details={'issues': structure['issues'][:6]},
                hint='Submit one complete edit with matching #if/#else/#endif boundaries. Use a grouped replacement when both ends change; no edit was applied.')
        target_defines = self.literal_target_defines() if path.suffix.lower() in {'.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh'} else {}
        # 便宜且确定的词法错误在首次写入前反馈，避免把坏文件交给后续调查。
        lexical = review_c_comments([pending], self.target_arch,
            extra_defines=target_defines, check_time=self.budget.check_time)
        if lexical['issues']:
            raise ToolFailure('c_lexical_rejected', 'C/C++ comment boundary rejected: ' +
                ', '.join(issue['type'] for issue in lexical['issues'][:3]),
                details={'issues': [{'path': issue['path'], 'line': issue['line'],
                                    'code': issue['type'], 'hint': issue['hint']} for issue in lexical['issues'][:6]]},
                hint='Correct the reported comment delimiters before retrying. Strings and raw strings are handled separately; do not remove functional code.')
        issues = review_file_changes([pending], target_arch=self.target_arch, check_time=self.budget.check_time,
                                     target_defines=target_defines)
        # 新增兼容头可能与先前改过的硬件文件组成空实现；跨已修改 C 文件再核对。
        # 不重新对大符号表运行全文差异，非 C 文件不参加此检查。
        c_suffixes = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"}
        if path.suffix.lower() in c_suffixes:
            peers = [ProposedFileChange(name, self.path(name),
                         before.decode("utf-8") if before is not None else None, self.read(name))
                     for name, before in self.before.items()
                     if name != relative and Path(name).suffix.lower() in c_suffixes and self.path(name).is_file()]
            if peers:
                issues.extend(review_migration_changes([*peers, pending], self.target_arch, self.budget.check_time,
                                                       extra_defines=target_defines)['issues'])
        if issues:
            raise ToolFailure('repair_policy_rejected',
                "repair policy rejected: " + "; ".join(i["code"] + ": " + i["reason"] for i in issues[:3]),
                details={'path': relative, 'policy_codes': sorted({i['code'] for i in issues})[:8],
                         'issues': [dict(code=i['code'],path=i.get('path',relative),
                                         line=i.get('line'),field=i.get('symbol') or i.get('callee'),
                                         stub_kind=i.get('stub_kind')) for i in issues[:8]]},
                hint='Review the named rules and affected callers; preserve real functionality instead of retrying the same edit.')
        if expected_source_sha256 is not None and path.read_bytes() != current:
            raise ToolFailure('stale_candidate', 'Source changed during write checks. Request a fresh preview.')
        self._atomic_write(path, data)
        self.before.setdefault(relative, current)
        self.last_written[relative] = data
        self.edit_revision += 1
        # Editing never creates historical-domain audit tasks. Optional tool
        # observations can be refreshed explicitly when the current error needs it.
        if self.hardware_plan:
            self.hardware_revision += 1

    def _atomic_write(self, path: Path, data: bytes) -> None:
        """同目录临时文件确保 rename 原子性；保留已有文件的执行权限。"""
        if self.active_edit not in WORKTREE_TOOLS:
            raise ToolFailure('model_edit_required', 'Writing the worktree requires a matching model action.')
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
        descriptor, raw_path = tempfile.mkstemp(prefix=".bb-edit-", dir=path.parent)
        temporary = Path(raw_path)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
            temporary.chmod(mode)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)

    def literal_target_defines(self) -> dict:
        """独立提取无条件的字面 -D/-U，不让未知对象选择掩盖已知宏。

        配置仍是静态假设。不同现存入口给出矛盾定义时留空，不能拼成虚构的编译命令。
        """
        views = []
        for entry in ('Makefile', 'Makefile.in'):
            if not self.path(entry).is_file():
                continue
            try:
                values = backend_literal_defines(self.read(entry))
            except (OSError, ValueError, UnicodeError):
                views.append({})
                continue
            # 旧的真假视图不能区分“已定义为 0”和“未定义”，此处只传布尔事实。
            # 依赖检查自身保存 defined 状态和值，仍能正确处理 -DFLAG=0。
            views.append({name: value for name, value in values.items() if type(value) is bool})
        if not views:
            return {}
        return {name: value for name, value in views[0].items() if all(view.get(name) == value for view in views)}

    def hardware_plan_summary(self) -> dict:
        """按需查看方案及其证据版本，不生成完成门槛。"""
        summary = plan_summary(self.hardware_plan, self.hardware_revision,
                               lambda p: self.path(p).is_file(), self.read)
        return summary

    def plan_execution_summary(self, *, compact=False, summary=None, modified=None) -> dict:
        """Implementation facts and a next action; presence never closes a task."""
        plan = self.hardware_plan
        if plan is None:
            return {'scope': 'registered_plan_execution', 'status': 'not_planned', 'stage': 'investigation',
                    'task_status': 'not_recorded', 'missing_paths': [], 'modified_paths': [],
                    'next_action': {'kind': 'establish_plan', 'paths': [],
                                    'instruction': 'Establish the root cause, interfaces and build evidence before planning edits.'},
                    'target_build': 'not_run'}
        summary = summary if summary is not None else self.hardware_plan_summary()
        modified = set(self.modified_paths() if modified is None else modified)
        paths = list(dict.fromkeys(plan['implementation_paths'] + plan['build_paths']))
        missing = [p for p in paths if not self.path(p).is_file()]
        changed = [p for p in paths if p in modified]
        record = self.repair_progress.records.get('hardware_backend', {})
        task = record.get('status', 'not_recorded')
        if task == 'unresolved':
            status, stage, kind = 'blocked', 'blocked', 'resolve_or_report_blocker'
            action_paths = record.get('unavailable_evidence_paths', []) or record.get('evidence_paths', []) or paths
            instruction = ('The registered task is unresolved. Address its concrete blocker with evidence, '
                           'or retain the unresolved result; do not invent a repair to clear the item.')
        elif task == 'candidate':
            status, stage, kind = 'candidate_unverified', 'candidate_review', 'review_candidate'
            action_paths = record.get('changed_paths', [])
            instruction = 'The applied candidate is model-assessed and unverified; do not claim a target build or official success.'
        elif missing:
            status = 'in_progress' if changed else 'planned_not_implemented'
            stage, kind, action_paths = 'implementation_pending', 'implement_missing_paths', missing
            instruction = ('Implement the missing registered files using the cited interfaces and real data flow; '
                           'then connect frontend dispatch and target build selection. Do not add empty placeholders. '
                           'If implementation needs evidence, name the exact gap and read only that range, '
                           'or record hardware_backend as unresolved with a concrete blocker.')
        elif not changed:
            status, stage, kind, action_paths = 'planned_not_implemented', 'implementation_pending', 'inspect_planned_connections', paths
            instruction = ('Inspect the specific frontend and build connection described by the plan, and apply '
                           'the evidence-backed correction. Existing files need not all change. If no safe '
                           'implementation is established, record hardware_backend as unresolved and explain why.')
        else:
            status, stage, kind, action_paths = 'in_progress', 'integration_review', 'review_integration', paths
            instruction = ('Finish frontend dispatch, target build selection and error propagation. File existence '
                           'alone is not integration. Inspect the diff, refresh the final plan, run_check, then '
                           'record hardware_backend candidate or a concrete unresolved blocker.')
        result = {'scope': 'registered_plan_execution', 'status': status, 'stage': stage,
                  'task_id': 'hardware_backend', 'task_status': task, 'plan_status': summary['status'],
                  'missing_paths': missing, 'modified_paths': changed,
                  'frontend_interfaces': plan['frontend_interfaces'],
                  'next_action': {'kind': kind, 'paths': list(dict.fromkeys(action_paths)), 'instruction': instruction},
                  'review_suggestions': ['frontend_dispatch', 'target_build_selection', 'error_propagation', 'final_source_check'],
                  'completion_gate': False,
                  'target_build': 'not_run', 'semantics': 'registered_plan_and_file_facts_not_semantic_or_build_proof'}
        if task == 'unresolved':
            result['blocker'] = record.get('description', '')[:240]
        return concise_plan_execution(result) if compact else result

    def backend_integrity_reports(self, changes=None) -> list[dict]:
        """对累计硬件迁移只做一次依赖与测量契约检查，不按登记组重复扫描。

        明确的源码证据进入 issues；无法求值的构建或条件只保留 limitations。
        before 来自首次修改快照，因此分多次编辑也不能抹掉原有依赖来源。
        """
        modified = self.modified_paths()
        if not self.hardware_investigated or not modified:
            return []
        if changes is None:
            changes = [ProposedFileChange(name, self.path(name),
                self.before[name].decode('utf-8') if self.before[name] is not None else None,
                self.read(name)) for name in modified]
        defines = self.literal_target_defines()
        reports = []
        reviews = (
            ('backend_dependency_isolation', lambda: analyze_backend_dependencies(
                self.root, self.read, self.target_arch, modified_paths=modified,
                before=self.before, target_os=self.target_os, extra_defines=defines,
                check_time=self.budget.check_time)),
            ('hwmon_sensor_contracts', lambda: review_sensor_contracts(
                self.root, self.read, changes, self.target_arch,
                extra_defines=defines, check_time=self.budget.check_time)),
        )
        for scope, review in reviews:
            try:
                reports.append(review())
            except (ValueError, OSError, UnicodeError) as exc:
                # 读取范围或语法不支持不能伪装为源码错误，也不能使候选检查整体崩溃。
                reports.append({'scope': scope, 'status': 'unavailable', 'issues': [],
                    'limitations': [{'reason': type(exc).__name__}], 'review_hints': []})
        return reports

    def modified_paths(self) -> list[str]:
        """只报告与运行开始时不同的文件；撤销到原值不计为修改。"""
        return sorted(p for p, before in self.before.items() if (self.path(p).read_bytes() if self.path(p).is_file() else None) != before)

    def diff(self) -> str:
        """差异用于模型自查，正式补丁仍由比赛平台生成。"""
        parts = []
        for relative in sorted(self.modified_paths(), key=lambda p: p in self.imported_dependency_files):
            old = (self.before[relative] or b"").decode("utf-8")
            new = self.read(relative)
            if self.imported_dependency_files.get(relative) == hashlib.sha256(new.encode()).hexdigest():
                parts.append(f"Imported upstream dependency: {relative} sha256={self.imported_dependency_files[relative]}\n")
                continue
            parts.extend(difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile="a/" + relative, tofile="b/" + relative))
        return "".join(parts)[:MAX_OUTPUT_CHARS]


    def build_failure_contracts(self):
        from src.analysis.failure_contracts import inspect
        return inspect(self)

    def symbol_progress_context(self):
        from src.analysis.failure_contracts import has_symbol_failure
        if not has_symbol_failure(self):
            return None
        from src.domains.symbols.progress import symbol_repair_plan, compact_symbol_plan
        return compact_symbol_plan(symbol_repair_plan(self))

    def ensure_symbol_evidence(self):
        """Load current-log symbol data only when a symbol tool is requested."""
        if self.symbol_tools_loaded or self.symbol_ledger.records:
            return
        from src.domains.symbols.ledger import missing_symbols
        source = self.original_log or OriginalLog.from_text(self.log, self.budget.check_time)
        with source._open() as stream:
            records = missing_symbols(stream, self.budget.check_time)
        self.symbol_ledger = SymbolLedger(records, self.target_arch)
        self.symbol_ledger.reconcile_existing_optional(self.read)
        with source._open() as stream:
            self.lto_evidence = scan_lto_commands(stream, self.budget.check_time)
        self.symbol_tools_loaded = True

    def symbol_coverage(self) -> dict:
        """回读候选后汇总覆盖情况；有候选仍不代表目标构建已经通过。"""
        def owned_read(path):
            # 标签可以跨多次正常工具编辑保留；外部修改不能沿用 Agent 的决定。
            data = self.path(path).read_bytes()
            if path in self.last_written and data != self.last_written[path]:
                raise ValueError("candidate changed outside this Agent")
            return self.read(path)
        self.symbol_ledger.refresh(owned_read, self.modified_paths())
        return self.symbol_ledger.summary()

    def lto_only_rules_edit(self) -> bool:
        """Compare actual before/after lines and verify that only the LTO opt-out was added."""
        baseline = self.before.get("debian/rules")
        if baseline is None:
            return False
        try:
            before = baseline.decode("utf-8")
            after = self.read("debian/rules")
            original = inspect_maint_options(before)
            current = inspect_maint_options(after)
            if original['status'] != 'passed' or original['setting'] == 'disabled':
                return False
            if current['status'] != 'passed' or current['setting'] != 'disabled':
                return False
            # Compare the existing lines and options after removing the single
            # opt-out, allowing it in a new assignment or an existing options list.
            candidates = []
            for line_number, line in enumerate(after.splitlines(keepends=True)):
                if not re.match(r'^\s*(?:export\s+)?DEB_BUILD_MAINT_OPTIONS\s*(?:\+=|:=|=)', line):
                    continue
                for match in re.finditer(r'(?<!\S)optimize=-lto(?=\s|$)', line):
                    candidates.append((line_number, match))
            if len(candidates) != 1:
                return False
            line_number, match = candidates[0]
            lines = after.splitlines(keepends=True)
            line = lines[line_number]
            remaining = line[:match.start()].rstrip(' \t') + line[match.end():]
            if re.fullmatch(r'\s*(?:export\s+)?DEB_BUILD_MAINT_OPTIONS\s*\+=\s*', remaining):
                del lines[line_number]
                if ''.join(lines).splitlines() == before.splitlines():
                    return True
            lines = after.splitlines(keepends=True)
            lines[line_number] = remaining
            return ''.join(lines) == before
        except (ValueError, OSError, UnicodeError):
            return False

    def validate_symbol_evidence(self, path: str, start: int, end: int, reason: str) -> dict:
        """只验证引用存在、范围合理；缺失原因和 optional 适用性仍由模型判断。"""
        if not 20 <= len(reason.strip()) <= 1200:
            raise ValueError("explain source/build evidence in 20..1200 characters")
        lines = self.read(path).splitlines()
        if start < 1 or end < start or end > len(lines) or end - start >= 120:
            raise ValueError("provide an existing evidence range of 1..120 lines")
        if not any(line.strip() for line in lines[start - 1:end]):
            raise ValueError("evidence range must not be empty")
        return {"path": self.path(path).relative_to(self.root).as_posix(),
                "start_line": start, "end_line": end, "reason": reason,
                "semantics": "model_assessed"}

    def refresh_cython_review(self, *, force=False):
        """Explicit optional inspection; never creates repair-progress obligations."""
        if not force:
            return self.cython_review
        from src.analysis.cython_imports import log_evidence
        source = self.original_log or OriginalLog.from_text(self.log, self.budget.check_time)
        self.cython_diagnostics = log_evidence(source.iter_line_excerpts())
        self.cython_review = inspect_cython_imports(self.root, self.read, self.cython_diagnostics,
                                                   check_time=self.budget.check_time)
        return self.cython_review

    def cython_review_summary(self):
        if self.cython_review is None:
            return None
        report = self.cython_review
        return {key: report[key] for key in ('scope', 'status', 'signature', 'total', 'cython_translation', 'target_build')} | {
            'issues': report['issues'][:4], 'issue_count': len(report['issues']),
            'limitations': report['limitations'][:3], 'limitation_count': len(report['limitations']),
            'next_tool': 'inspect_cython_imports', 'inventory_offset': 0}

    def check(self) -> dict:
        """检查受支持的文本语法及模型登记的构建关系，不启动目标构建。

        unsupported 表示没有可用检查；passed 也只代表这里列出的语法检查。
        所有情况 target_build 都明确为 not_run，避免把局部检查冒充修复成功。
        """
        checked, issues, scopes = [], [], []
        from src.analysis.repair_evidence import patch_issues
        issues.extend(patch_issues(self))
        modified = self.modified_paths()
        from src.analysis.documentation_review import candidate_issue as review_document_source, diagram_source_evidence, graph_build_contracts
        graph_evidence=diagram_source_evidence(self,modified)
        from src.analysis.documentation_sources import python_input_evidence
        inputs=python_input_evidence(self,modified)
        if inputs:
            scopes.append(dict(scope='documentation_input_and_output_facts',sources=inputs))
        if graph_evidence:
            scopes.append(graph_evidence)
        document_issue = review_document_source(self)
        if document_issue:
            issues.append(document_issue)
        issues.extend(graph_build_contracts(self,modified))
        if getattr(self, 'default_only_native_provider', False):
            from src.analysis.python_provider_selector import retained_all_versions
            if retained_all_versions(self.read('debian/control')):
                issues.append({'path':'debian/control', 'type':'native_provider_abi_not_selected',
                               'hint':'The actual Build-Depends still selects every interpreter, including one excluded by the required provider. Review the working tree against the target observations.'})
        from src.analysis.failure_contracts import has_symbol_failure
        if has_symbol_failure(self):
            self.ensure_symbol_evidence()
        incomplete = False
        from src.analysis.check_registry import check_artifact
        for relative in modified:
            artifact = check_artifact(relative, self.read)
            checked.extend(artifact['checked'])
            issues.extend(artifact['issues'])
            scopes.extend(artifact['scopes'])
            incomplete |= artifact['incomplete']
        from src.build.source_patches import review_source_patches
        source_patches = review_source_patches(self)
        checked.extend(source_patches['checked'])
        issues.extend(source_patches['issues'])
        if source_patches['status'] != 'not_applicable':
            scopes.append({k:v for k,v in source_patches.items() if k not in {'checked','issues'}})
            incomplete |= source_patches['status'] == 'unsupported'
        # 再检查实际落盘的累计变化；即使写入入口被绕过，也不能把空实现当成正常候选。
        from src.analysis.interface_coverage import inspect as inspect_interfaces
        interface_report = inspect_interfaces(self)
        issues.extend(interface_report['issues'])
        if interface_report['status'] != 'not_applicable':
            scopes.append({k:v for k,v in interface_report.items() if k not in {'issues','related_signatures','unchanged_original_sites'}})
        from src.build.module_build import inspect_constructor_usage
        for path in modified:
            if PurePosixPath(path).name == 'Build.PL' and self.path(path).is_file():
                issues.extend(inspect_constructor_usage(path, self.read(path)))
        from src.build.backend_paths import inspect_backend_paths
        backend_paths = inspect_backend_paths(self.root, [
            (p, self.before[p].decode('utf-8') if self.before[p] is not None else None, self.read(p))
            for p in modified if self.path(p).is_file()], self.target_arch, self.log)
        if backend_paths['items']:
            scopes.append({k: v for k, v in backend_paths.items() if k != 'issues'})
            issues.extend(backend_paths['issues'])
        migration_changes = [ProposedFileChange(name, self.path(name),
                                 self.before[name].decode("utf-8") if self.before[name] is not None else None,
                                 self.read(name)) for name in modified]
        from src.analysis.repair_alignment import alignment, changed_coverage
        alignment_report = alignment(migration_changes, self.failure_evidence)
        issues.extend(alignment_report['issues'])
        statement_coverage = changed_coverage(migration_changes, checked)
        incomplete |= statement_coverage['status'] == 'partial'
        from src.analysis.perl_quotes import review_perl_quotes
        perl_quotes = review_perl_quotes(migration_changes, self.budget.check_time)
        issues.extend(perl_quotes['issues'])
        if perl_quotes['checked']:
            scopes.append({k:v for k,v in perl_quotes.items() if k not in {'issues','checked'}})
        target_defines = self.literal_target_defines()
        structure = review_c_preprocessor(migration_changes, check_time=self.budget.check_time)
        issues.extend(structure['issues'])
        if structure['checked']:
            scopes.append({key: structure[key] for key in ('scope', 'status', 'limitations', 'full_c_syntax')})
            incomplete |= structure['status'] == 'unavailable'
        lexical = review_c_comments(migration_changes, self.target_arch,
            extra_defines=target_defines, check_time=self.budget.check_time)
        issues.extend(lexical['issues'])
        if lexical['checked']:
            scopes.append({key: lexical[key] for key in ('scope', 'status', 'limitations', 'full_c_syntax')})
            incomplete |= lexical['status'] == 'unavailable'
        migration = review_migration_changes(migration_changes, self.target_arch, self.budget.check_time,
                                             extra_defines=target_defines)
        issues.extend({**{k: v for k, v in item.items() if k != 'code'}, 'type': item['code']}
                      for item in migration['issues'])
        if migration['checked'] or migration['skipped']:
            scopes.append({k: v for k, v in migration.items() if k not in {'issues', 'checked'}})
            incomplete |= migration['status'] == 'unavailable'
        # 仅在相关文件被修改后复查，不给无关测试/链接案例增加扫描工作。
        configs = set(self.module_build_requirements)
        configs.update(p for p in modified if PurePosixPath(p).name == 'Build.PL' and self.path(p).is_file())
        for config in sorted(configs):
            base = PurePosixPath(config).parent
            if not any(PurePosixPath(p).is_relative_to(base) for p in modified):
                continue
            report = inspect_module_sources(self.root, config, self.read,
                                            self.module_build_requirements.get(config, []),
                                            check_time=self.budget.check_time,
                                            forbidden_sources=self.module_build_forbidden.get(config, []))
            # required_sources 是模型依据源码选择的检查目标，不是程序发现的完整 API 集。
            scopes.append({"path": config, "scope": "module_build_source_selection",
                           "status": report["status"], "selected_count": report["total"],
                           "reason": report.get("reason"), "required_sources": report["required_sources"],
                           "forbidden_sources": report["forbidden_sources"],
                           "api_completeness": "not_checked", "target_build": "not_run"})
            incomplete |= report["status"] != "supported"
            if report['status'] != 'supported':
                # An incomplete scan cannot disprove absence, but a concrete
                # missing literal remains actual evidence.
                issues.extend(i for i in report['issues'] if i['type'] in {
                    'module_build_source_path_missing', 'wrapper_include_missing'})
            from src.build.module_build import source_inventory
            selected = source_inventory(self.root, config, self.read, self.budget.check_time).get('selected', {})
            known = set(self.current_source_paths) | {key[0] for key in self.recent_reads}
            from src.domains.portability.policy import target_line_activity
            from src.domains.portability.architecture import normalize_architecture
            for path in sorted(set(selected) & known)[:16]:
                if self.path(path).stat().st_size > 128000:
                    continue
                for number, line, active in target_line_activity(self.read(path), normalize_architecture(self.target_arch),
                                                                self.budget.check_time, extra_defines=target_defines):
                    if active is True and re.match(r'\s*#\s*error\b', line):
                        issues.append({'path': path, 'line': number, 'type': 'selected_source_rejects_target',
                                       'config': config, 'selected_by': selected[path], 'directive': line.strip(),
                                       'hint': 'This known source is still selected and its target #error is active. Adding a portable file does not remove recursive directory selection. Exclude the incompatible optional input or provide a real target-compatible branch while retaining required providers.'})
            if report["status"] == "supported":
                issues.extend(report["issues"])
                checked.append(config)
                # 检查新增的简单 wrapper 本身是否进入源码扫描范围。
                for path in modified:
                    if self.before.get(path) is not None or not path.endswith(".c") or not PurePosixPath(path).is_relative_to(base):
                        continue
                    if single_include(self.read(path)) is not None and path not in selected:
                        issues.append({"path": path, "type": "new_wrapper_not_selected"})
        if any(p.endswith('.rs') for p in modified):
            from src.build.rust_inputs import inspect_rust_inputs
            for path in modified:
                if path.endswith('build.rs') and self.path(path).is_file():
                    report = inspect_rust_inputs(self.root, self.read, path, self.target_arch, self.log)
                    scopes.append({k: v for k, v in report.items() if k != 'issues'})
                    issues.extend(report['issues'])
            from src.domains.portability.rust_modules import inspect_rust_modules
            module_paths = set(self.rust_module_investigations)
            selected_rs = set()
            # A target gate edit must not hide an already-read configured-out
            # provider. No repository walk or full-crate analysis is involved.
            architecture_edit = any(re.search(r'target_arch|Unsupported architecture|target\.split', self.read(p))
                                    for p in modified if p.endswith('.rs') and self.path(p).is_file())
            if architecture_edit:
                known = set(self.current_source_paths) | {key[0] for key in self.recent_reads}
                module_paths.update(p for p in sorted(known)[:80] if p.endswith('.rs') and self.path(p).is_file())
            for path in sorted(module_paths)[:32]:
                report = inspect_rust_modules(self.root, self.read, path, self.target_arch, self.target_os)
                scopes.append({k: v for k, v in report.items() if k not in {'items', 'issues'}})
                issues.extend(report['issues'])
                incomplete |= report['status'] == 'unavailable'
                for item in report.get('items', []):
                    if item.get('active') is True:
                        selected_rs.update(item.get('selected_files', []))
            from src.domains.portability.rust_features import inspect_rust_features
            for path in sorted(selected_rs & set(modified)):
                report = inspect_rust_features(path, self.read(path), self.log)
                scopes.append({k: v for k, v in report.items() if k != 'issues'})
                issues.extend(report['issues'])
        assembly_changes = {p: self.read(p) for p in modified
                            if p.endswith(('.S', '.s', '.asm')) and self.path(p).is_file()}
        if assembly_changes:
            from src.domains.portability.context_assembly import inspect_context_assembly, inspect_a64_operands
            operand_report = inspect_a64_operands(assembly_changes, self.target_arch, self.budget.check_time)
            scopes.append({k: v for k, v in operand_report.items() if k != 'issues'})
            issues.extend(operand_report['issues'])
            known = set(self.current_source_paths) | {key[0] for key in self.recent_reads}
            known_asm = {p: self.read(p) for p in sorted(known)[:80]
                         if p.endswith(('.S', '.s', '.asm')) and self.path(p).is_file()}
            # A previously inspected sibling can leave the recent-read cache.
            # Read only the immediate implementation family of a changed asm
            # file, with an explicit file/byte bound; never walk the repository.
            siblings = set()
            for path in assembly_changes:
                siblings.update(p.relative_to(self.root).as_posix() for p in self.path(path).parent.iterdir()
                                if p.suffix in {'.S', '.s', '.asm'} and p.is_file() and not p.is_symlink())
            for path in sorted(siblings)[:16]:
                self.budget.check_time()
                if self.path(path).stat().st_size <= 128000:
                    known_asm.setdefault(path, self.read(path))
            report = inspect_context_assembly(assembly_changes, known_asm, self.target_arch)
            scopes.append({k: v for k, v in report.items() if k != 'issues'})
            issues.extend(report['issues'])
            from src.domains.portability.context_initialization import inspect_context_initialization
            rust_sources = {p: self.read(p) for p in modified if p.endswith('.rs') and self.path(p).is_file()
                            and self.path(p).stat().st_size <= 128000}
            initial = inspect_context_initialization(assembly_changes, rust_sources, report)
            scopes.append({k: v for k, v in initial.items() if k != 'issues'})
            issues.extend(initial['issues'])
        # 只复查模型主动登记的静态关系；未解析的配置不作为失败反复要求修复。
        for (entry, packaging), contract in self.make_target_expectations.items():
            report = inspect_make(self.root, self.read, entry, packaging, check_time=self.budget.check_time)
            result = check_expectations(report, contract['expected_variables'], contract['required_sources'])
            scopes.append({'path': entry, **{k: v for k, v in result.items() if k != 'issues'}, 'issue_count': len(result['issues'])})
            issues.extend(result['issues'])
            incomplete |= result['status'] == 'unavailable'
            if result['status'] == 'passed':
                checked.append(entry)
        # 不执行配置。每次重新读取登记的配置/模板，防止旧调查结果掩盖后续编辑。
        for (config, template, os_name, cpu_name, object_variable), contract in self.autotools_expectations.items():
            try:
                result = inspect_autotools(self.root, self.read, config, template,
                    os_name=os_name, cpu_name=cpu_name, object_variable=object_variable,
                    **{key: contract[key] for key in ('expected_variables', 'required_sources', 'forbidden_objects')},
                    check_time=self.budget.check_time)
            except FileNotFoundError:
                result = {'status': 'source_error', 'issues': [{'type': 'autotools_registered_file_missing', 'path': config}], 'unknown': []}
            except (ValueError, UnicodeError, OSError) as exc:
                result = {'status': 'unavailable', 'issues': [], 'unknown': [type(exc).__name__]}
            issues.extend(result['issues'])
            incomplete |= result['status'] == 'unavailable'
            scopes.append({'path': config, 'template': template, 'scope': 'autotools_backend_relationships',
                           'status': 'passed' if result['status'] == 'observed' else result['status'],
                           'assumed_host_os': os_name, 'assumed_host_cpu': cpu_name,
                           'unknown': result.get('unknown', []), 'issue_count': len(result['issues']),
                           'target_build': 'not_run', 'configuration_execution': 'not_run'})
            if result['status'] == 'observed':
                checked.extend([config, template])
        for path in sorted(self.shell_investigations):
            result = inspect_shell(self.root, self.read, path)
            scopes.append({k: v for k, v in result.items() if k != 'issues'} | {'issue_count': len(result['issues'])})
            issues.extend(result['issues'])
            incomplete |= result['status'] == 'unavailable'
            if result['status'] == 'passed':
                checked.append(path)
        # 只回读本次专用工具生成的兼容候选；不运行 C/C++ 构建或官方验证。
        backend_reports = []
        if self.backend_contracts and modified:
            # Recheck only relationships explicitly requested for this repair.
            contracts = list(self.backend_contracts.values())
            for contract in contracts:
                try:
                    report = inspect_backend(self.root, self.read, target_arch=self.target_arch,
                                             check_time=self.budget.check_time, **contract)
                except (ValueError, UnicodeError, OSError) as exc:
                    report = {'scope': 'backend_integration_relationships', 'status': 'unavailable',
                              'issues': [], 'issue_count': 0, 'implementations': contract['implementations'],
                              'build_entry': contract['build_entry'], 'limitations': [{'reason': type(exc).__name__}],
                              'target_build': 'not_run', 'hardware_tests': 'not_run'}
                summary = {key: report[key] for key in ('scope', 'status', 'issue_count', 'implementations', 'build_entry', 'target_build')}
                summary['limitations'] = report['limitations'][:3]
                backend_reports.append(summary)
                issues.extend(report['issues'])
                incomplete |= report['status'] == 'unavailable'
                scopes.append(summary)
        hardware_plan = self.hardware_plan_summary()
        plan_execution = self.plan_execution_summary(summary=hardware_plan, modified=modified)
        progress = self.repair_progress.summary(self.read, modified)
        coverage = self.symbol_coverage()
        from src.domains.symbols.progress import inspect_symbol_candidate_ownership
        ownership = inspect_symbol_candidate_ownership(self) if coverage['total'] else {
            'scope': 'new_template_instantiation_ownership', 'status': 'not_applicable',
            'issues': [], 'unknown': [], 'review_hints': [], 'target_build': 'not_run'}
        self.last_symbol_ownership = ownership
        issues.extend(ownership['issues'])
        if ownership['status'] != 'not_applicable':
            scopes.append({key: ownership[key] for key in ('scope', 'status')})
        from src.analysis.candidate_obligations import inspect_candidate_obligations
        obligations = inspect_candidate_obligations(migration_changes,
            symbol_records=self.symbol_ledger.records, target_arch=self.target_arch,
            read=self.read, original_log=self.original_log, check_time=self.budget.check_time)
        self.last_candidate_obligations = obligations
        issues.extend(obligations['issues'])
        scopes.append({key: obligations[key] for key in ('scope', 'status')})
        contracts = self.build_failure_contracts()
        issues.extend(contracts['issues'])
        if contracts['status'] != 'not_applicable':
            scopes.append({key: contracts[key] for key in ('scope', 'status')})
        issues = list({json.dumps(i, sort_keys=True): i for i in issues}.values())
        unverified = [{'scope': s.get('scope'), 'reason': s.get('reason'), 'limitations': s.get('limitations', [])[:3]}
                      for s in scopes if s.get('status') == 'unavailable']
        from src.analysis.patch_metadata_effect import ISSUE_TYPE as PREAMBLE_ONLY_INCOMPLETE
        source_errors = any(issue.get('type') != PREAMBLE_ONLY_INCOMPLETE for issue in issues)
        result = {"status": "source_error" if source_errors else "repair_incomplete" if issues or progress['open'] or progress['unresolved'] else "unavailable" if incomplete else "passed" if checked else "unavailable",
                "checked": checked, "issues": issues, "checks": scopes,
                "source_patch_review": source_patches,
                "symbol_coverage": coverage, "repair_progress": progress,
                "candidate_obligations": obligations,
                "build_failure_contracts": contracts,
                "interface_coverage": interface_report,
                "symbol_definition_ownership": ownership,
                "candidate_changes": {"scope": "actual_workspace_changes", "paths": modified,
                    "file_count": len(modified), "target_build": "not_run"},
                "backend_checks": backend_reports, "hardware_plan": hardware_plan,
                'plan_execution': concise_plan_execution(plan_execution),
                'cython_import_review': self.cython_review_summary(),
                'current_failure_review': current_failure_review(self, modified),
                'failure_edit_alignment': alignment_report,
                'changed_statement_coverage': statement_coverage,
                'unverified_scopes': unverified[:12], 'unverified_scope_count': len(unverified), "target_build": "not_run"}
        self.last_branch_review = result['current_failure_review']['branch_check']
        if self.last_branch_review['status'] == 'confirmed_counterexample' and not issues:
            result['status'] = 'repair_incomplete'
        if result['current_failure_review']['scalar_path_comparison']['status'] in {'model_counterexample','stale','no_failure_reproduced'} and not issues:
            result['status'] = 'repair_incomplete'
        if result['current_failure_review']['source_model_review']['status'] in {'changes_required','stale'} and not issues:
            result['status'] = 'repair_incomplete'
        if coverage['pending'] and not issues:
            result['status'] = 'repair_incomplete'
            result['symbol_completion'] = {
                'status': 'original_missing_items_unaccounted', 'pending': coverage['pending'],
                'is_source_counterexample': False, 'target_build': 'not_run',
                'next_action': 'Choose source_repair, evidence-backed optional, or unresolved for every original missing-symbol group. '
                    'A recorded source_repair requires actual changed paths and source evidence. '
                    'An unrelated source edit does not account for other missing exports. Use inspect_symbol_repair_plan.'}
        self.recovery.observe_check(self, result)
        return result

    def accept_model_edits(self, calls, offered_tools):
        """Bind each writable action to one validated response and its delivered tool schema."""
        with self.lock:
            self.pending_model_edits.clear()
            if len(calls) != 1 and any(call['name'] == 'review_repair_candidate' for call in calls):
                return  # A conflicting decision or concurrent edit cannot authorize this batch.
            offered = {tool.name: tool for tool in offered_tools if getattr(tool, 'name', None) in WORKTREE_TOOLS}
            for call in calls:
                name = call['name']
                if name not in offered:
                    continue
                schema = offered[name].args_schema
                try:
                    values = schema.model_validate(call['args']).model_dump(mode='json')
                except ValueError:
                    continue  # The normal tool validation reports invalid arguments.
                digest = self._edit_digest(values)
                receipt = (self.budget.model_calls, call['id'])
                self.pending_model_edits.setdefault((name, digest), []).append(receipt)

    @staticmethod
    def _edit_digest(arguments):
        payload = json.dumps(arguments, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
        return hashlib.sha256(payload.encode()).hexdigest()

    def guarded(self, function):
        """工具入口：执行、记账、保留安全错误字段，并更新调查记录。"""
        from src.tools.development_trace import begin_audit, finish_audit
        @functools.wraps(function)
        def invoke(*args, **kwargs):
            with self.lock:
                self.budget.consume("tool", function.__name__)
                started = time.monotonic()
                status = "ok"
                arguments = dict(zip(function.__code__.co_varnames, args))
                arguments.update(kwargs)
                audit_before = None
                provenance = {}
                try:
                    self.capabilities.check_execution(function.__name__)
                    if function.__name__ in WORKTREE_TOOLS:
                        binding = inspect.signature(function).bind(*args, **kwargs)
                        binding.apply_defaults()
                        values = json.loads(json.dumps(binding.arguments, default=lambda v: v.model_dump(mode='json')))
                        digest = self._edit_digest(values)
                        receipts = self.pending_model_edits.get((function.__name__, digest))
                        if not receipts:
                            raise ToolFailure('model_edit_required', 'No matching edit in the current validated model response.')
                        model_call, call_id = receipts.pop(0)
                        provenance = dict(model_call=model_call, model_tool_call_id=call_id,
                                          arguments_sha256=digest, path=arguments['path'])
                        self.active_edit = function.__name__
                    audit_before = begin_audit(self, function.__name__, arguments)
                    value = function(*args, **kwargs)
                except (ValueError, OSError, UnicodeError) as exc:
                    status = "error"
                    value = error_feedback(exc, function.__name__)
                    prior_path=arguments.get('path')
                    if (value.get('error_code') in {'text_match_count','group_edit_count_mismatch'}
                            and isinstance(prior_path,str)
                            and prior_path in getattr(self,'prior_agent_snapshots',{})):
                        value['prior_agent_file']={'path':prior_path,'reference':'released_before_agent',
                            'operation':'restore_snapshot',
                            'scope':'Only if you choose to undo the entire earlier Agent change, this operation restores the verified release bytes without matching historical hunk text. A normal new edit still requires matching current source.'}
                finally:
                    self.active_edit = None
                if status == 'ok' and isinstance(value, dict) and function.__name__ in {'replace_text', 'replace_text_group', 'insert_text', 'create_file'} and self.repair_progress.records:
                    value['repair_progress_hint'] = 'Review only your model-recorded current blockers; candidate means an applied, unverified repair.'
                response, original_chars, truncated = compact_observation(value)
                entry = {
                    "event": "tool", "name": function.__name__, "status": status, **provenance,
                    "result_chars": len(response), "result_chars_before_limit": original_chars,
                    "truncated": truncated,
                    "duration_seconds": round(time.monotonic() - started, 3),
                }
                if status == 'error':
                    # 完整错误仅有限反馈给模型；持久轨迹只保存白名单字段，绝不保存源码正文。
                    entry.update(trace_error(value))
                if function.__name__ == "read_file" and status == "ok":
                    # 仅成功读取的仓库相对路径及范围；不记录文件或搜索内容。
                    entry["path"] = kwargs.get("path", args[0] if args else "")
                    entry["start_line"] = kwargs.get("start_line", args[1] if len(args) > 1 else 1)
                    entry["max_lines"] = kwargs.get("max_lines", args[2] if len(args) > 2 else 60)
                    if isinstance(value, dict) and 'items' in value:
                        entry['ranges'] = [{key: item.get(key) for key in
                                           ('path', 'start_line', 'max_lines', 'file_version', 'already_read')}
                                          for item in value['items']]
                elif function.__name__ in {"search_log", "read_log"} and status == "ok":
                    # 只记录来源和分页位置，轨迹不重复保存日志内容或查询词。
                    for key in ("log_file", "scope", "returned", "start_line", "next_line", "offset", "next_offset"):
                        if key in value:
                            entry[key] = value[key]
                finish_audit(self, function.__name__, arguments, audit_before, json.loads(response), entry)
                self.trace.append(entry)
                if self.save_edit_trace and provenance and entry.get('edit_audit',{}).get('applied'):
                    self.save_edit_trace(self.trace)
                self.investigation.observe(function.__name__, arguments, value, status)
                return response
        return invoke

    def invalid_arguments(self, name, exc):
        """工具结构校验发生在函数入口之前，也必须反馈、记账和进入停滞判断。"""
        with self.lock:
            self.budget.consume('tool', name)
            value = error_feedback(exc, name)
            self.trace.append({'event': 'tool', 'name': name, 'status': 'error',
                               'result_chars': len(json.dumps(value, ensure_ascii=False)),
                               'result_chars_before_limit': len(json.dumps(value, ensure_ascii=False)),
                               'truncated': False, 'duration_seconds': 0.0, **trace_error(value)})
            self.investigation.observe(name, {}, value, 'error')
            return json.dumps(value, ensure_ascii=False)

    def tools(self) -> list:
        """按职责组装工具，保持已有名称、参数、顺序和统一包装。"""
        from src.build import cmake_imported_targets
        from src.build import tools as build_tools
        from src.domains.hardware import tools as hardware
        from src.domains.portability import tools as portability
        from src.domains.symbols import tools as symbols
        from src.tools import capabilities, dependency_files, dependency_sources
        from src.tools import failure_contracts, general, interface_sources, reviewed_candidates

        definitions = {}
        for module in (general, build_tools, hardware, portability, symbols, capabilities,
                       dependency_files, dependency_sources, cmake_imported_targets,
                       failure_contracts, interface_sources, reviewed_candidates):
            group = module.build_tools(self)
            if definitions.keys() & group.keys():
                raise ValueError("duplicate tool name")
            definitions.update(group)

        registered = []
        for name in sorted(CORE | TOOL_GROUP.keys()):
            registered_tool = tool(self.guarded(definitions[name]))
            registered_tool.handle_validation_error = lambda exc, name=name: self.invalid_arguments(name, exc)
            registered.append(registered_tool)
        return registered
