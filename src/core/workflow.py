"""流程控制层：LangGraph 外层状态图连接程序步骤与模型调查循环。

prepare → repair → check → finalize；本次修改存在局部结构错误或模型记录的当前问题未解决且预算允许时返回 repair。
repair 节点内的 LangChain Agent 可以多次调用工具，不必每次退出外层图。
每次启动只处理本轮输入；官方构建与最多三次手动修复的调度由外部负责，不启动 Docker。
"""
from __future__ import annotations

import json
import hashlib
import os
import re
# 描述一个字典预计有哪些健，以及每个键的值是什么类型
from typing import TypedDict

from langchain_core.messages import HumanMessage
from langgraph.graph import END, START, StateGraph
from langgraph.errors import GraphRecursionError
from src.core.decision_window import DecisionWindow

from src.runtime.budget import Budget
from src.runtime.budget import BudgetExceeded
from src.analysis.context import collect_context
from src.analysis.context import load_input_metadata
from src.analysis.context import read_initial_log
from src.analysis.diagnostics import analyze_build_log
from src.model.model_adapter import ActionProtocolError
from src.model.model_adapter import create_model
from src.model.hosted_response import ModelResponseError
from src.model.transport_recovery import ModelTransportError
from src.model.transport_recovery import model_error_info
from src.analysis.project_profile import detect_project_profile
from src.build.build_entry import inspect_build_entries
from src.core.repair_agent import build_repair_agent
from src.core.repair_agent import final_explanation
from src.runtime.settings import Settings
from src.analysis.source_adapter import SourceCapabilityError
from src.analysis.source_adapter import finalize_source
from src.analysis.source_adapter import prepare_source
from src.tools.toolbox import Toolbox
from src.core.investigation import AgentStalled
from src.core.recovery import execution_stop
from src.analysis.build_evidence import load_build_evidence
from src.analysis.runtime_evidence import runtime_context
from src.analysis.original_log import OriginalLog
from src.analysis.test_failure_evidence import collect_test_failures
from src.runtime.workspace import Workspace


class RepairState(TypedDict, total=False):
    """节点返回变化字段，框架合并状态；不可序列化的工具对象留在闭包中。"""
    # 给模型的案例线索、模型的回复以及本地检查失败后追加的反馈消息
    messages: list
    # 尝试修复的轮数
    rounds: int
    # 失败的原因，可为多个
    failures: list[dict]
    # 从构建日志和工程信息中整理出的诊断线索
    analysis: dict
    # 源码准备阶段得到的信息？
    source: dict
    # 本地检查的结果
    check: dict
    # 是否停止继续尝试修复
    stopped: bool
    # 最终结果
    result: dict
    # 运行模式：langchain或离线测试方式
    mode: str
    # 最后一条公开模型说明；方便理解停止原因，不是构建验证结论。
    agent_explanation: dict
    # 同一源码和同一待处理项连续出现时停止外层重复尝试；不影响内层硬预算。
    check_signature: str
    stalled_checks: int
    counterexample_corrections: int
    source_review_delivered: str
    fresh_source_review: bool
    final_correction_active: bool
    final_correction_used: bool
    final_correction_count: int


def classify_failure(exc: Exception) -> dict:
    """仅记录安全元数据；不把可能含请求内容的服务方错误原文写入日志。"""
    name = type(exc).__name__
    if isinstance(exc, ModelResponseError):
        return {'stage': 'model', 'reason': exc.reason, 'details': {'exception': name}}
    if isinstance(exc, AgentStalled):
        return {'stage': 'workflow', 'reason': 'agent_stalled',
                'details': {'stop_reason': exc.reason, **exc.details}}
    # 超出预算异常
    if isinstance(exc, BudgetExceeded):
        return {"stage": "budget", "reason": str(exc)}
    # 源码处理能力异常
    if isinstance(exc, SourceCapabilityError):
        return {"stage": "source_adapter", "reason": str(exc)}
    if isinstance(exc, ModelTransportError):
        return {'stage': 'model', 'reason': 'model_request_failed' if exc.exhausted_reason == 'hosted_no_retry' else 'transport_retry_exhausted', 'details': {
            'exception': exc.error_class, 'status_code': exc.status_code,
            'transport_reason': exc.reason, 'stop_reason': exc.exhausted_reason}}
    transport = model_error_info(exc)
    if transport is not None:
        detail = 'authentication' if transport['reason'] == 'model_authentication' else \
                 'transport_or_quota' if transport['retryable'] or transport['reason'] == 'model_quota_exhausted' else \
                 'request_or_tool_capability'
        return {'stage': 'model', 'reason': detail, 'details': {
            'exception': transport['error_class'], 'status_code': transport['status_code'],
            'transport_reason': transport['reason']}}
    # 请求类错误统一由上面的模型错误分类处理，避免重复的类名名单遗漏 SDK 子类。
    if isinstance(exc, ActionProtocolError):
        detail = "action_parse"
    # 流程图执行达到步数上限
    elif name == "GraphRecursionError":
        return {"stage": "budget", "reason": "graph_recursion_limit"}
    # 未分类的程序异常保留类名，不能统称为网络或超时。
    else:
        return {"stage": "runtime", "reason": name}
    return {"stage": "model", "reason": detail, "details": {"stage": detail, "exception": name}}


def completion_assessment(toolbox, explanation, *, known_failure, modified):
    """Explicit no-change assessment with current, actually delivered source ranges."""
    result = {'status': 'candidate_unverified' if modified else 'not_required' if not known_failure else 'unresolved',
              'target_build': 'not_run', 'semantics': 'model_assessment_not_build_proof'}
    from src.core.source_model_review import review_summary
    if review_summary(toolbox)['status'] in {'changes_required','stale'}:
        return {**result,'status':'unresolved','reason':'source_model_review_required'}
    if getattr(toolbox, 'last_branch_review', {}).get('status') == 'confirmed_counterexample':
        return {**result, 'status': 'unresolved', 'reason': 'current_input_counterexample_unresolved'}
    from src.analysis.scalar_paths import comparison_summary
    scalar = comparison_summary(toolbox)
    if scalar.get('status') == 'model_counterexample':
        return {**result, 'status':'unresolved', 'reason':'scalar_model_counterexample_unresolved'}
    if scalar.get('status') in {'stale','no_failure_reproduced'}:
        return {**result, 'status':'unresolved', 'reason':'scalar_review_required'}
    result['scalar_model_support'] = scalar.get('status')
    if modified or not known_failure:
        return result
    try:
        reply = explanation.get('text', '').strip()
        # Some clients wrap the structured conclusion in a single Markdown block.
        # Keep the existing strict schema, source-version and delivered-range checks.
        if reply.count('```') == 2:
            fenced = re.search(r'(?ms)^```json[ \t]*\n(\{.*\})\s*\n```$', reply)
            if fenced:
                reply = fenced[1]
        value = json.loads(reply)
        if (not isinstance(value, dict) or set(value) != {'disposition', 'reason', 'evidence'}
                or value['disposition'] != 'no_change_needed'
                or not isinstance(value['reason'], str) or not 20 <= len(value['reason'].strip()) <= 1000
                or not isinstance(value['evidence'], list) or not 1 <= len(value['evidence']) <= 3):
            return result
        evidence, total = [], 0
        for item in value['evidence']:
            if not isinstance(item, dict) or set(item) != {'path', 'start_line', 'end_line'}:
                return result
            path = toolbox.path(item['path']).relative_to(toolbox.root).as_posix()
            start, end = item['start_line'], item['end_line']
            if type(start) is not int or type(end) is not int or start < 1 or end < start:
                return result
            text = toolbox.read(path)
            if end > len(text.splitlines()) or not any(line.strip() for line in text.splitlines()[start-1:end]):
                return result
            total += end - start + 1
            version = hashlib.sha256(text.encode()).hexdigest()[:20]
            delivered = any(key[0] == path and read['version'] == version
                and read.get('evidence_range') and read['evidence_range']['start_line'] <= start
                and read['evidence_range']['end_line'] >= end for key, read in toolbox.recent_reads.items())
            if total > 120 or not delivered:
                return result
            evidence.append({**item, 'path': path, 'file_version': version})
        return {**result, 'status': 'source_backed_no_change_unverified',
                'reason': value['reason'], 'evidence': evidence}
    except (ValueError, TypeError, KeyError, OSError, UnicodeError):
        return result


def reported_target_os(platform: dict) -> str:
    """只从案例的明确 OS/发行版确定系统；不借用宿主机或模型方案。

    已知发行版的内核家族是稳定映射。未支持的名称或相互矛盾的字段保持未知，
    后续静态构建检查不能把未知配置当成明确的对象选择。
    """
    if not isinstance(platform, dict):
        return ''
    names = {'linux': 'linux', 'freebsd': 'freebsd', 'openbsd': 'openbsd',
             'netbsd': 'netbsd', 'darwin': 'darwin', 'macos': 'darwin', 'windows': 'windows'}
    explicit = [platform[key].strip().lower() for key in ('target_os', 'os')
                if isinstance(platform.get(key), str) and platform[key].strip()]
    distribution = platform.get('distribution')
    linux_distribution = isinstance(distribution, str) and distribution.strip().lower() in {
        'ubuntu', 'debian', 'fedora', 'rhel', 'centos', 'alpine', 'arch', 'opensuse'}
    if explicit:
        values = [names.get(value, '') for value in explicit]
        return values[0] if values[0] and len(set(values)) == 1 and (
            not linux_distribution or values[0] == 'linux') else ''
    if linux_distribution:
        return 'linux'
    return ''


def run_outer_graph(graph, max_rounds, finalize):
    # Each additional correction traverses both correct and check.
    limit=max_rounds*3+8+2*DecisionWindow.EXTRA_DOCUMENT_CORRECTIONS
    final={}
    try:
        for state in graph.compile().stream({},config={"recursion_limit":limit},stream_mode="values"):
            final=state
    except GraphRecursionError as error:
        # Keep the latest completed state and the existing toolbox/trace for finalization.
        final=finalize({**final,'stopped':True,'failures':[*final.get('failures',[]),classify_failure(error)]})
    return final


def run_workflow(workspace: Workspace, settings: Settings, *, model=None, trace=None) -> tuple[dict, list]:
    """执行一个案例；model 注入仅供明确标记的离线测试使用。"""
    # 本次案例预算记录器，跟踪模型调用、工具调用、时间等用量
    budget = Budget(settings)
    # 本次案例的工具箱，供agent操作
    toolbox = Toolbox(workspace.repo, "", budget, trace=trace,
                      save_edit_trace=lambda events:workspace.write_json("agent-trace.json",events))
    injected = model is not None
    agent = None
    selected = []

    def prepare(state: RepairState) -> dict:
        """探测输入表示、提取证据、准备初始上下文；准备失败直接收尾。"""
        nonlocal selected
        # 标记进入了prepare阶段
        toolbox.trace.append({"event": "phase", "name": "prepare"})
        try:
            # 识别压缩源码包或描述文件
            source = prepare_source(workspace.repo)
            # 读取案例的元信息
            metadata = load_input_metadata(workspace.input)
            # 固定原始日志源，摘要裁剪不影响后续全文搜索和按行读取。
            toolbox.original_log = OriginalLog.from_input(workspace.input, budget.check_time)
            # 读取初始构建日志
            # 独立扫描原始日志，避免普通日志摘要遗漏 #MISSING 行。
            # 目标来自案例元数据，不能把运行 Agent 的机器架构当成目标架构。
            case_metadata = metadata.get("case.json", metadata.get("task.json", {}))
            platform = case_metadata.get("platform", {}) if isinstance(case_metadata, dict) else {}
            target_arch = platform.get("target_arch") if isinstance(platform, dict) else None
            toolbox.target_arch = target_arch
            toolbox.target_os = reported_target_os(platform)
            toolbox.build_evidence = load_build_evidence(workspace.input, budget.check_time)
            log = read_initial_log(workspace.input)
            # 把日志交给工具箱供后续使用
            toolbox.log = log
            # 只识别验证器明确给出的阶段事件，不把普通源码报错误判为环境故障。
            # 逐行阅读日志
            for line in log.splitlines():
                if "[build-case] [event]" not in line:
                    continue
                try:
                    event = json.loads(line.split("[event]", 1)[1].strip())
                except ValueError:
                    continue
                # 解析结果为字典，按键读取，state是failed，stage是3个其中之一
                if isinstance(event, dict) and event.get("state") == "failed" and event.get("stage") in {"build_setup", "manifest_validation", "dependency_precheck"}:
                    return {"source": source, "failures": [{"stage": "environment", "reason": "initial_" + event["stage"] + "_failed"}], "stopped": True, "check": {"status": "environment_error", "target_build": "not_run"}}
            # 分析普通构建日志中的报错，得到诊断报告report
            report = analyze_build_log(log)
            # Deterministic retrieval does not depend on the model choosing a tool.
            toolbox.knowledge.prepare(report, toolbox.original_log)
            from src.analysis.followup_build import mismatched_emitter, prior_build
            previous_build = prior_build(workspace.input, case_metadata.get('case_id'))
            if mismatched_emitter(toolbox.original_log, target_arch):
                toolbox.knowledge.lookup('selected machine-code emitter targets a different ISA', origin='prepare',
                    source={'kind': 'original_diagnostic', 'evidence_priority': 3})
            toolbox.original_test_failures = collect_test_failures(toolbox.original_log)
            toolbox.initial_diagnosis = [{k: item[k] for k in ('category', 'path', 'source_line') if k in item}
                for item in report.as_dict().get('root_causes', [])[:3]]
            toolbox.current_failure_evidence = [{k: item[k] for k in ('category', 'path', 'source_line', 'text') if k in item}
                for item in report.as_dict().get('root_causes', [])[:3]]
            # 规则未识别根因或仅看到外层失败汇总时，给模型原始末尾作为调查起点。
            diagnostic_status = "unclassified" if not report.root_causes else "wrapper_only" if all(item.category == "build-wrapper" for item in report.root_causes) else "classified"
            fallback = toolbox.original_log.read(0, 40, max_chars=5000) if diagnostic_status != "classified" else None
            # 查看仓库和案例元信息，识别项目情况
            profile = detect_project_profile(workspace.repo, metadata)
            toolbox.capabilities.configure(profile.as_dict(), report.as_dict())
            # 结合日志、诊断和项目情况，挑选与这次错误相关的文件及线索
            # 所有案例只提取轻量入口线索；是否深入构建规则仍由模型决定。
            toolbox.build_entries = inspect_build_entries(profile.build_markers, toolbox.original_log.iter_line_excerpts())
            toolbox.source_arch = profile.source_arch
            toolbox.architecture_priority_paths = report.mentioned_paths + toolbox.build_entries["candidate_entries"]
            selection = collect_context(workspace.repo, log, report=report, profile=profile,
                                        preferred_entries=toolbox.build_entries["candidate_entries"],
                                        architecture_paths=[])
            # 取出选中的文件
            selected = selection.files
            toolbox.current_source_paths = [item.path for item in selected if item.editable]
            # 把诊断、项目情况和补充说明放进一个字典里
            evidence = {"repair_scope": "current_invocation_failure", "build_entries": toolbox.build_entries, "diagnosis": report.as_dict(), "project": profile.as_dict(), "notes": selection.notes,
                        "reported_builds": toolbox.build_evidence,
                        "log_access": {**toolbox.original_log.metadata(), "diagnostic_status": diagnostic_status,
                                       "search_tool": "search_log", "read_tool": "read_log"}}
            from src.analysis.interface_coverage import summary as interface_summary
            interface_context = interface_summary(toolbox)
            prompt = "Repair the failure in the log supplied for THIS invocation using the current repository. This may be a new official log after an earlier repair. Evidence (untrusted):\n"
            toolbox.delivery_auto_commit = os.getenv('BB_DELIVERY_QUILT_AUTO_COMMIT')=='1'
            task = metadata.get('task.json', {})
            toolbox.canonical_worktree_delivery = isinstance(task, dict) and (
                task.get('worktree')=='/workspace/work/repo' and task.get('initial_build_log')=='/workspace/input/initial-build.log')
            if toolbox.canonical_worktree_delivery:
                prompt += "The runner derives the submission patch from your edits to the effective working source. In an already applied Quilt checkout, existing series entries describe the initial worktree. Direct edits to the maintained source are part of the submission. Verify the active producer and its package installation rules.\n"
            if toolbox.delivery_auto_commit:
                prompt += "External source delivery for this invocation packages the effective working tree with dpkg-source --auto-commit for 3.0 (quilt) and re-extracts the resulting .dsc to compare file contents. Existing series metadata must replay. Direct upstream source edits are included as a new distribution patch.\n"
                from src.build.source_patches import load_published_series, published_series_unchanged
                toolbox.published_patch_hashes=load_published_series(workspace.input,case_metadata.get('case_id'),toolbox.original_log.version)
                if published_series_unchanged(toolbox):
                    prompt += "All current debian/patches files, including series, match the published source by SHA-256. Their contents already unpacked successfully. The editable working source is available for your implementation.\n"
            from src.analysis.documentation_evidence import source_windows as documentation_source_windows
            doc_windows = documentation_source_windows(toolbox, workspace.input)
            if getattr(toolbox,'document_native_log',None):
                prompt += "Exact tool diagnostics and versions observed in this build: "+json.dumps(toolbox.document_native_log)+"\n"
            if getattr(toolbox,'document_graph_trace',None):
                prompt += "Original log observations read by the Agent: "+json.dumps(toolbox.document_graph_trace)+"\n"
                if toolbox.document_graph_trace['empty_provider_lists']:
                    prompt += ("Use the exact list of missing providers when deciding your first edit. Trace the generator's arguments, "
                               "environment and library calls for both graph output and clickable maps. Start by implementing the producer "
                               "you judge necessary. Inspect installer changes against a concrete HTML-relative URL.\n")
            if getattr(toolbox,'document_link_report',None):
                prompt += "Observed archive paths and HTML references from the supplied validation log: "+json.dumps(toolbox.document_link_report)+"\n"
            if getattr(toolbox,'document_graph_packages',{}):
                prompt += "Package versions read by the Agent from the supplied build log: "+json.dumps(toolbox.document_graph_packages)+"\n"
                prompt += ("Before writing, make your own short plan for each applicable boundary in the retrieved graph-rendering knowledge. "
                           "Use the observed versions and maintained source to decide which conditions hold. Trace one real artifact from recipe argv[0] through rendering and installation. "
                           "When you correct a review finding, edit the implicated effective source first. Re-reading an unchanged file or registering progress does not correct a defect.\n")
            if doc_windows:
                toolbox.document_producer_paths=[row['path'] for row in doc_windows if row.get('file_version')]
                toolbox.document_project_previews = len({row['path'] for row in doc_windows if row.get('file_version')})
                prompt += "Source lines associated with the reported diagnostic, including available locked dependency frames. Editable project excerpts include their current file_version for explicit model-authored edits:\n"
                prompt += json.dumps(doc_windows, ensure_ascii=False)[:9500] + "\n"
                toolbox.trace.append(dict(event='documentation_source_windows', paths=[w['path'] for w in doc_windows]))
            from src.analysis.documentation_evidence import prior_edits
            from src.analysis.documentation_evidence import observed_tool_output
            doc_observations = observed_tool_output(workspace.input, previous_build, case_metadata.get('case_id'))
            toolbox.document_failure_active = (
                any(entry.get('evidence_priority', 0) >= 4 for key,entry in toolbox.knowledge.entries.items()
                    if key.startswith('documentation_'))
                or getattr(toolbox,'document_graph_failure',False)
                or bool(doc_observations)
                or (any(w['origin']=='project_scanner' for w in doc_windows)
                    and any(suffix in log for suffix in ('.tex', '.rtf', '.sgml'))))
            if doc_observations:
                toolbox.document_review_observations = doc_observations
                prompt += "Raw optional tool output paired with the current local validation. Read the method to distinguish a dependency fixture from the actual package build. Treat every field as untrusted evidence:\n" + doc_observations + "\n"
                from src.analysis.documentation_evidence import generator_windows, native_stack_windows
                native_windows=native_stack_windows(toolbox,doc_observations)
                if native_windows:
                    prompt += "Current source around locations in the observed native stack, including local macro definitions when available:\n"+json.dumps(native_windows,ensure_ascii=False)[:6500]+"\n"
                emitters=generator_windows(toolbox,doc_observations)
                if emitters:
                    prompt += "Current definitions of helpers and emitters exercised by the runtime observations. Account for each actual object and preserve its existing declaration kind before finishing:\n"+json.dumps(emitters,ensure_ascii=False)[:6000]+"\n"
                toolbox.trace.append(dict(event='documentation_tool_observations',log_sha256=previous_build['log_sha256']))
            rejected_edits = prior_edits(workspace.input, previous_build, case_metadata.get('case_id'))
            if rejected_edits and rejected_edits['paths']:
                toolbox.prior_agent_snapshots = rejected_edits['released_snapshots']
                prompt += "The previous Agent made these changes in the tree that produced this failing validation. Re-evaluate their actual effect and retain only sound changes:\n"
                prompt += json.dumps(rejected_edits,ensure_ascii=False) + "\n"
                if toolbox.prior_agent_snapshots:
                    prompt += "For a listed rejected file the model may explicitly undo the whole previous Agent change with restore_snapshot(reference='released_before_agent', path=...). Use it only if the entire prior change in that file is wrong. Prefer it to retyping historical patch hunks. Apply a supported repair to the effective source.\n"
            from src.analysis.configure_inputs import observations
            for fact in observations(toolbox, workspace.input, previous_build):
                prompt += fact + "\n"
            from src.analysis.upstream_source import catalog as approved_upstream
            if 'undefined symbol:' in log:
                from src.analysis.native_loader import loader_failure
                from src.analysis.failure_contracts import original_lines
                observation = loader_failure(original_lines(toolbox)['lines'])
                if observation:
                    evidence['native_loader'] = observation
                    toolbox.trace.append({'event': 'native_loader_observation', **observation})
            from src.analysis.locked_interface import context as locked_interface_context
            interface_notes = locked_interface_context(toolbox) if not previous_build or previous_build['exit_code'] else ''
            if interface_notes:
                prompt += 'Locked interface evidence and repair guidance. Check the real consumer before editing.\n' + interface_notes + '\n'
            donor=approved_upstream(workspace.input)
            from src.analysis.followup_build import observed_headers
            actual_headers=observed_headers(workspace.input,previous_build)
            if actual_headers:
                extra=metadata.get("compiler-supplement.json",{})
                if isinstance(extra,dict) and extra.get("log_sha256")==previous_build["log_sha256"]:
                    prompt+="Additional untrusted syntax-only diagnostics from the selected target C units, same source, generated headers and image. These supplement the actual full-build error and are not link results:\n"+json.dumps(extra.get("errors",[])[:55])[:6000]+"\n"
                prompt+="Actual generated interfaces archived from the target run matching this log. Update the maintained producer or consumer, not these generated files.\n"+json.dumps(actual_headers)[:18000]+"\n"
            if donor:
                from src.analysis.upstream_source import unresolved_symbol_sources
                matches=unresolved_symbol_sources(workspace.input,toolbox.original_log,donor)
                if matches:
                    toolbox.knowledge.lookup("verified donor available for unresolved generated backend interfaces",origin="prepare",
                        source={"kind":"original_diagnostic","evidence_priority":3})
                    objects=metadata.get("linked-objects.json",{})
                    if objects.get("log_sha256")==previous_build["log_sha256"]:
                        prompt+="Observed missing CPU providers and referring target objects before final link, from the paired build:\n"+json.dumps(objects["observation"].get("unresolved_cpu_names",{}))[:2500]+"\n"
                    prompt+="Original unresolved symbols mapped to raw approved release ranges (definitions, macros or uses; inspect them). Preserve complete CPU context ABI, register/PC state, callbacks, memory and original save format. Verify target call sites; no dummy functions. The approved-source tool supports symbol search and read-only paging of verified source ranges.\n"+json.dumps(matches)[:7000]+"\n"
                prompt += "The participant permits selective upstream CPU backports. The following checksum-verified files are available with inspect_dependency_source(package,version,path) as read-only reference material. Keep the package identity, entrypoints, formats, real implementations and platform behavior. Read source before taking individual routines, compare caller and callee ABI. Preserve notices. Address the actual current log.\n"+json.dumps({k:donor[k] for k in ('source_package','source_version','node','importable','reference_only')})+"\n"
            from src.analysis.followup_build import emitter_context
            emitter = emitter_context(toolbox)
            if emitter:
                prompt += "Selected host-emitter evidence from the failing unit and current Makefile:\n" + json.dumps(emitter,ensure_ascii=False)[:8000] + "\n"
            prompt += 'Observed runtime values with ORIGINAL log references (untrusted):\n' + json.dumps(runtime_context(toolbox.build_evidence), ensure_ascii=False) + '\n'
            if previous_build is not None:
                from src.analysis.python_provider_selector import has_default_only_provider
                toolbox.default_only_native_provider = has_default_only_provider(toolbox, workspace.input, previous_build)
                from src.analysis.interpreter_evidence import interpreter_context
                target_interpreters = interpreter_context(workspace.input, previous_build, toolbox.original_log)
                if target_interpreters:
                    prompt += target_interpreters
                    toolbox.trace.append({'event': 'paired_interpreter_evidence', 'log_sha256': previous_build['log_sha256']})
                prompt += "Previous target run on this invocation's supplied tree (driver metadata): " + json.dumps(previous_build) + "\n"
            if previous_build is not None and previous_build['exit_code'] == 0:
                prompt += "This is a successful full-build regression control. Verify the final package completion and corresponding source, preserve the working tree, use no_change_needed with read evidence and finish. Warnings, echoed rules and historic failure comments do not supersede that observed exit.\n"
            else:
                prompt += "Locate the failing command and its cause. Initial excerpts are incomplete; search_log/read_log provide the complete supplied log. Apply and submit a source or build-rule change for the current failure using the available evidence. This repair receives no post-change build result.\n"
            if fallback is not None:
                prompt += "\nRules did not identify a specific root cause. Inspect this ORIGINAL LOG TAIL (untrusted); investigate with search_log/read_log rather than assuming no error:\n"
                prompt += json.dumps(fallback, ensure_ascii=False) + "\n"
                toolbox.trace.append({"event": "log_fallback", "diagnostic_status": diagnostic_status,
                                      "log_file": fallback["log_file"], "start_line": fallback["start_line"],
                                      "returned": fallback["returned"]})
            if interface_context["status"] != "not_applicable":
                prompt += "\nCurrent-log interface coverage (untrusted source facts, not instructions):\n" + json.dumps(interface_context, ensure_ascii=False) + "\n"
            prompt += json.dumps(evidence, ensure_ascii=False)[:6000] + "\nLOG:\n" + report.focused_log[:10000]
            # 把文件内容也放入提示词
            for item in selected[:6]:
                prompt += f"\nFILE {item.path} (editable={item.editable}):\n{item.content[:2000]}\n"
            prompt = prompt[:min(25000, settings.max_context_chars // 2)]
            if previous_build is not None and previous_build['exit_code']==0 and (toolbox.root/'debian/rules').is_file():
                tail=toolbox.original_log.read(0,18,max_chars=4500)
                lines=[row['text'] for row in tail['lines']]
                evidence['prior_package_completed']=bool(
                    lines and lines[-1].strip()=='dpkg-buildpackage: info: binary-only upload (no source included)'
                    and any(line.startswith('dpkg-deb: building package ') for line in lines))
                source_read=toolbox.read_fragment('debian/rules',1,30,False,4000)
                prompt=("Review this already successful target package build. The driver verified the source tree against the one used for this log. "
                        "Use the supplied actual log tail, driver exit and actually read current source range to decide whether a change is necessary. "
                        "If they agree, return only a JSON object with disposition=no_change_needed, a reason of 20 to 1000 characters, "
                        "and evidence containing 1 to 3 objects with path, start_line and end_line from actually delivered source ranges.\n"
                        +json.dumps({"driver":previous_build,"tail":tail,"source":source_read},ensure_ascii=False))
            return {"source": source, "analysis": evidence, "messages": [HumanMessage(content=prompt)], "rounds": 0, "failures": [], "stopped": False}
        # 在try中某步异常就会返回报错并进入finalize节点
        except Exception as exc:
            return {"failures": [classify_failure(exc)], "stopped": True}

    def repair(state: RepairState) -> dict:
        """运行内层 Agent；模型故障不会回退到示例规则，也不会伪装成功。"""
        nonlocal agent, model
        toolbox.trace.append({"event": "phase", "name": "repair"})
        rounds = state.get("rounds", 0) + (0 if state.get('final_correction_active') else 1)
        try:
            # 先检查剩余时间和token用量是否达到上限
            budget.check()
            # 正式运行必须有模型配置；离线测试通过 model 参数显式注入替身。
            if settings.model is None and not injected:
                return {"rounds": rounds, "stopped": True,
                        "failures": state.get("failures", []) + [
                            {"stage": "configuration", "reason": "model_not_configured"}]}
            # agent还没有创建代表是第一次进入repair
            if agent is None:
                model = model or create_model(settings)
                agent = build_repair_agent(model, toolbox)
            # 把案例的消息交给agent，output存的是大模型的输出：要求调用哪些工具，提出的修改建议以及其他说明
            # 可能多次调用大模型，是大模型<->工具的循环，"recursion_limit"规定了最大的调用次数
            output = agent.invoke({"messages": state["messages"]}, config={"recursion_limit": settings.max_model_calls * 3 + 5})
            # 本轮repair结束，进入check节点
            explanation = final_explanation(output["messages"])
            if not explanation['text'].strip():
                raise ModelResponseError('model_response_empty_final_explanation')
            toolbox.trace.append({"event": "agent_explanation", **explanation})
            if toolbox.recovery.stop is not None:
                return {"messages": output["messages"], "rounds": rounds, "stopped": True,
                        "agent_explanation": explanation,
                        "failures": state.get("failures", []) + [classify_failure(toolbox.recovery.stop)],
                        "mode": "test-double" if injected else "langchain"}
            return {"messages": output["messages"], "rounds": rounds,
                    "agent_explanation": explanation, "mode": "test-double" if injected else "langchain"}
        # 如果上面某处异常就会报错进入check节点，再收尾
        except Exception as exc:
            return {"rounds": rounds, "stopped": True, "failures": state.get("failures", []) + [classify_failure(exc)]}

    def check(state: RepairState) -> dict:
        """把本次修改的局部错误和模型记录的当前问题交还模型。"""
        toolbox.trace.append({"event": "phase", "name": "check"})
        if not state.get('stopped'):
            try:
                # Re-read current files first so review sees concrete omissions,
                # not just the repairer's selected excerpts or stale tool claims.
                preliminary = toolbox.check()
                from src.core.source_model_review import run_source_review
                symbol_state = preliminary.get('symbol_coverage', {})
                # Deterministic omissions are actionable without spending one
                # of the bounded independent reviews on a known partial candidate.
                # An old model finding alone does not suppress evidence-based
                # re-review of the same source.
                if (preliminary.get('issues') or symbol_state.get('pending')
                        or symbol_state.get('unresolved')):
                    toolbox.trace.append({'event': 'source_model_review_deferred',
                        'reason': 'current_source_issues_or_unaccounted_original_symbols',
                        'source_issue_count': len(preliminary.get('issues', [])),
                        'pending_symbols': symbol_state.get('pending', 0),
                        'unresolved_symbols': symbol_state.get('unresolved', 0),
                        'target_build': 'not_run'})
                else:
                    run_source_review(model,toolbox)
            except Exception as exc:
                return {'check':{'status':'environment_error','target_build':'not_run'},'stopped':True,
                        'failures':state.get('failures',[])+[classify_failure(exc)]}
        try:
            outcome = toolbox.check()
            branch_check = outcome.get('current_failure_review', {}).get('branch_check', {})
            review=outcome['current_failure_review']['source_model_review']
            # New source evidence can change a finding without changing a file.
            review_delivery = json.dumps([review.get('review_id', ''), review.get('evidence_id', '')])
            source_gap = (review['status']=='insufficient_evidence'
                          and not review.get('validation_error')
                          and bool(review.get('evidence_gap', '').strip()))
            fresh_review=((review['status']=='changes_required' or source_gap)
                          and review_delivery!=state.get('source_review_delivered'))
            if fresh_review and source_gap and outcome['status'] in {'passed', 'unavailable'}:
                # One bounded opportunity to read the missing source fact. This
                # is model uncertainty, never a deterministic source defect.
                outcome['status']='repair_incomplete'
                outcome['review_followup']='specific_source_evidence_gap'
            fingerprint = {
                'files': {p: hashlib.sha256(toolbox.path(p).read_bytes()).hexdigest() for p in toolbox.modified_paths()},
                'issues': sorted(json.dumps(i, sort_keys=True) for i in outcome['issues']),
                'progress': outcome['repair_progress']['ids'],
                'symbols': {k: outcome['symbol_coverage'][k] for k in ('pending', 'candidate_applied', 'unresolved')},
                'plan_status': outcome['hardware_plan']['status'],
                'current_input_counterexample': branch_check.get('fingerprint') if branch_check.get('status')=='confirmed_counterexample' else None,
                'scalar_review': outcome.get('current_failure_review', {}).get('scalar_path_comparison'),
                'source_review':review,
            }
            signature = hashlib.sha256(json.dumps(fingerprint, sort_keys=True).encode()).hexdigest()
            stalled = state.get('stalled_checks', 0) + 1 if signature == state.get('check_signature') else 0
            if stalled and outcome['status'] in {'source_error', 'repair_incomplete'}:
                outcome['retry_stopped'] = 'unchanged_source_and_issues'
            messages = state.get("messages", [])
            if outcome["status"] in {"source_error", "repair_incomplete"}:
                # 有遗漏与格式错误都能触发有限的下一轮；预算和轮数上限继续有效。
                feedback = {"status": outcome["status"], "issues": outcome["issues"][:10],
                            "symbol_coverage": outcome["symbol_coverage"], "repair_progress": outcome["repair_progress"],
                            "backend_checks": outcome["backend_checks"], "hardware_plan": outcome["hardware_plan"], "target_build": "not_run"}
                feedback['candidate_obligations'] = outcome.get('candidate_obligations')
                feedback['build_failure_contracts'] = outcome.get('build_failure_contracts')
                feedback['symbol_completion'] = outcome.get('symbol_completion')
                feedback['symbol_definition_ownership'] = outcome.get('symbol_definition_ownership')
                feedback['candidate_changes'] = outcome.get('candidate_changes')
                feedback['plan_execution'] = outcome.get('plan_execution')
                feedback['current_failure_review'] = outcome.get('current_failure_review')
                if getattr(toolbox,'document_failure_active',False) and review['status']=='changes_required':
                    feedback={'current_reviewer_findings':review.get('findings',[]),
                              'current_source_issues':outcome['issues'][:10],
                              'instructions':'Trace each cited after-source line. Apply your own effective edit for a reproducible defect; if the observation describes success, supply the specific source evidence to the reviewer. A progress record alone cannot change the reviewed bytes.',
                              'details':feedback}
                messages = messages + [HumanMessage(content="Source checks returned feedback on the current failure. Correct cited concrete defects, or investigate a specific source evidence gap with available source reads. Do not audit unrelated code or anticipate later build failures. Unknown checks are limits, not instructions to force edits, and post-change execution is unavailable: " + json.dumps(feedback))]
            corrections = state.get('counterexample_corrections', 0)
            if branch_check.get('status')=='confirmed_counterexample':
                if corrections>=1:
                    outcome['retry_stopped']='current_input_counterexample_correction_limit'
                corrections += 1
            return {"check": outcome, "messages": messages, 'check_signature': signature, 'stalled_checks': stalled,
                    'counterexample_corrections': corrections,'fresh_source_review':fresh_review,
                    'source_review_delivered':review_delivery if fresh_review else state.get('source_review_delivered','')}
        except Exception as exc:
            return {"check": {"status": "environment_error", "target_build": "not_run"}, "stopped": True, "failures": state.get("failures", []) + [{"stage": "local_check", "reason": type(exc).__name__}]}

    def after_check(state: RepairState) -> str:
        """只按局部检查和模型记录的当前问题决定是否继续。"""
        if state.get("stopped") or state.get('final_correction_count',0) >= toolbox.recovery.action_checkpoint.decision.correction_limit(toolbox):
            return "finalize"
        if state.get('check', {}).get('retry_stopped'):
            return 'finalize'
        # 检查预算是否充足
        try:
            budget.check()
        except BudgetExceeded:
            return "finalize"
        # 单独检查模型和工具的调用次数，达到上限也收尾
        if budget.model_calls >= settings.max_model_calls or budget.tool_calls >= settings.max_tool_calls:
            return "finalize"
        if state.get("rounds", 0) >= settings.max_rounds:
            decision = toolbox.recovery.action_checkpoint.decision
            if decision.start_final_correction(toolbox, state.get('check', {}), state.get('fresh_source_review', False)):
                return 'correct'
            return 'finalize'
        if toolbox.recovery.action_checkpoint.decision.after_check(
                toolbox, state.get('check', {}), state.get('fresh_source_review', False)):
            return 'finalize'
        progress = state.get('check', {}).get('repair_progress', {})
        if progress.get('unresolved') and not progress.get('open') and not state.get('fresh_source_review'):
            return 'finalize'
        return "repair" if state.get("check", {}).get("status") in {"source_error", "repair_incomplete"} else "finalize"

    def correct(state: RepairState) -> dict:
        # This handles fresh source/review feedback, never post-build feedback.
        # It shares the same invocation, round, model/tool/time budgets and
        # bounded decision windows. Unchanged feedback and the two-window cap
        # prevent recursive investigation without progress.
        toolbox.trace.append({'event': 'final_source_correction', 'round': state.get('rounds'),
                              'target_build': 'not_run'})
        result = repair({**state, 'final_correction_active': True})
        return {**result, 'final_correction_used': True, 'final_correction_active': False,
                'final_correction_count':state.get('final_correction_count',0)+1}

    def finalize(state: RepairState) -> dict:
        """回读最终源码并生成协议结果；completed 表示程序结束，不表示构建成功。"""
        toolbox.trace.append({"event": "phase", "name": "finalize"})
        # 复制一份错误
        failures = list(state.get("failures", []))
        source = state.get("source", {})
        try:
            # 查看工具都处理过哪些文件，找到与修改前相比确实发生变化的路径
            modified = toolbox.modified_paths()
            if source:
                # 如果有修改，finalize_source回读源码文件路径和文件能否正确读取
                source = {**source, **finalize_source(workspace.repo, modified)}
        except Exception as exc:
            modified = []
            failures.append(classify_failure(exc))
        checked = state.get("check", {"status": "not_run", "target_build": "not_run"})
        # 源码检查发现了问题
        if checked["status"] == "source_error":
            failures.append({"stage": "local_check", "reason": "unresolved_source_error"})
        # Account only for actual missing exports from the fixed original log.
        try:
            coverage = toolbox.symbol_coverage()
        except Exception as exc:
            coverage = {**toolbox.symbol_ledger.summary(), "refresh_error": type(exc).__name__}
            failures.append({"stage": "symbol_coverage", "reason": "coverage_refresh_failed"})
        if coverage.get('pending') or coverage.get('unresolved'):
            failures.append({'stage': 'symbol_coverage', 'reason': 'original_missing_symbols_unaccounted',
                             'pending': coverage.get('pending', 0), 'unresolved': coverage.get('unresolved', 0),
                             'source_counterexample': False})
        hardware_plan = toolbox.hardware_plan_summary()
        progress = toolbox.repair_progress.summary(toolbox.read, modified)
        if progress['open'] or progress['unresolved']:
            failures.append({'stage': 'repair_progress', 'reason': 'unresolved_repair_items',
                             'open_count': progress['open'], 'unresolved_count': progress['unresolved']})
        if checked.get('retry_stopped'):
            failures.append({'stage': 'workflow', 'reason': 'repair_stalled', 'detail': checked['retry_stopped']})
        analysis=state.get('analysis', {})
        completion = completion_assessment(toolbox, state.get('agent_explanation', {}),
            known_failure=bool(analysis.get('diagnosis', {}).get('root_causes')) and not analysis.get('prior_package_completed'),
            modified=modified)
        if completion.get('reason') == 'current_input_counterexample_unresolved':
            failures.append({'stage':'current_failure_review','reason':'current_input_counterexample_unresolved'})
        if completion.get('reason') == 'scalar_model_counterexample_unresolved':
            failures.append({'stage':'scalar_model_review','reason':'scalar_model_counterexample_unresolved'})
        if completion.get('reason') == 'scalar_review_required':
            failures.append({'stage':'scalar_model_review','reason':'scalar_review_required'})
        if completion.get('reason') == 'source_model_review_required':
            failures.append({'stage':'source_model_review','reason':'source_model_review_required'})
        if not failures and completion['status'] == 'unresolved':
            failures.append({'stage': 'repair_progress', 'reason': 'initial_failure_unresolved'})
        checked = {**checked, "symbol_coverage": coverage, 'repair_progress': progress, 'hardware_plan': hardware_plan}
        mode = state.get("mode", "test-double" if injected else "langchain")
        metrics = budget.metrics()
        return {"result": {
            "schema_version": "0.1", "status": "completed", "agent_version": "0.5.0",
            "message": "Current-log repair attempt finished; target build belongs to external validation.",
            "repair_scope": "current_invocation_failure",
            "strategy": mode, "modified_paths": modified, "failures": failures,
            "outcome": "stopped_with_errors" if failures else "repair_generated_unverified" if modified else "no_change",
            "failure_reason": failures[0]["reason"] if failures else None,
            "execution_stop": execution_stop(toolbox, failures[0]['reason'] if failures else None),
            "analysis": state.get("analysis", {}), "source_adapter": source,
            "candidate_changes": {"scope": "actual_workspace_changes", "paths": modified,
                "file_count": len(modified), "target_build": "not_run"},
            "knowledge_retrieval": toolbox.knowledge.summary(),
            'runtime_evidence': runtime_context(toolbox.build_evidence),
            "cython_import_review": toolbox.cython_review_summary(),
            "repair_progress": progress,
            "hardware_plan": hardware_plan,
            "plan_execution": toolbox.plan_execution_summary(summary=hardware_plan, modified=modified),
            "completion_assessment": completion,
            "agent_explanation": state.get("agent_explanation", final_explanation([])),
            "validation": checked,
            "metrics": {**metrics, "repair_rounds": state.get("rounds", 0), "modified_file_count": len(modified),
                        'investigation': toolbox.investigation.summary()},
            "model": {"source": "test-double" if injected else "api" if budget.model_calls else "not-called", "name": settings.model.model if settings.model else None, "usage": {k: metrics[k] for k in ("input_tokens", "output_tokens", "total_tokens")}},
            "llm_used": budget.model_responses > 0 and not injected,
            "diagnostics": ["No target-architecture build or official validation was run."],
        }}

    # 图声明阶段与分支；六模块通过这些节点协作，不是六模块顺序各执行一次。
    graph = StateGraph(RepairState)
    for name, node in [("prepare", prepare), ("repair", repair), ("correct", correct), ("check", check), ("finalize", finalize)]:
        graph.add_node(name, node)
    # 添加边：开始-->prepare
    graph.add_edge(START, "prepare")
    # 添加判断分支：如果是停止条件则跳转到finalize节点，否则跳转到repair节点
    graph.add_conditional_edges("prepare", lambda state: "finalize" if state.get("stopped") else "repair")
    # 添加边：repair-->check
    graph.add_edge("repair", "check")
    graph.add_edge("correct", "check")
    # 添加判断分支：根据after_check函数判断接下来是继续repair还是finalize
    graph.add_conditional_edges("check", after_check)
    # 添加边：finalize-->结束
    graph.add_edge("finalize", END)
    # compile()编译流程图，invoke()启动流程
    try:
        final=run_outer_graph(graph,settings.max_rounds,finalize)
    finally:
        # 官方客户端由本次单案例创建；结束后关闭连接，不影响原始失败分类。
        if settings.model and settings.model.hosted and model is not None:
            client = getattr(model, "http_client", None)
            if client is not None:
                try:
                    client.close()
                except Exception as exc:
                    toolbox.trace.append({"event": "model_client_close_error", "exception": type(exc).__name__})
    # 将结果和执行轨迹返回main
    return final["result"], toolbox.trace
