"""当前工作区绑定的src.domains.symbols工具；复用统一权限、预算与轨迹包装。"""
from __future__ import annotations

import functools


from src.domains.symbols.format import build_feature_exclusions
import hashlib
from src.domains.symbols.lto import inspect_maint_options
from src.domains.symbols.format import inspect_symbols
from src.domains.symbols.format import is_symbols_path
from src.domains.symbols.ledger import review_hint
from src.domains.symbols.progress import symbol_repair_plan
from src.tools import toolbox as _tool_context

def build_tools(self):
    def inspect_debian_symbols(path: str) -> dict:
        """Check ordinary Debian symbol-line structure; report unsupported extensions.

            Does not inspect shared-library binaries or decide why symbols are missing.
            """
        if not is_symbols_path(path):
            raise ValueError("path must name a debian/*.symbols[.arch] file")
        report = inspect_symbols(self.read(path))
        return {"path": path, **report, "issues": report["issues"][:120],
                "issue_count": len(report["issues"]),
                "unsupported_lines": report["unsupported_lines"][:120],
                "unsupported_line_count": len(report["unsupported_lines"])}


    def inspect_debian_lto() -> dict:
        """Inspect original-log LTO flags, Debian maint options and root build entries.

            Use when the current missing-export error suggests optimization. Flags are clues, not proof of causation.
            Shows aggregate library/path counts without putting the full log in context.
            Does not compile, invoke a shell or identify which exports would recover.
            """
        rules = self.read("debian/rules")
        self.lto_inspected_rules = hashlib.sha256(rules.encode()).hexdigest()
        report = inspect_maint_options(rules)
        self.symbol_coverage()  # 汇总当前候选，而非沿用过期状态。
        groups = {}
        for record in self.symbol_ledger.records:
            key = (record["path"], record["library"])
            counts = groups.setdefault(key, {"missing_count": 0, "pending_count": 0,
                                             "batch_eligible_count": 0, "independent_review_count": 0})
            counts["missing_count"] += 1
            counts["pending_count"] += record["status"] == "pending"
            hint = review_hint(record)
            counts["independent_review_count"] += hint is not None
            counts["batch_eligible_count"] += (record["status"] == "pending" and record["supported"]
                                               and hint is None and bool(record["path"]) and bool(record["library"]))
        hints = []
        for path in ("CMakeLists.txt", "Makefile", "makefile", "GNUmakefile"):
            if not self.path(path).is_file():
                continue
            lines = self.read(path).splitlines()
            for number, line in enumerate(lines, 1):
                self.budget.check_time()
                if not line.lstrip().startswith("#") and ("-flto" in line or "INTERPROCEDURAL_OPTIMIZATION" in line):
                    hints.append({"path": path, "line": number, "text": line[:240]})
        return {"original_log": self.lto_evidence, "reported_builds": self.build_evidence, "rules": report,
                "items": [{"path": path, "library": library, **counts}
                          for (path, library), counts in sorted(groups.items(), key=lambda item: -item[1]["missing_count"])][:10],
                "group_count": len(groups), "independent_review": self.symbol_ledger.independent_reviews(),
                "explicit_build_hints": hints[:10],
                "explicit_build_hint_count": len(hints),
                "next_action": "Determine the export contract from source/API evidence: restore promised exports, or maintain exact metadata for confirmed variable implementation copies. LTO flags alone do not select a repair.",
                "root_cause": "not_proven", "target_build": "not_run"}


    def list_missing_symbols(offset: int = 0, limit: int = 20, status: str = "pending", review_only: bool = False) -> dict:
        """Page the complete original-log missing-symbol ledger, including unparsed entries.

            review_only=true focuses independent template hints from original symbols.
            limit is 1..20. status=all gives stable offsets while editing; pending-only offsets change
            when decisions change. Follow next_offset until has_more=false, or start at
            offset=0 again after edits. candidate_applied is not target-build validation.
            """
        self.symbol_coverage()
        result = self.symbol_ledger.page(offset, limit, status, review_only)
        # Do not inflate every page with source snippets. The stable plan points
        # to one actionable family without needing to repeat full log searches.
        plan = symbol_repair_plan(self)
        result['decision_plan'] = {'ledger_digest': plan['ledger_digest'],
            'group_count': plan['group_count'], 'completion': plan['completion'],
            'next_tool': 'inspect_symbol_repair_plan',
            'next_action': 'Use inspect_symbol_repair_plan for grouped source candidates, then apply a supported family or state its exact unresolved evidence gap. Repeating this unchanged page is not progress.'}
        return result

    def inspect_symbol_repair_plan() -> dict:
        """Inspect all original missing exports as stable decision families.

        Provides exact original-log rows, actual metadata coverage, and bounded
        in-repository header/body lookup candidates. It does not run C++ or prove
        overload identity/ABI safety. Resolve each family once: a source repair,
        evidence-backed optional metadata, or a precise unresolved obstacle.
        Public inline/template header definitions may have variable out-of-line
        emission; being public alone does not force permanent symbol emission.
        Missing alone never justifies optional. No history or dependency index.
        """
        return symbol_repair_plan(self)


    def record_symbol_cause(ids: list[str], cause: str, evidence_path: str,
                            evidence_start_line: int, evidence_end_line: int, reason: str,
                            supported_architectures: list[str] | None = None) -> dict:
        """Classify missing exports BEFORE a generic source/build candidate.

            cause=architecture_excluded means original source intentionally omits the
            exports on this target; cite guards/build rules and give exact supported
            Debian architectures. Keep the source exclusion and adjust exact symbols
            metadata with an explicit text edit. cause=export_missing means source
            evidence says the target should provide them but export/build settings are
            wrong. cause=unknown remains pending. Classification is model-assessed,
            not execution of C/Make or proof of ABI correctness. One source edit cannot
            erase an architecture conflict. Conflicting classifications are rejected.
            """
        records = self.symbol_ledger.select(ids)
        evidence = self.validate_symbol_evidence(evidence_path, evidence_start_line, evidence_end_line, reason)
        if is_symbols_path(evidence["path"]):
            raise ValueError("cite source/build evidence, not the symbols template itself")
        if cause == "architecture_excluded" and any(not r["supported"] or not r["path"] for r in records):
            raise ValueError("architecture classification requires supported original symbol entries")
        evidence["sha256"] = hashlib.sha256(self.read(evidence["path"]).encode()).hexdigest()
        self.symbol_ledger.record_cause(ids, cause, supported_architectures or [], evidence)
        self.trace.append({"event": "symbol_cause", "cause": cause, "ids": ids,
                           "supported_architectures": supported_architectures or [],
                           "evidence_path": evidence["path"], "evidence_start_line": evidence_start_line,
                           "evidence_end_line": evidence_end_line, "reason": reason})
        return {"classified": len(ids), "cause": cause, "symbol_coverage": self.symbol_coverage(),
                "evidence_semantics": "model_assessed", "target_build": "not_run"}

    def record_symbol_decision(ids: list[str], disposition: str, evidence_path: str,
                               evidence_start_line: int, evidence_end_line: int, reason: str,
                               changed_paths: list[str] | None = None) -> dict:
        """Account for missing symbols repaired in source, or explicitly left unresolved.

            IDs come from list_missing_symbols. disposition=source_repair requires actual
            Agent-modified source/build files, not symbols-list edits; the ledger observes
            for their own edits. Cite source evidence and explain the repair. Snapshots
            invalidate accounting if restored or changed later. disposition=unresolved
            honestly records insufficient evidence and remains a failure in the result.
            Explain the specific missing source evidence or unsafe assumption; inability
            to run target validation alone does not prevent an evidence-backed candidate.
            This is model-assessed accounting, not a shared-library or build check.
            Before generic source_repair, use record_symbol_cause=export_missing.
            Architecture-excluded symbols need architecture tags, not a second build
            exclusion. Repeating exclusions already active in the original compile
            commands cannot restore exports. New exclusions may enable portable fallback.
            """
        records = self.symbol_ledger.select(ids)  # 写任何状态之前验证全部 ID。
        evidence = self.validate_symbol_evidence(evidence_path, evidence_start_line, evidence_end_line, reason)
        paths = changed_paths or []
        if len(paths) > _tool_context.MAX_CHANGED_FILES or len(set(paths)) != len(paths):
            raise ValueError("invalid changed_paths")
        snapshots = {}
        changes = []
        for path in paths:
            normalized = self.path(path).relative_to(self.root).as_posix()
            if normalized not in self.modified_paths() or is_symbols_path(normalized):
                raise ValueError("cite actual Agent-modified source/build paths, not symbols lists")
            snapshots[normalized] = hashlib.sha256(self.read(normalized).encode()).hexdigest()
            changes.append((normalized, (self.before[normalized] or b"").decode("utf-8"), self.read(normalized)))
        exclusions = build_feature_exclusions(changes) if disposition == "source_repair" else []
        def was_disabled(name):
            # 完整原始日志仍可查询，不因普通摘要截断漏掉已经生效的编译开关。
            terms = (["-D" + name + "=0 "] if name.startswith("ENABLE_")
                     else ["-D" + name + " ", "-D" + name + "=1 "])
            return any(bool(self.original_log.search(term, limit=1)["matches"])
                       if self.original_log else term in self.log for term in terms)
        if exclusions and all(was_disabled(name) for name in exclusions):
            raise ValueError("these feature exclusions were already active in original compile commands; repeating them does not restore missing exports. Inspect architecture source evidence and exact symbols requirements instead")
        # 单纯关闭 LTO 不能覆盖普通内联也会影响的模板析构导出。
        if (disposition == "source_repair" and set(snapshots) == {"debian/rules"}
                and self.lto_only_rules_edit()
                and any(review_hint(record) for record in records)):
            raise ValueError("LTO-only rules edit cannot account for unique_ptr destructor exports; inspect independent_review and source/API evidence, then use exact optional tags or a source repair retaining exports")
        # 共享 LTO 路径已有原始参数及实际 rules 修改，可登记其未验证原因。
        if disposition == "source_repair" and self.lto_evidence["observed"] and self.lto_only_rules_edit() and set(snapshots) == {"debian/rules"}:
            unclassified = [r["id"] for r in records if r["id"] not in self.symbol_ledger.causes]
            if unclassified:
                cause_evidence = {**evidence, "sha256": hashlib.sha256(self.read(evidence["path"]).encode()).hexdigest()}
                self.symbol_ledger.record_cause(unclassified, "export_missing", [], cause_evidence)
        self.symbol_ledger.record(ids, disposition, snapshots, evidence)
        self.trace.append({"event": "symbol_decision", "disposition": disposition,
                           "symbol_count": len(ids), "changed_paths": list(snapshots),
                           "evidence_path": evidence["path"],
                           "evidence_start_line": evidence_start_line,
                           "evidence_end_line": evidence_end_line,
                           "ids": list(ids), "reason": reason})
        return {"recorded": len(ids), "symbol_coverage": self.symbol_coverage(),
                "evidence_semantics": "model_assessed", "target_build": "not_run"}

    def record_lto_group_candidate(symbols_path: str, library: str, evidence_path: str,
                                   evidence_start_line: int, evidence_end_line: int,
                                   reason: str) -> dict:
        """Account once for a library group sharing an investigated LTO opt-out candidate.

            Choose an exact path/library from inspect_debian_lto after investigating
            common build evidence. Requires an actual Agent-owned LTO-only rules edit.
            Only supported pending items qualify; independent_review items ALWAYS stay
            separate. Prior tag decisions and unresolved decisions are never overwritten.
            This does not edit symbols, mark exports recovered, or run a target build.
            Cite source/build evidence and explain the common candidate and uncertainty.
            """
        normalized = self.path(symbols_path).relative_to(self.root).as_posix()
        if not is_symbols_path(normalized) or not library:
            raise ValueError("choose an exact symbols path and library from inspect_debian_lto")
        self.read(normalized)  # 路径和实际文件必须存在；不修改符号清单。
        if not self.lto_evidence["observed"] or not self.lto_only_rules_edit():
            raise ValueError("requires original-log LTO flags and an actual LTO-only rules edit")
        current = self.path("debian/rules").read_bytes()
        if current != self.last_written.get("debian/rules"):
            raise ValueError("LTO candidate changed outside this Agent")
        evidence = self.validate_symbol_evidence(evidence_path, evidence_start_line, evidence_end_line, reason)
        if is_symbols_path(evidence["path"]):
            raise ValueError("a symbols-list line is not shared LTO source/build evidence")
        self.symbol_coverage()  # 先刷新被撤销或外部改动的旧候选。
        group = [r for r in self.symbol_ledger.records
                 if r["path"] == normalized and r["library"] == library]
        if not group:
            raise ValueError("unknown path/library group; call inspect_debian_lto")
        records = [r for r in group if r["status"] == "pending" and r["supported"]
                   and review_hint(r) is None and r.get("cause") not in {"architecture_excluded", "unknown"}]
        snapshots = {"debian/rules": hashlib.sha256(self.read("debian/rules").encode()).hexdigest()}
        # 编号由程序从完整原始清单选择；模型不用逐页搬运几百个编号。
        # 分块只复用已有登记器的长度限制，不产生额外模型或工具调用。
        for offset in range(0, len(records), 64):
            self.budget.check_time()
            unclassified = [r["id"] for r in records[offset:offset + 64] if r["id"] not in self.symbol_ledger.causes]
            if unclassified:
                cause_evidence = {**evidence, "sha256": hashlib.sha256(self.read(evidence["path"]).encode()).hexdigest()}
                self.symbol_ledger.record_cause(unclassified, "export_missing", [], cause_evidence)
            self.symbol_ledger.record([r["id"] for r in records[offset:offset + 64]],
                                      "source_repair", snapshots, evidence)
        self.trace.append({"event": "lto_group_candidate", "path": normalized,
                           "library": library, "recorded": len(records),
                           "evidence_path": evidence["path"]})
        return {"recorded": len(records), "path": normalized, "library": library,
                "independent_review_excluded": sum(review_hint(r) is not None for r in group),
                "unsupported_excluded": sum(not r["supported"] for r in group),
                "cause_excluded": sum(r.get("cause") in {"architecture_excluded", "unknown"} for r in group),
                "symbol_coverage": self.symbol_coverage(),
                "candidate": "shared_lto_opt_out_unverified", "evidence_semantics": "model_assessed",
                "target_build": "not_run", "library_symbols": "not_checked"}
    tools = (inspect_debian_symbols, inspect_debian_lto, list_missing_symbols,
             inspect_symbol_repair_plan, record_symbol_cause, record_symbol_decision,
             record_lto_group_candidate)

    def optional_symbol_tool(function):
        @functools.wraps(function)
        def invoke(*args, **kwargs):
            self.ensure_symbol_evidence()
            return function(*args, **kwargs)
        return invoke
    return {fn.__name__: optional_symbol_tool(fn) for fn in tools}
