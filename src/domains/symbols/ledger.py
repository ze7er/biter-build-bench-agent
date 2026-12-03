"""从完整日志提取缺失符号，并记录每条线索的处理进度。

清单留在程序内存中，模型按页读取；记录已处理只说明有修复候选或解释，
不说明共享库已恢复符号，也不代替官网目标架构构建。
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from src.domains.symbols.format import EDIT_ARCHITECTURES
from src.domains.symbols.format import is_symbols_path
from src.domains.symbols.format import normalize_architecture
from src.domains.symbols.format import parse_entry
from src.domains.symbols.format import symbol_architecture_scope
from src.analysis.build_evidence import evidence_logs
from src.analysis.build_evidence import normalize_build_line


def missing_symbols(lines, check_time=lambda: None) -> list[dict]:
    """逐行扫描原始日志；按清单路径、库名、符号去重，保留不能解析的记录。"""
    records, seen = [], set()
    path, library = None, ""
    for number, line in enumerate(lines, 1):
        if number % 256 == 0:
            check_time()
        # 终端颜色控制码不是符号内容，去除后再识别 diff 标头和缺失记录。
        line = normalize_build_line(line)
        if line.startswith("--- "):
            candidate = line[4:].split()[0] if line[4:].split() else ""
            path = candidate if is_symbols_path(candidate) else None
            library = ""
        # diff 的上下文行比清单原文多一个空格；库标头本身没有前导空格。
        header = line[1:] if line.startswith(" ") else line
        if re.match(r"^\S+\.so(?:\.\S+)?\s+\S+\s+#MINVER#", header):
            library = header.split()[0]
        if not re.match(r"^\+?#MISSING:", line):
            continue
        match = re.match(r"^\+?#MISSING:\s*[^#\r\n]+#(?P<body>.*)$", line.rstrip("\r\n"))
        body = match["body"] if match else line.rstrip("\r\n")
        entry = parse_entry(body)
        symbol = entry.symbol if entry else body
        key = (path, library, symbol)
        if key in seen:
            continue
        seen.add(key)
        identifier = hashlib.sha256(json.dumps(key, ensure_ascii=False).encode()).hexdigest()[:20]
        optional = bool(entry and any(t.partition("=")[0] == "optional" for t in entry.tags))
        records.append({"id": identifier, "path": path, "library": library,
                        "symbol": symbol, "version": entry.version if entry else None,
                        "log_line": number, "supported": entry is not None,
                        "status": "already_optional" if optional else "pending"})
    check_time()
    return records


def load_missing_symbols(input_dir: Path, check_time=lambda: None) -> list[dict]:
    """按需扫描本轮输入日志；新官方反馈作为新一轮输入，不混用历史轮次。"""
    records = []
    for path in evidence_logs(input_dir):
        with path.open(encoding="utf-8", errors="replace") as stream:
            incoming = missing_symbols(stream, check_time)
        for row in incoming:
            row["log_file"] = path.name
        records.extend(incoming)
    return records


def review_hint(record: dict) -> dict | None:
    """只根据原始符号的通用模式提供调查提示；不提供后续验证的答案。"""
    return independent_review(record["symbol"])


class SymbolLedger:
    """每个案例独立的进度表；撤销修复后，相关记录重新变为 pending。"""

    def __init__(self, records: list[dict], target_arch: str | None = None):
        self.records = records
        self.decisions: dict[str, dict] = {}
        # 缺失原因与修改候选分别保存；源码候选不能覆盖已有的架构矛盾。
        self.causes: dict[str, dict] = {}
        self.target_arch = normalize_architecture(target_arch)
        self.original_optional = {r['id'] for r in records if r['status'] == 'already_optional'}

    def record_cause(self, identifiers, cause, architectures, evidence, *, validate_only=False):
        """登记有来源的模型判断，不声称程序证明了任意 C/Make 条件。"""
        records = self.select(identifiers)
        if cause not in {"architecture_excluded", "export_missing", "unknown"}:
            raise ValueError("cause must be architecture_excluded, export_missing or unknown")
        names = sorted(architectures)
        if cause == "architecture_excluded":
            if (self.target_arch is None or not names or len(set(names)) != len(names)
                    or any(name not in EDIT_ARCHITECTURES for name in names)
                    or self.target_arch in names):
                raise ValueError("architecture_excluded needs known target and distinct supported Debian architectures excluding that target")
        elif names:
            raise ValueError("supported_architectures only applies to architecture_excluded")
        # 架构事实不能靠改写一段理由撤销，防止用第二次登记绕过清单检查。
        for record in records:
            existing = self.causes.get(record["id"])
            if existing and existing["cause"] == "architecture_excluded" and (cause != existing["cause"] or names != existing["architectures"]):
                raise ValueError("conflicting architecture cause; keep unresolved and explain the conflicting source evidence")
        if validate_only:
            return
        for record in records:
            self.causes[record["id"]] = {"cause": cause, "architectures": names, "evidence": evidence}
            record["cause"] = cause
            if names:
                record["supported_architectures"] = names

    def reconcile_existing_optional(self, read):
        """原始日志中的 optional 仍需与当前源码核对；准备阶段回读确认。"""
        for record in self.records:
            if record["status"] != "already_optional":
                continue
            try:
                entries = [parse_entry(line) for line in read(record["path"]).splitlines()]
                matches = [entry for entry in entries if entry and entry.symbol == record["symbol"]]
                valid = len(matches) == 1 and any(t.partition('=')[0] == 'optional' for t in matches[0].tags)
            except (ValueError, OSError, UnicodeError, TypeError):
                valid = False
            if not valid:
                record["status"] = "pending"

    def select(self, identifiers: list[str]) -> list[dict]:
        if not 1 <= len(identifiers) <= 64 or len(set(identifiers)) != len(identifiers):
            raise ValueError("provide 1..64 distinct missing-symbol IDs")
        known = {r["id"]: r for r in self.records}
        if any(identifier not in known for identifier in identifiers):
            raise ValueError("unknown missing-symbol ID; call list_missing_symbols first")
        return [known[i] for i in identifiers]

    def refresh(self, read, modified_paths):
        """回读候选标签或源码快照；失败、撤销、外部修改均不能沿用已处理状态。"""
        changed = set(modified_paths)
        cache, text_cache = {}, {}
        for record in self.records:
            decision = self.decisions.get(record["id"])
            cause = self.causes.get(record["id"])
            # Metadata observed after ordinary replace_text is also a real
            # candidate. Accounting must not depend on which edit tool was used.
            # This establishes presence/version only, never optional ABI safety.
            state = 'unavailable'
            try:
                path = record.get('path')
                if path and record.get('supported'):
                    if path not in cache:
                        text_cache[path] = read(path)
                        cache[path] = [parse_entry(line) for line in text_cache[path].splitlines()]
                    matches = [e for e in cache[path] if e and e.symbol == record['symbol']]
                    if not matches:
                        state = 'absent'
                    elif len(matches) != 1:
                        state = 'ambiguous'
                    elif matches[0].version != record.get('version'):
                        state = 'version_changed'
                    elif any(t.partition('=')[0] == 'optional' for t in matches[0].tags):
                        state = 'optional_present'
                    else:
                        scope = symbol_architecture_scope(text_cache[path], record['symbol'], self.target_arch)
                        state = ('architecture_excluded' if scope.get('required') is False else
                                 'required' if scope.get('required') is True else 'requirement_unknown')
            except (ValueError, OSError, UnicodeError, TypeError):
                pass
            record['metadata_state'] = state
            record.pop('metadata_accounting', None)
            if not decision and not cause and record['id'] not in self.original_optional:
                if state == 'optional_present' and record.get('path') in changed:
                    record['status'] = 'candidate_applied'
                    record['metadata_accounting'] = 'observed_direct_edit_not_semantic_review'
                else:
                    record['status'] = 'pending'
            if cause and cause["cause"] == "architecture_excluded" and record["status"] != "already_optional":
                # 即使模型已经登记了源码候选，也独立回读架构清单与证据文件。
                valid = False
                record["architecture_issue"] = "target_still_requires_symbol"
                try:
                    evidence = cause["evidence"]
                    fresh = hashlib.sha256(read(evidence["path"]).encode()).hexdigest() == evidence["sha256"]
                    scope = symbol_architecture_scope(read(record["path"]), record["symbol"], self.target_arch)
                    valid = (fresh and record["path"] in changed and scope["status"] == "known"
                             and scope["required"] is False and scope["architectures"] == cause["architectures"]
                             and scope["version"] == record["version"])
                    if not fresh:
                        record["architecture_issue"] = "source_evidence_changed_reinspect"
                    elif scope["status"] != "known":
                        record["architecture_issue"] = "unsupported_architecture_condition"
                except (ValueError, OSError, UnicodeError, TypeError, KeyError):
                    pass
                if valid:
                    record.pop("architecture_issue", None)
                if not decision or decision["status"] != "unresolved":
                    record["status"] = "candidate_applied" if valid else "pending"
                continue
            if not decision or decision["status"] == "unresolved":
                continue
            valid = False
            try:
                if decision["kind"] == "tag":
                    path = decision["path"]
                    if path not in cache:
                        cache[path] = [parse_entry(line) for line in read(path).splitlines()]
                    matches = [entry for entry in cache[path] if entry and entry.symbol == record["symbol"]]
                    valid = (path in changed and len(matches) == 1
                             and decision["tag"] in [t.partition('=')[0] for t in matches[0].tags]
                             and matches[0].version == decision["version"])
                else:
                    valid = all(path in changed and hashlib.sha256(read(path).encode()).hexdigest() == digest
                                for path, digest in decision["snapshots"].items())
            except (ValueError, OSError, UnicodeError):
                pass
            record["status"] = "candidate_applied" if valid else "pending"

    def record_tag(self, path, symbols, tag, read, evidence):
        """专用工具实际改变的普通条目可记为候选；不自动接纳其他符号或同名多库。"""
        entries = [parse_entry(line) for line in read(path).splitlines()]
        for record in self.records:
            matches = [e for e in entries if e and e.symbol == record["symbol"]]
            if (record["path"] == path and record["symbol"] in symbols and len(matches) == 1
                    and record["status"] != "already_optional"):
                self.decisions[record["id"]] = {"status": "candidate_applied", "kind": "tag",
                                               "path": path, "tag": tag, "version": matches[0].version,
                                               "evidence": evidence}
                record["status"] = "candidate_applied"

    def record(self, identifiers, disposition, snapshots, evidence):
        records = self.select(identifiers)
        if disposition not in {"source_repair", "unresolved"}:
            raise ValueError("disposition must be source_repair or unresolved")
        if disposition == "source_repair" and not snapshots:
            raise ValueError("source_repair requires actual Agent-modified source paths")
        if disposition == "source_repair":
            for record in records:
                cause = self.causes.get(record["id"])
                if not cause or cause["cause"] != "export_missing":
                    raise ValueError("record_symbol_cause first: source_repair needs export_missing; architecture-excluded exports need exact architecture metadata, unknown causes remain pending")
        for record in records:
            status = "unresolved" if disposition == "unresolved" else "candidate_applied"
            self.decisions[record["id"]] = {"status": status, "kind": "source",
                                           "snapshots": snapshots, "evidence": evidence}
            record["status"] = status

    def independent_reviews(self) -> dict:
        """只列仍待处理的优化敏感条目，避免共享构建候选掩盖独立原因。"""
        items, count = [], 0
        for record in self.records:
            hint = review_hint(record)
            if not hint or record["status"] not in {"pending", "unresolved"}:
                continue
            count += 1
            if len(items) < 5:
                items.append({"id": record["id"], "path": record["path"][:240] if record["path"] else None,
                              "path_truncated": bool(record["path"] and len(record["path"]) > 240),
                              "symbol": record["symbol"][:240],
                              "symbol_truncated": len(record["symbol"]) > 240,
                              "status": record["status"], **hint})
        return {"pending_count": count, "items": items,
                "scope": "unique_ptr_destructor_investigation_only", "target_build": "not_run"}

    def summary(self) -> dict:
        counts = Counter(r["status"] for r in self.records)
        # 报告只放短样本；完整符号通过工具分页获取，避免结果和后续提示词膨胀。
        samples = [{"id": r["id"], "path": r["path"][:240] if r["path"] else None,
                    "path_truncated": bool(r["path"] and len(r["path"]) > 240), "symbol": r["symbol"][:240],
                    "symbol_truncated": len(r["symbol"]) > 240, "status": r["status"],
                    **({"cause": r["cause"], "architecture_issue": r.get("architecture_issue")}
                       if "cause" in r else {})}
                   for r in self.records if r["status"] in {"pending", "unresolved"}][:5]
        return {"total": len(self.records), "pending": counts["pending"],
                "candidate_applied": counts["candidate_applied"], "unresolved": counts["unresolved"],
                "already_optional": counts["already_optional"],
                "unreviewed_metadata_candidates": sum(r.get('metadata_accounting') == 'observed_direct_edit_not_semantic_review' for r in self.records),
                "unsupported": sum(not r["supported"] for r in self.records),
                "samples": samples, "independent_review": self.independent_reviews(),
                "target_arch": self.target_arch,
                "architecture_pending": sum(r.get("cause") == "architecture_excluded"
                                            and r["status"] in {"pending", "unresolved"} for r in self.records),
                "scope": "missing_symbol_accounting", "target_build": "not_run"}

    def page(self, offset=0, limit=20, status="pending", review_only=False) -> dict:
        """按当前状态分页，字符超限时缩小实际页；next_offset 不跳过未返回记录。"""
        if offset < 0 or not 1 <= limit <= 20 or status not in {"all", "pending", "candidate_applied", "unresolved", "already_optional"}:
            raise ValueError("invalid missing-symbol page")
        rows = [r for r in self.records if (status == "all" or r["status"] == status)
                and (not review_only or review_hint(r) is not None)]
        items = []
        # 页长须计入新增的独立调查摘要，避免外层裁剪后 next_offset 跳过记录。
        page_summary = self.summary()
        item_budget = max(512, 11000 - len(json.dumps(page_summary, ensure_ascii=False)))
        for row in rows[offset:offset + limit]:
            item = dict(row)
            hint = review_hint(row)
            if hint:
                item["independent_review"] = hint
            # 极长或不能解析的原文明确标记；不能把截断文字当成可编辑符号名。
            if len(item["symbol"]) > 7000:
                item["symbol"] = item["symbol"][:7000]
                item["symbol_truncated"] = True
            if len(json.dumps([*items, item], ensure_ascii=False)) > item_budget:
                if items:
                    break
                # 转义后的长度也可能超限；首条至少返回 ID 和明确裁剪的资料，
                # 不能产生 has_more=true、next_offset 不前进的空页。
                for key in ("symbol", "path", "library", "version"):
                    if isinstance(item[key], str) and len(item[key]) > 240:
                        item[key] = item[key][:240]
                        item[key + "_truncated"] = True
            items.append(item)
        next_offset = offset + len(items)
        return {"items": items, "total": len(rows), "offset": offset, "next_offset": next_offset,
                "has_more": next_offset < len(rows), "summary": page_summary, "review_only": review_only,
                "note": "Use status=all for stable paging while editing. Candidate accounting is not build validation."}


PREFIX = "_ZNSt10unique_ptrI"

DESTRUCTOR = re.compile(r"^_ZNSt10unique_ptrI.+ED[012]Ev@[^@\s]+$")

def independent_review(symbol: str) -> dict | None:
    """返回待调查类型及简单类型名线索；复杂模板类型不做不可靠反解。

    名字匹配不证明接口私有、不证明关闭 LTO 后仍缺失，也不是 ABI 检查。
    类型名线索只用于源码搜索；模型还要查看定义、公开头文件和安装规则。
    """
    if not DESTRUCTOR.fullmatch(symbol):
        return None
    remainder = symbol[len(PREFIX):]
    nested = remainder.startswith("N")
    if nested:
        remainder = remainder[1:]
    names = []
    # 只解释“长度+名称”及简单命名空间；模板、替换编码等保留为未反解。
    for _ in range(16):
        length = re.match(r"\d{1,3}(?!\d)", remainder)
        if not length:
            break
        size = int(length[0])
        name = remainder[len(length[0]):len(length[0]) + size]
        if not 0 < size <= 120 or len(name) != size or not re.fullmatch(r"[A-Za-z_]\w*", name):
            names = []
            break
        names.append(name)
        remainder = remainder[len(length[0]) + size:]
        if not nested or remainder.startswith("E"):
            break
    hint = "::".join(names) if names and (not nested or remainder.startswith("E")) else None
    if hint and len(hint) > 240:
        hint = None
    return {"family": "std_unique_ptr_destructor", "type_hint": hint,
            "search_name": names[-1] if hint else None,
            "reason": "Ordinary compile-time inlining can affect this template export independently of LTO. Inspect source ownership, public headers and install rules before optional tags or a source repair.",
            "scope": "investigation_hint_not_residual_symbol_detection"}
