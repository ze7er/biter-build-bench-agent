"""原始日志访问：全文搜索和按行读取，只把有界片段交给模型。

文件由 evidence_logs 统一选择，模型不能指定路径。正常工作流只绑定这份
只读原始日志；内存输入用于工具箱独立调用，不能替代已绑定的文件。
扫描采用有界 readline，长行也检查时间；不根据报错关键词决定哪些行可读取。
"""
from __future__ import annotations

import io
import hashlib
from functools import cached_property
import json
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from src.analysis.build_evidence import ANSI
from src.analysis.build_evidence import evidence_logs
from src.analysis.repair_alignment import evidence_id

SCAN_CHARS = 65_536
LINE_CHARS = 500
RESULT_CHARS = 10_000  # 留出工具箱总上限 12000 字符的余量。


@dataclass(frozen=True)
class OriginalLog:
    """一个案例的固定日志源；工具只能传查询词或行号，不能换文件。"""
    _path: Path | None
    _check_time: Callable[[], None] = field(repr=False)
    _text: str | None = field(default=None, repr=False)

    @classmethod
    def from_input(cls, input_dir: Path, check_time=lambda: None) -> "OriginalLog":
        """沿用统一的原始日志规则；缺失时保持缺失，不猜测其他日志。"""
        paths = evidence_logs(input_dir)
        return cls(paths[0] if paths else None, check_time)

    @classmethod
    def from_text(cls, text: str, check_time=lambda: None) -> "OriginalLog":
        """支持工具箱独立使用的内存输入；正式工作流显式绑定文件源。"""
        return cls(None, check_time, text)

    @cached_property
    def version(self):
        hasher = hashlib.sha256()
        if self._path is None:
            hasher.update((self._text or '').encode())
        else:
            if self._path.is_symlink() or not self._path.is_file():
                raise ValueError('original log must be an ordinary file')
            with self._path.open('rb') as stream:
                while block := stream.read(SCAN_CHARS):
                    self._check_time()
                    hasher.update(block)
        return hasher.hexdigest()

    def metadata(self) -> dict:
        """只公开文件名和来源范围，避免把宿主路径放入模型上下文。"""
        return {"log_file": self._path.name if self._path else None, 'log_version': self.version,
                "scope": "original_log_only" if self._text is None else "provided_log",
                "available": self._path is not None or self._text is not None}

    def _open(self):
        """每次读取重新检查固定文件；文件失效时不回退到其他输入。"""
        self._check_time()
        if self._path is None:
            return io.StringIO(self._text or "")
        if self._path.is_symlink() or not self._path.is_file():
            raise ValueError("original log source must remain a regular non-symlink file")
        return self._path.open("r", encoding="utf-8", errors="replace")

    def iter_line_excerpts(self):
        """供程序提取构建命令；逐行有界读取，同样检查时间，不向模型倾倒全文。"""
        yield from self._rows()

    def _rows(self, query: str | None = None, case_sensitive: bool = False):
        """流式扫描原始行；匹配可跨读取块，返回的文字仍最多 500 字符。

        不缓存整份文件，也不把超长单行完整放入内存。搜索命中行中间时，
        返回命中位置附近原文，并标明片段起始列，避免只看到无关行首。
        """
        pattern = re.compile(re.escape(query), 0 if case_sensitive else re.IGNORECASE) if query else None
        number, length = 1, 0
        prefix, carry, excerpt = "", "", None
        excerpt_column, pending = 1, False
        with self._open() as stream:
            while True:
                self._check_time()
                piece = stream.readline(SCAN_CHARS)
                if not piece:
                    if pending:
                        text = prefix if excerpt is None else excerpt
                        yield {"number": number, "text": ANSI.sub("", text),
                               "text_start_column": excerpt_column,
                               "text_truncated": length > len(text), "matched": pattern is None or excerpt is not None}
                    break
                pending = True
                body = piece.removesuffix("\n")
                prefix += body[:max(0, LINE_CHARS - len(prefix))]
                if pattern is not None and excerpt is None:
                    window = carry + body
                    match = pattern.search(window)
                    if match:
                        start = max(0, match.start() - 80)
                        excerpt = window[start:start + LINE_CHARS]
                        excerpt_column = length - len(carry) + start + 1
                    carry = window[-(len(query) - 1):] if len(query) > 1 else ""
                length += len(body)
                if piece.endswith("\n"):
                    text = prefix if excerpt is None else excerpt
                    yield {"number": number, "text": ANSI.sub("", text),
                           "text_start_column": excerpt_column,
                           "text_truncated": length > len(text), "matched": pattern is None or excerpt is not None}
                    number, length = number + 1, 0
                    prefix, carry, excerpt = "", "", None
                    excerpt_column, pending = 1, False

    @staticmethod
    def _fit(result: dict, key: str, max_chars: int, tail: bool = False) -> dict:
        """按实际返回条目更新游标，再限制 JSON 长度，防止翻页跳过被裁剪项。"""
        rows = result[key]
        while True:
            result["returned"] = len(rows)
            if key == "matches":
                result["next_offset"] = result["offset"] + len(rows)
                result["has_more"] = result["next_offset"] < result["total"]
            else:
                result["start_line"] = rows[0]["number"] if rows else min(max(1, result["requested_start_line"]), result["total_lines"] + 1)
                result["next_line"] = rows[-1]["number"] + 1 if rows else result["start_line"]
                result["has_more"] = result["next_line"] <= result["total_lines"]
            if len(json.dumps(result, ensure_ascii=False)) <= max_chars:
                return result
            if not rows:
                raise ValueError("log result metadata exceeds character limit")
            rows.pop(0 if tail else -1)
            result["truncated"] = True

    def search(self, query: str, offset: int = 0, limit: int = 30, case_sensitive: bool = False) -> dict:
        """全文文字搜索；offset 按匹配行计数，不限制搜索到的原始位置。"""
        if not isinstance(query, str) or not query or len(query) > 500 or "\n" in query or "\r" in query:
            raise ValueError("query must contain 1..500 characters on one line")
        if offset < 0 or not 1 <= limit <= 30:
            raise ValueError("offset must be nonnegative and limit must be 1..30")
        matches, total, total_lines = [], 0, 0
        for row in self._rows(query, case_sensitive):
            total_lines = row["number"]
            if not row.pop("matched"):
                continue
            if offset <= total < offset + limit:
                matches.append({"line": row.pop("number"), **row})
            total += 1
        result = {**self.metadata(), "query": query, "offset": offset,
                  "case_sensitive": case_sensitive, "total": total, "total_lines": total_lines,
                  "matches": matches, "truncated": any(r["text_truncated"] for r in matches)}
        for row in matches:
            row['evidence_id'] = evidence_id(self.version, row)
        return self._fit(result, "matches", RESULT_CHARS)

    def read(self, start_line: int = 0, max_lines: int = 60, *, max_chars: int = RESULT_CHARS) -> dict:
        """按原始行号读取；start_line=0 取末尾，正数从该行开始。

        末尾读取在字符超限时保留靠后的行；普通读取保留靠前的行。
        所有情况返回实际起始行、下一行和总行数，模型可据此选择相邻片段。
        """
        if start_line < 0 or not 1 <= max_lines <= 120 or not 1024 <= max_chars <= RESULT_CHARS:
            raise ValueError("start_line must be nonnegative; max_lines must be 1..120")
        rows, total_lines = deque(maxlen=max_lines) if start_line == 0 else [], 0
        for row in self._rows():
            total_lines = row["number"]
            row.pop("matched")
            if start_line == 0 or start_line <= total_lines < start_line + max_lines:
                rows.append(row)
        lines = list(rows)
        for row in lines:
            row['evidence_id'] = evidence_id(self.version, row)
        result = {**self.metadata(), "requested_start_line": start_line, "requested_lines": max_lines,
                  "tail": start_line == 0, "total_lines": total_lines, "lines": lines,
                  "truncated": any(r["text_truncated"] for r in lines)}
        return self._fit(result, "lines", max_chars, tail=start_line == 0)
