"""工具的可纠正错误，以及只保留安全元数据的诊断记录。

模型可以看到有界的原因和纠正提示；运行轨迹只保存白名单元数据。
两者必须分开：异常文本可能含源码、绝对路径或服务商返回的信息。
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

from pydantic import ValidationError


_CODE = re.compile(r"[a-z][a-z0-9_]{0,79}\Z")
# 既有保护规则使用大小写混合的稳定标识；规则码与对外错误码分开校验，不能误删诊断。
_RULE_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,119}\Z")
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+|\[[0-9]+\])*\Z")


class ToolFailure(ValueError):
    """已知工具失败；代码供程序判断，原因和提示帮助模型一次纠正。

    details 只放字段名、相对路径、数量等元数据，不放待替换的源码。
    所有构造方共享此约定，轨迹层仍会再次筛选，避免错误地信任调用方。
    """

    def __init__(self, code: str, reason: str, *, details: dict | None = None,
                 hint: str = ""):
        super().__init__(reason)
        self.code = code if isinstance(code, str) and _CODE.fullmatch(code) else "tool_error"
        self.details = details if isinstance(details, dict) else {}
        self.hint = hint


def _location(parts) -> str:
    """把 Pydantic 的定位元组变成字段路径；不读取错误中的原始输入。"""
    return ".".join(str(part) for part in parts)[:160]


def error_feedback(exc: Exception, tool_name: str = "") -> dict:
    """给模型的错误响应；旧版 error/reason 字段保持存在且原因至多 500 字符。"""
    if isinstance(exc, ToolFailure):
        return {"error": "ValueError", "reason": str(exc)[:500],
                "error_code": exc.code, "details": exc.details,
                "hint": str(exc.hint)[:500]}
    if isinstance(exc, ValidationError):
        # 不用 str(exc)：它默认会回显 input_value，可能把源码塞进错误反馈。
        issues = []
        for item in exc.errors(include_input=True, include_url=False)[:24]:
            issue = {"field": _location(item['loc']), 'code': item['type'], 'message': item['msg'][:360]}
            if item['type'] == 'string_too_long' and isinstance(item.get('input'), str):
                maximum = item.get('ctx', {}).get('max_length')
                if type(maximum) is int and 0 <= maximum <= 10_000_000:
                    observed = len(item['input'])
                    issue.update(observed_chars=observed, max_chars=maximum,
                                 excess_chars=max(0, observed - maximum))
                    issue['message'] = f'String has {observed} characters; maximum is {maximum}. Shorten this field by at least {observed - maximum} characters.'
            if item['type'] in {'evidence_range_reversed', 'evidence_range_too_long'}:
                # 只允许本程序范围校验产生的数值；绝不透传通用 ctx.error 或原始 input。
                context = item.get('ctx', {})
                for key in ('start_line', 'end_line', 'observed_lines', 'max_lines',
                            'suggested_start_line', 'suggested_end_line'):
                    value = context.get(key)
                    if type(value) is int and abs(value) <= 10_000_000:
                        issue[key] = value
            issues.append(issue)
        fields = ", ".join(item["field"] for item in issues)
        range_issues = any(item['code'] in {'evidence_range_reversed', 'evidence_range_too_long'} for item in issues)
        progress_description = tool_name == 'record_repair_progress' and any(
            item['field']=='description' and item['code']=='string_too_long' for item in issues)
        return {"error": "ValueError", "reason": ("Invalid tool arguments: " + fields)[:500],
                "error_code": "tool_input_validation", "details": {"issues": issues},
                "hint": ('For description, write ONE short sentence of 80-200 characters. Omit log excerpts and mechanism lists; evidence_paths and changed_paths already carry supporting references. Resubmit the same item_id/status/paths with a genuinely shorter description. Do not repeat unchanged text or alter a correct source repair to solve this note-length error.'
                         if progress_description else 'Use the reported start/end/count and bounded example; copy read_file evidence_range if it covers the needed evidence. Do not resubmit unchanged invalid ranges.'
                         if range_issues else 'Correct all listed fields in one call; keep the required tool schema.')}
    if isinstance(exc, UnicodeError):
        code, hint = "repository_encoding_error", "Use a supported text file; do not overwrite undecodable data."
    elif isinstance(exc, FileNotFoundError):
        code, hint = "repository_file_missing", "Check the repository-relative path or create the intended new file first."
    elif isinstance(exc, PermissionError):
        code, hint = "repository_permission_error", "Use an allowed repository path; do not change permissions or bypass guards."
    elif isinstance(exc, OSError):
        code, hint = "repository_io_error", "Check the referenced repository path and the reported I/O condition."
    elif isinstance(exc, ValueError):
        code, hint = "invalid_tool_arguments", "Correct the reported condition before repeating this call."
    else:
        code, hint = "tool_error", "Review the tool contract before retrying."
    return {"error": type(exc).__name__, "reason": str(exc)[:500], "error_code": code,
            "details": {}, "hint": hint}


def _relative_path(value):
    """仅允许仓库相对路径；盘符、URL、上级目录和控制字符均不能进入轨迹。"""
    if not isinstance(value, str) or not 1 <= len(value) <= 500:
        return None
    value = value.replace("\\", "/")
    parsed = PurePosixPath(value)
    if (parsed.is_absolute() or ":" in value or ".." in parsed.parts
            or any(ord(char) < 32 for char in value)):
        return None
    return value


def _safe_details(details, depth=0) -> dict:
    """结构化字段也按白名单逐项检查，绝不透传任意字符串。"""
    if not isinstance(details, dict) or depth > 2:
        return {}
    result = {}
    for key in ("field",):
        value = details.get(key)
        if isinstance(value, str) and len(value) <= 160 and _FIELD.fullmatch(value):
            result[key] = value
    for key in ("path",):
        value = _relative_path(details.get(key))
        if value is not None:
            result[key] = value
    for key in ("code", "rule_code"):
        value = details.get(key)
        if isinstance(value, str) and _RULE_CODE.fullmatch(value):
            result[key] = value
    value = details.get("match_count")
    if type(value) is int and 0 <= value <= 1_000_000:
        result["match_count"] = value
    line = details.get('line')
    if type(line) is int and 1 <= line <= 10_000_000:
        result['line'] = line
    for key in ('observed_lines', 'max_lines', 'excess_lines', 'start_line', 'end_line',
                'suggested_start_line', 'suggested_end_line', 'total_lines',
                'replacement_index', 'expected_count',
                'observed_chars', 'max_chars', 'excess_chars'):
        value = details.get(key)
        if type(value) is int and (-10_000_000 if key == 'observed_lines' else 0) <= value <= 10_000_000:
            result[key] = value
    names = details.get('missing_interfaces')
    if isinstance(names, list):
        result['missing_interfaces'] = [name for name in names[:16]
                                        if isinstance(name, str) and re.fullmatch(r'[A-Za-z_]\w{0,63}', name)]
    codes = details.get('policy_codes')
    if isinstance(codes, list):
        result['policy_codes'] = [value for value in codes[:8]
                                  if isinstance(value, str) and _RULE_CODE.fullmatch(value)]
    suggested = details.get('suggested_evidence')
    if isinstance(suggested, list):
        ranges = []
        for item in suggested[:6]:
            if not isinstance(item, dict):
                continue
            path = _relative_path(item.get('path'))
            start, end = item.get('start_line'), item.get('end_line')
            if path and type(start) is int and type(end) is int and 1 <= start <= end <= 10_000_000 and end - start < 120:
                ranges.append({'path': path, 'start_line': start, 'end_line': end})
        if sum(item['end_line'] - item['start_line'] + 1 for item in ranges) <= 120:
            result['suggested_evidence'] = ranges
    # 聚合错误仍然只保存同样的元数据，错误消息不进入持久轨迹。
    issues = details.get("issues")
    if isinstance(issues, list):
        result["issues"] = [_safe_details(item, depth + 1) for item in issues[:24]]
    return result


def trace_error(feedback: dict) -> dict:
    """给轨迹的最小诊断；不能把模型可见的 reason/hint 原样写入日志。"""
    code = feedback.get("error_code") if isinstance(feedback, dict) else None
    kind = feedback.get("error") if isinstance(feedback, dict) else None
    result = {"error_code": code if isinstance(code, str) and _CODE.fullmatch(code) else "tool_error"}
    if isinstance(kind, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", kind):
        result["error_type"] = kind
    if isinstance(feedback, dict):
        details = _safe_details(feedback.get("details"))
        if details:
            result["details"] = details
    return result
