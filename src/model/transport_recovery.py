"""模型请求的有限恢复策略；只解释错误，不发请求、不读取密钥。

客户端保留 ``max_retries=0``，由模型中间件统一计数和等待。这里不把异常
正文、请求地址或响应正文放进诊断；它们可能包含凭证或服务方回显的源码。
"""
from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import math
import re

import httpx
import openai


# SDK 升级可能改变导出的类名；精确名称兼容同一接口的封装层，避免把任意
# 带 status_code 属性的业务异常当成网络错误。预算和动作协议异常始终排除。
_CONNECTION_NAMES = {
    "APIConnectionError", "OpenAIConnectionError", "ConnectError", "ReadError",
    "WriteError", "CloseError", "NetworkError", "RemoteProtocolError",
}
_TIMEOUT_NAMES = {
    "APITimeoutError", "OpenAITimeoutError", "ConnectTimeout", "ReadTimeout",
    "WriteTimeout", "PoolTimeout", "TimeoutException",
}
_STATUS_DEFAULTS = {
    "BadRequestError": 400, "OpenAIBadRequestError": 400,
    "AuthenticationError": 401, "OpenAIAuthenticationError": 401,
    "PermissionDeniedError": 403, "OpenAIPermissionDeniedError": 403,
    "NotFoundError": 404, "OpenAINotFoundError": 404,
    "ConflictError": 409, "OpenAIConflictError": 409,
    "UnprocessableEntityError": 422, "OpenAIUnprocessableEntityError": 422,
    "RateLimitError": 429, "OpenAIRateLimitError": 429,
    "InternalServerError": 500, "OpenAIInternalServerError": 500,
    "ServiceUnavailableError": 503,
}
_STATUS_NAMES = set(_STATUS_DEFAULTS) | {
    "APIStatusError", "OpenAIAPIStatusError", "OpenAIStatusError", "HTTPStatusError",
}
_NONRECOVERABLE_CODES = {
    "insufficient_quota", "quota_exceeded", "billing_hard_limit_reached",
    "billing_not_active", "credit_balance_too_low", "organization_deactivated",
    "account_deactivated", "invalid_api_key", "model_not_found",
    "unsupported_model", "context_length_exceeded", "max_tokens_exceeded",
    "invalid_request_error", "content_policy_violation",
}
_QUOTA_CODES = {
    "insufficient_quota", "quota_exceeded", "billing_hard_limit_reached",
    "billing_not_active", "credit_balance_too_low",
}
_REASONS = {
    "model_connection", "model_timeout", "model_rate_limit", "model_server_error",
    "model_http_transient", "model_authentication", "model_request_rejected",
    "model_quota_exhausted", "model_transport_failure",
}
_STOP_REASONS = {
    "hosted_no_retry",
    "non_retryable", "request_attempt_limit", "total_retry_limit",
    "recovery_time_limit", "case_time_limit", "model_call_limit", "budget_limit",
}


def _sdk_types(*names: str) -> tuple[type, ...]:
    """只接收真实异常类；适配不同 SDK 版本，不以字符串解析异常正文。"""
    return tuple(value for name in names if isinstance(value := getattr(openai, name, None), type)
                 and issubclass(value, BaseException))


def _status(exc: Exception) -> int | None:
    """状态码必须为整数 HTTP 码；布尔值、任意文本均不采纳。"""
    value = getattr(exc, "status_code", None)
    if value is None:
        value = getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599:
        return value
    return _STATUS_DEFAULTS.get(type(exc).__name__)


def _body_code(exc: Exception) -> str | None:
    """只识别固定错误码；既不保存自由文本，也不再次解析响应内容。"""
    body = getattr(exc, "body", None)
    candidates = [getattr(exc, "code", None)]
    if isinstance(body, dict):
        nested = body.get("error")
        for item in (body, nested):
            if isinstance(item, dict):
                candidates.extend((item.get("code"), item.get("type")))
    return next((code for code in candidates if isinstance(code, str)
                 and code in _NONRECOVERABLE_CODES), None)


def _retry_after(exc: Exception) -> float | None:
    """保留有效的服务端最短等待时间；无效、无限大和负数均忽略。

    中间件在等待前检查恢复窗口；等待要求超过剩余窗口时停止，而不是缩短
    服务端给出的间隔后提前重试。这里不执行等待，也不放大恢复时间预算。
    """
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers is None or not hasattr(headers, "get"):
        return None
    raw = headers.get("retry-after")
    if raw is None:
        raw = headers.get("Retry-After")
    multiplier = 1.0
    if raw is None:
        raw = headers.get("retry-after-ms")
        multiplier = 0.001
    if not isinstance(raw, (int, float, str)) or isinstance(raw, bool):
        return None
    try:
        value = float(raw) * multiplier
    except (TypeError, ValueError, OverflowError):
        if not isinstance(raw, str) or len(raw) > 100:
            return None
        try:
            moment = parsedate_to_datetime(raw)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            value = (moment - datetime.now(timezone.utc)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            return None
    return value if math.isfinite(value) and value >= 0 else None


def model_error_info(exc: BaseException) -> dict | None:
    """识别模型通道错误，返回有限字段；非网络/HTTP 异常返回 None。

    连接/超时、408/409/429/5xx 可以有限重试。鉴权、请求格式、模型不存在
    及明确的余额/配额耗尽不能靠等待恢复。未知 4xx 同样不重试。
    """
    if not isinstance(exc, Exception):
        return None
    names = {cls.__name__ for cls in type(exc).__mro__}
    if names & {"BudgetExceeded", "ActionProtocolError", "ModelTransportError"}:
        return None
    name = type(exc).__name__
    sdk_connection = _sdk_types("APIConnectionError", "OpenAIConnectionError")
    sdk_timeout = _sdk_types("APITimeoutError", "OpenAITimeoutError")
    sdk_status = _sdk_types("APIStatusError", "OpenAIStatusError", "OpenAIAPIStatusError")
    is_timeout = name in _TIMEOUT_NAMES or isinstance(exc, (httpx.TimeoutException, *sdk_timeout))
    is_connection = name in _CONNECTION_NAMES or isinstance(exc, (httpx.NetworkError, httpx.RemoteProtocolError, *sdk_connection))
    is_status = name in _STATUS_NAMES or isinstance(exc, (httpx.HTTPStatusError, *sdk_status))
    if not (is_timeout or is_connection or is_status):
        return None
    # 自定义子类的类名只输出安全标识符，绝不输出异常字符串或 URL。
    error_class = name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", name) else "ModelAPIError"
    status = _status(exc)
    code = _body_code(exc)
    if code:
        retryable, reason = False, "model_quota_exhausted" if code in _QUOTA_CODES else "model_request_rejected"
    elif status in {401, 403}:
        retryable, reason = False, "model_authentication"
    elif status is not None:
        retryable = status in {408, 409, 429} or 500 <= status <= 599
        reason = ("model_rate_limit" if status == 429 else "model_server_error" if status >= 500
                  else "model_http_transient" if retryable else "model_request_rejected")
    elif is_timeout:
        retryable, reason = True, "model_timeout"
    elif is_connection:
        retryable, reason = True, "model_connection"
    else:
        retryable, reason = False, "model_request_rejected"
    result = {"retryable": retryable, "reason": reason,
              "error_class": error_class, "status_code": status}
    wait = _retry_after(exc)
    if wait is not None and retryable:
        result["retry_after_seconds"] = wait
    return result


def retry_delay(info: dict, retry_index: int) -> float:
    """第 1/2/3 次退避 2/4/8 秒，且绝不早于有效 Retry-After。

    调用方必须先检查剩余恢复窗口，容不下整个间隔就终止本次恢复。
    """
    if not isinstance(retry_index, int) or isinstance(retry_index, bool) or retry_index < 1:
        raise ValueError("retry_index must be a positive integer")
    base = float(2 ** min(retry_index, 3))
    hint = info.get("retry_after_seconds")
    if isinstance(hint, (int, float)) and not isinstance(hint, bool) and math.isfinite(hint) and hint >= 0:
        return max(base, hint)
    return base


class ModelTransportError(RuntimeError):
    """只携带脱敏分类，便于 workflow 区分连接失败与源码修复失败。"""

    def __init__(self, info: dict, exhausted_reason: str = "non_retryable") -> None:
        name = info.get("error_class")
        self.error_class = name if isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", name) else "ModelAPIError"
        status = info.get("status_code")
        self.status_code = status if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599 else None
        self.reason = info.get("reason") if info.get("reason") in _REASONS else "model_transport_failure"
        self.retryable = info.get("retryable") is True
        self.exhausted_reason = exhausted_reason if exhausted_reason in _STOP_REASONS else "non_retryable"
        self.info = {"error_class": self.error_class, "status_code": self.status_code,
                     "reason": self.reason, "retryable": self.retryable}
        super().__init__("model request could not be recovered")
