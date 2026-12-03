"""模型连接配置：读取环境变量和非秘密默认值，不发送网络请求。

Settings 使用本模块取得模型名、接口地址及单次请求参数；model_adapter
负责构造 ChatOpenAI。密钥只留在内存，不写进配置文件、结果或对象 repr。
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

CONFIG_PATH = Path(__file__).resolve().parent.parent / "agent_config.json"
HOSTED_VARIABLES = ("BB_MODEL_BASE_URL", "BB_MODEL_NAME", "BB_MODEL_TOKEN_FILE")
DEFAULT_MODEL = {
    "base_url": "https://api.deepseek.com", "name": "deepseek-v4-flash",
    "temperature": 0.0, "top_p": 0.95, "max_tokens": 8192,
    "timeout_seconds": 90, "thinking": "disabled",
}


class HostedConfigurationError(ValueError):
    """平台接入配置错误；错误信息不包含凭证、凭证路径或接口原文。"""


def hosted_environment() -> bool:
    """只要出现一个官方变量就按官方配置处理；缺项不能回退到个人接口。"""
    return any(name in os.environ for name in HOSTED_VARIABLES)


def bounded_int(raw, default: int, low: int, high: int, name: str) -> int:
    """解析整数并检查范围，避免无效配置直到请求发出时才暴露。"""
    try:
        value = default if raw is None else int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


def bounded_float(raw, default: float, low: float, high: float, name: str) -> float:
    """解析有界浮点数；NaN、无穷大和超范围值也会被拒绝。"""
    try:
        value = default if raw is None else float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


def thinking_setting(raw, default) -> str | None:
    """显式选择 enabled/disabled；omit、none 或空字符串表示不发送此参数。"""
    value = default if raw is None else raw
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("model.thinking must be a string or null")
    normalized = value.strip().lower()
    if normalized in {"omit", "none", ""}:
        return None
    if normalized not in {"enabled", "disabled"}:
        raise ValueError("model thinking must be enabled, disabled, or omit")
    return normalized


def load_model_defaults() -> dict:
    """读取随 Agent 提交的非秘密默认值，环境变量可以覆盖这些值。"""
    defaults = DEFAULT_MODEL.copy()
    if CONFIG_PATH.is_file():
        value = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or not isinstance(value.get("model"), dict):
            raise ValueError("src/agent_config.json must contain a model object")
        defaults.update(value["model"])
    if not isinstance(defaults["base_url"], str) or not isinstance(defaults["name"], str):
        raise ValueError("model base_url and name must be strings")
    defaults["timeout_seconds"] = bounded_int(defaults["timeout_seconds"], 90, 5, 300, "model.timeout_seconds")
    defaults["temperature"] = bounded_float(defaults["temperature"], 0.0, 0.0, 2.0, "model.temperature")
    defaults["top_p"] = bounded_float(defaults["top_p"], 0.95, 0.0, 1.0, "model.top_p")
    defaults["max_tokens"] = bounded_int(defaults["max_tokens"], 8192, 256, 65536, "model.max_tokens")
    defaults["thinking"] = thinking_setting(None, defaults["thinking"])
    return defaults


@dataclass(frozen=True)
class ModelConfiguration:
    """只保存当前 LangChain 客户端实际使用的单次请求设置。"""
    base_url: str | None
    # repr=False 使调试打印配置对象时不会展示密钥。
    api_key: str | None = field(repr=False)
    model: str
    timeout_seconds: int
    temperature: float
    top_p: float
    max_tokens: int
    thinking: str | None = None
    # 官方模式只使用平台允许的请求参数，且不自动恢复失败请求。
    hosted: bool = False

    @classmethod
    def from_environment(cls) -> "ModelConfiguration | None":
        """优先读取官方三项配置；没有官方变量时才读取本地开发配置。"""
        if hosted_environment():
            values = [os.environ.get(name, "") for name in HOSTED_VARIABLES]
            if any(not value.strip() for value in values):
                raise HostedConfigurationError("hosted_model_configuration_incomplete")
            base_url, model, token_file = values
            parsed = urlparse(base_url)
            if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                    or parsed.username or parsed.password or parsed.query or parsed.fragment
                    or not parsed.path.rstrip("/").endswith("/v1")):
                raise HostedConfigurationError("hosted_model_base_url_invalid")
            try:
                token_path = Path(token_file)
                if not token_path.is_file():
                    raise OSError("not a regular credential file")
                with token_path.open("rb") as stream:
                    raw = stream.read(16385)
                token = raw.decode("utf-8").strip()
                if len(raw) > 16384 or not token or any(char in token for char in "\r\n\x00"):
                    raise ValueError("invalid credential file")
            except (OSError, ValueError, UnicodeError):
                raise HostedConfigurationError("hosted_model_credential_unreadable") from None
            # 8192 是本 Agent 的输出选择，非平台限额；官方上限当前为 32768。
            # 不读取个人服务商的采样、thinking 或模型名来覆盖平台配置。
            return cls(base_url=base_url, api_key=token, model=model, timeout_seconds=600,
                       temperature=0.0, top_p=1.0, max_tokens=8192, thinking=None, hosted=True)
        defaults = load_model_defaults()
        bb_key = os.environ.get("BB_LLM_API_KEY")
        deepseek_key = os.environ.get("DEEPSEEK_API_KEY")
        api_key = bb_key or deepseek_key or os.environ.get("OPENAI_API_KEY")
        base_url = os.environ.get("BB_LLM_BASE_URL") or os.environ.get("OPENAI_BASE_URL")
        model = os.environ.get("BB_LLM_MODEL") or os.environ.get("OPENAI_MODEL")
        if bb_key or deepseek_key:
            base_url = base_url or defaults["base_url"]
            model = model or defaults["name"]
        if not api_key or not base_url or not model:
            return None
        return cls(
            base_url=base_url, api_key=api_key, model=model,
            timeout_seconds=bounded_int(os.environ.get("BB_LLM_TIMEOUT"), defaults["timeout_seconds"], 5, 300, "BB_LLM_TIMEOUT"),
            temperature=bounded_float(os.environ.get("BB_LLM_TEMPERATURE"), defaults["temperature"], 0.0, 2.0, "BB_LLM_TEMPERATURE"),
            top_p=bounded_float(os.environ.get("BB_LLM_TOP_P"), defaults["top_p"], 0.0, 1.0, "BB_LLM_TOP_P"),
            max_tokens=bounded_int(os.environ.get("BB_LLM_MAX_TOKENS"), defaults["max_tokens"], 256, 65536, "BB_LLM_MAX_TOKENS"),
            thinking=thinking_setting(os.environ.get("BB_LLM_THINKING"), defaults["thinking"]),
        )
