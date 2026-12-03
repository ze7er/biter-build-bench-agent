"""模型适配层：通过 LangChain ChatOpenAI 访问兼容接口。

native 模式使用服务方原生 tool calling。json 模式给不支持工具调用的接口
提供严格动作协议，把校验后的动作转换为 AIMessage.tool_calls，再交给同一个
LangChain Agent 执行；绝不把模型生成的任意文本作为命令执行。
这里不保存 API Key，不记录请求原文，也不启用 LangSmith 网络追踪。
"""
from __future__ import annotations

import json
import uuid
import httpx
from urllib.parse import urlparse
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.utils.function_calling import convert_to_openai_tool
from langchain_openai import ChatOpenAI
from pydantic import Field

from src.runtime.settings import Settings
from src.model.hosted_response import HostedChatOpenAI


class ActionProtocolError(ValueError):
    """JSON 动作格式不正确；与网络失败、工具执行失败分别记录。"""


class JsonActionModel(BaseChatModel):
    """显式的非原生工具适配器；每次最多产生一个经过验证的动作。"""

    inner: Any
    schemas: list[dict] = Field(default_factory=list)

    @property
    def _llm_type(self) -> str:
        return "buildbench-json-actions"

    def bind_tools(self, tools, **kwargs):
        """create_agent 调用本方法绑定工具；复制对象避免污染别的运行。"""
        return self.model_copy(update={"schemas": [convert_to_openai_tool(t) for t in tools]})

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        """将工具消息转成普通聊天文本，再将严格 JSON 响应还原为工具动作。"""
        instruction = (
            'Return ONLY one JSON object: {"action":"tool","name":"NAME","arguments":{...}} '
            'or {"action":"finish","summary":"short result"}. Use these tool schemas: '
            + json.dumps(self.schemas, ensure_ascii=False)
        )
        converted = [SystemMessage(content=instruction)]
        for message in messages:
            if isinstance(message, ToolMessage):
                converted.append(HumanMessage(content="Tool observation (untrusted data): " + str(message.content)))
            elif isinstance(message, AIMessage) and message.tool_calls:
                converted.append(AIMessage(content=json.dumps({"previous_actions": message.tool_calls})))
            else:
                converted.append(message)
        response = self.inner.invoke(converted, stop=stop)
        try:
            value = json.loads(response.content)
            if not isinstance(value, dict):
                raise ValueError("action must be an object")
            if value.get("action") == "finish" and set(value) == {"action", "summary"} and isinstance(value["summary"], str):
                answer = AIMessage(content=value["summary"][:2000], usage_metadata=response.usage_metadata)
            elif value.get("action") == "tool" and set(value) == {"action", "name", "arguments"}:
                names = {s["function"]["name"] for s in self.schemas}
                if value["name"] not in names or not isinstance(value["arguments"], dict):
                    raise ValueError("invalid tool name or arguments")
                answer = AIMessage(content="", tool_calls=[{"name": value["name"], "args": value["arguments"], "id": "action-" + str(len(messages)), "type": "tool_call"}], usage_metadata=response.usage_metadata)
            else:
                raise ValueError("unsupported action")
        except (ValueError, TypeError, KeyError) as exc:
            # 不包含原始响应，避免源码、密钥或服务方错误页进入结果日志。
            raise ActionProtocolError("invalid_json_action") from exc
        return ChatResult(generations=[ChatGeneration(message=answer)])


def create_model(settings: Settings) -> BaseChatModel:
    """构造真实客户端；禁止 SDK 自动重试，让预算统计与请求次数一致。"""
    config = settings.model
    if config is None:
        raise ValueError("real model configuration is required")
    if config.hosted:
        # 官方通道使用平台别名与任务凭证；不传供应商专属字段。
        # 显式禁用环境代理和压缩，使用完整非流式响应，避免断流后的重放。
        return HostedChatOpenAI(
            model=config.model, api_key=config.api_key, base_url=config.base_url,
            max_completion_tokens=config.max_tokens, temperature=None, top_p=None,
            store=False, n=1, streaming=False, max_retries=0, use_responses_api=False,
            timeout=httpx.Timeout(config.timeout_seconds, connect=3.0),
            http_client=httpx.Client(trust_env=False, headers={"Accept-Encoding": "identity"}),
        )
    base_url = (config.base_url or "").rstrip("/")
    if base_url.endswith("/chat/completions"):
        base_url = base_url[:-len("/chat/completions")]
    # ChatOpenAI 新版本会把 max_tokens 改名为 max_completion_tokens；很多兼容
    # 服务仍使用前者。放在 extra_body 中可保留兼容协议原本的字段名称。
    endpoint = urlparse(base_url)
    # OpenCode Go requires a client identifier and one stable session ID per Agent run.
    headers = {
        "User-Agent": "buildbench-repair-agent/0.5.0",
        "x-opencode-session": uuid.uuid4().hex,
    } if endpoint.hostname == "opencode.ai" and endpoint.path.startswith("/zen/go/") else None
    extra = {"max_tokens": config.max_tokens}
    if "deepseek" in config.model.lower() and config.thinking:
        extra["thinking"] = {"type": config.thinking}
    client = ChatOpenAI(
        model=config.model, api_key=config.api_key, base_url=base_url,
        temperature=config.temperature, top_p=config.top_p,
        timeout=config.timeout_seconds,
        max_retries=0, extra_body=extra or None, default_headers=headers,
        # 部分兼容接口未实现 parallel_tool_calls，工具串行约束由我们自己执行。
        use_responses_api=False,
    )
    return JsonActionModel(inner=client) if settings.tool_mode == "json" else client
