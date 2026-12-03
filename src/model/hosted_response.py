"""官方非流式响应检查：未完整结束的输出不能执行工具或计为成功回复。"""
from __future__ import annotations

from langchain_openai import ChatOpenAI


class ModelResponseError(RuntimeError):
    """只保留固定错误原因，不保存模型输出、请求或凭证。"""

    def __init__(self, reason: str, *, usage=None, facts=None):
        self.reason = reason
        self.usage = usage
        self.facts = facts
        super().__init__(reason)


def response_facts(message, reason=None):
    """Bounded public metadata only; never retain model text or arguments."""
    content = message.content
    text = content if isinstance(content, str) else '\n'.join(
        block['text'] for block in content if isinstance(block, dict)
        and block.get('type') == 'text' and isinstance(block.get('text'), str)) if isinstance(content, list) else ''
    reason = reason or message.response_metadata.get('finish_reason')
    return {'finish_reason': reason if reason in {None, 'stop', 'tool_calls', 'length', 'content_filter'} else 'other',
            'public_text_chars': len(text.strip()), 'valid_tool_calls': len(message.tool_calls),
            'invalid_tool_calls': len(message.invalid_tool_calls),
            'refused': bool(message.additional_kwargs.get('refusal'))}


def response_error(message, facts):
    """Compatibility endpoints may omit finish_reason, but must return usable output."""
    if facts['refused']:
        return 'model_response_refused'
    if facts['invalid_tool_calls']:
        return 'model_response_invalid_tool_arguments'
    if facts['finish_reason'] not in {None, 'stop', 'tool_calls'}:
        return 'model_response_incomplete'
    if message.tool_calls:
        if facts['finish_reason'] == 'stop' or any(not call.get('id') or not call.get('name')
                or not isinstance(call.get('args'), dict) for call in message.tool_calls):
            return 'model_response_incomplete_tool_calls'
    elif facts['finish_reason'] == 'tool_calls' or not facts['public_text_chars']:
        return 'model_response_empty_or_inconsistent'
    return None


class HostedChatOpenAI(ChatOpenAI):
    """保留 LangChain 原生工具协议；在框架使用响应之前校验结束状态。"""

    def bind_tools(self, tools, **kwargs):
        # 平台建议每轮一个工具调用；仍可进行多轮模型与工具交互。
        kwargs["parallel_tool_calls"] = False
        return super().bind_tools(tools, **kwargs)

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        result = super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)
        if len(result.generations) != 1:
            raise ModelResponseError("model_response_choice_count")
        generation = result.generations[0]
        message = generation.message
        reason = (generation.generation_info or {}).get("finish_reason")
        reason = reason or message.response_metadata.get("finish_reason")
        facts = response_facts(message, reason)
        def fail(code):
            raise ModelResponseError(code, usage=message.usage_metadata, facts=facts)
        if message.additional_kwargs.get("refusal"):
            fail("model_response_refused")
        if message.invalid_tool_calls:
            fail("model_response_invalid_tool_arguments")
        if reason == "tool_calls":
            if not message.tool_calls or any(not call.get("id") or not call.get("name") for call in message.tool_calls):
                fail("model_response_incomplete_tool_calls")
        elif reason == "stop":
            if message.tool_calls or not message.content:
                fail("model_response_empty_or_inconsistent")
        else:
            # 包括 length、content_filter 和缺失 finish_reason；不能把截断参数当作工具请求。
            fail("model_response_incomplete")
        error = response_error(message, facts)
        if error:
            fail(error)
        return result
