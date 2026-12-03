"""流程控制的内层边界：统一限制模型调用、工具调用、token 和时间。

LangGraph 决定阶段切换，LangChain 在一个阶段内可能循环很多次。因此预算
不能只在外层节点结束后检查；中间件和每个工具入口都使用同一个 Budget。
这里不启动线程或进程，也不依赖网络。
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from threading import RLock

from src.runtime.settings import Settings


class BudgetExceeded(RuntimeError):
    """可预期的停止原因；外层捕获后仍要保存已有修改和结构化结果。"""


@dataclass
class Budget:
    """一次案例共享一个实例；锁使同轮多个工具不会绕过次数上限。"""

    settings: Settings
    started: float = field(default_factory=time.monotonic)
    model_calls: int = 0
    model_responses: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    # 成功响应与失败请求分开统计。失败可能没有服务端用量，不能伪造 token 数。
    model_request_failures: int = 0
    model_retries: int = 0
    model_recovery_seconds: float = 0.0
    # 仅供已经付费的最后一次模型回复中列出的工具使用；不会放行新的模型请求。
    paid_response_tools: dict[str, int] = field(default_factory=dict, repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)

    def check_time(self) -> None:
        """工具执行中再次检查耗时；token 只会在模型响应后变化。"""
        if self.remaining_seconds() <= 0:
            raise BudgetExceeded("wall_time_limit")

    def check(self) -> None:
        """时间和 token 的共同停止边界；次数在各自消费前检查。"""
        self.check_time()
        if self.input_tokens + self.output_tokens >= self.settings.max_tokens:
            raise BudgetExceeded("token_limit")

    def remaining_seconds(self) -> float:
        """剩余时间同时用于限制单次网络请求的超时。"""
        return self.settings.max_seconds - (time.monotonic() - self.started)

    def allow_paid_response_tools(self, names: list[str]) -> None:
        """模型响应已超限时，只放行该响应明确请求的工具调用。"""
        with self.lock:
            self.check_time()
            if self.input_tokens + self.output_tokens < self.settings.max_tokens:
                return
            for name in names:
                self.paid_response_tools[name] = self.paid_response_tools.get(name, 0) + 1

    def consume(self, kind: str, tool_name: str | None = None) -> None:
        """先记账再执行，因此失败调用也占用预算，不能无限失败重试。"""
        with self.lock:
            self.check_time()
            over_tokens = self.input_tokens + self.output_tokens >= self.settings.max_tokens
            if over_tokens and (kind != "tool" or not tool_name or self.paid_response_tools.get(tool_name, 0) <= 0):
                raise BudgetExceeded("token_limit")
            if kind == "model":
                if self.model_calls >= self.settings.max_model_calls:
                    raise BudgetExceeded("model_call_limit")
                self.model_calls += 1
            else:
                if self.tool_calls >= self.settings.max_tool_calls:
                    raise BudgetExceeded("tool_call_limit")
                if over_tokens:
                    self.paid_response_tools[tool_name] -= 1
                self.tool_calls += 1

    def record_usage(self, usage: dict | None) -> None:
        """只记录服务方返回的用量；无用量数据不伪造 token 计数。"""
        with self.lock:
            usage = usage or {}
            self.model_responses += 1
            self.input_tokens += int(usage.get("input_tokens", 0))
            self.output_tokens += int(usage.get("output_tokens", 0))

    def record_model_failure(self) -> None:
        """只由模型调用中间件记实际失败；错误消息本身不进入预算记录。"""
        with self.lock:
            self.model_request_failures += 1

    def record_model_retry(self) -> None:
        """consume 已放行的额外请求才计重试；等待后未能发出请求不计。"""
        with self.lock:
            self.model_retries += 1

    def record_model_recovery(self, seconds: float) -> None:
        """累积初次失败之后的恢复耗时；不会重置整个案例的时间边界。"""
        with self.lock:
            self.model_recovery_seconds += max(0.0, seconds)

    def metrics(self) -> dict:
        """生成不含配置密钥的统计快照。token 限制按响应后用量执行。"""
        return {
            "model_calls": self.model_calls, "tool_calls": self.tool_calls,
            "model_responses": self.model_responses,
            "input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
            "total_tokens": self.input_tokens + self.output_tokens,
            "duration_seconds": round(time.monotonic() - self.started, 3),
            'model_request_failures': self.model_request_failures, 'model_retries': self.model_retries,
            'model_recovery_seconds': round(self.model_recovery_seconds, 3),
            'failed_request_usage': 'not_reported' if self.model_request_failures else 'none',
        }
