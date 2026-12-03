"""运行配置：把环境变量转换成有明确边界的配置对象。

属于横贯六层的配置模块。密钥只从环境读取，不写入 JSON、轨迹或结果。
模型连接由 model/configuration.py 解析；这里管理整个工具循环共享的预算。
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from src.model.configuration import ModelConfiguration


def integer(name: str, default: int, low: int, high: int) -> int:
    """读取一个整数并验证范围；错误配置必须在调用模型之前暴露。"""
    value = int(os.environ.get(name, str(default)))
    if not low <= value <= high:
        raise ValueError(f"{name} must be in [{low}, {high}]")
    return value


@dataclass(frozen=True)
class Settings:
    """单案例预算。frozen 防止模型工具或流程节点意外修改限制。"""

    model: ModelConfiguration | None
    tool_mode: str = "native"
    # 111 案例开发阶段优先给足调查和修复机会；所有轮次共用这些预算，不逐轮重置。
    max_model_calls: int = 96
    max_tool_calls: int = 256
    # 累计输入 + 输出 Token；不是单次请求或服务商的上下文窗口大小。
    max_tokens: int = 5000000
    # 时间、模型/工具次数和外层轮数同时限制循环；达到任一边界即停止。
    max_seconds: int = 1800
    max_rounds: int = 3
    # 请求前检查消息字符数，给较大的源码上下文留空间。
    max_context_chars: int = 250000
    # 重试只重复失败的模型请求；所有尝试仍消耗上面的模型次数与总时间。
    max_model_retries: int = 3
    max_model_retry_total: int = 8
    max_model_recovery_seconds: int = 90

    @classmethod
    def from_environment(cls) -> "Settings":
        """显式选择 native/json；不会在真实接口失败后偷偷切换模式。"""
        model = ModelConfiguration.from_environment()
        hosted = bool(model and model.hosted)
        mode = "native" if hosted else os.environ.get("BB_TOOL_MODE", "native")
        if mode not in {"native", "json"}:
            raise ValueError("BB_TOOL_MODE must be native or json")
        return cls(
            model=model, tool_mode=mode,
            max_model_calls=integer("BB_MAX_MODEL_CALLS", cls.max_model_calls, 1, 100),
            max_tool_calls=integer("BB_MAX_TOOL_CALLS", cls.max_tool_calls, 1, 500),
            max_tokens=integer("BB_MAX_TOTAL_TOKENS", cls.max_tokens, 1024, 10000000),
            # 当前 Hosted Smoke 最长20分钟，预留30秒生成结果；这是内部保护而非正式 Case 限额。
            max_seconds=min(integer("BB_MAX_SECONDS", cls.max_seconds, 5, 3600), 1170) if hosted else integer("BB_MAX_SECONDS", cls.max_seconds, 5, 3600),
            max_rounds=integer("BB_MAX_REPAIR_ROUNDS", cls.max_rounds, 1, 5),
            max_context_chars=integer("BB_MAX_CONTEXT_CHARS", cls.max_context_chars, 4000, 500000),
            max_model_retries=0 if hosted else integer('BB_MODEL_REQUEST_RETRIES', cls.max_model_retries, 0, 5),
            max_model_retry_total=0 if hosted else integer('BB_MODEL_RETRY_TOTAL', cls.max_model_retry_total, 0, 20),
            max_model_recovery_seconds=0 if hosted else integer('BB_MODEL_RECOVERY_SECONDS', cls.max_model_recovery_seconds, 0, 600),
        )
