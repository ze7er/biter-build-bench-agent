"""比赛入口：加载单案例工作区，运行 LangGraph/LangChain，保存结果和轨迹。"""
# future是为了引入未来的特性，annotations是将立刻执行改为延迟求值，防止出现未定义的变量导致报错
from __future__ import annotations 

import os
import json

from src.runtime.workspace import Workspace


def main() -> int:
    """初始化路径，执行单案例流程，保存结果和不含请求原文的轨迹。"""
    # 显式关闭 LangSmith 和 LangChain 的自动云端追踪
    os.environ["LANGSMITH_TRACING"] = "false"
    os.environ["LANGCHAIN_TRACING_V2"] = "false"
    workspace = None
    trace = []
    exit_code = 0
    try:
        # 路径或模型初始化错误也必须产生非零退出码，不能伪装成正常完成。
        workspace = Workspace.load()
        from src.runtime.settings import Settings
        from src.model.configuration import hosted_environment
        from src.core.workflow import run_workflow
        # 这里涉及到了另外两个脚本workflow和setting，等把他们俩个看懂再回看
        result, trace = run_workflow(workspace, Settings.from_environment(),trace=trace)
        fatal_model_error = any(item.get("stage") in {"model", "configuration"}
                                for item in result.get("failures", []))
        if fatal_model_error or (hosted_environment() and (result.get("failures") or not result.get("llm_used"))):
            result["status"] = "failed"
            exit_code = 1
    except Exception as exc:
        # 不打印客户端异常原文，避免包含请求头、响应页或敏感仓库内容。
        stage = "model_configuration" if type(exc).__name__ == "HostedConfigurationError" else "startup"
        result = {"schema_version": "0.1", "status": "failed", "modified_paths": [], "failures": [{"stage": stage, "reason": type(exc).__name__}], "validation": {"status": "not_run", "target_build": "not_run"}, "llm_used": False}
        result['llm_used']=any(e.get('event')=='model' and e.get('response_validation')=='passed' for e in trace)
        exit_code = 1
    # 此处设计workspace类，需要先看懂workspace脚本
    # 将运行案例的结果和过程写入json
    if workspace is not None:
        workspace.write_json("agent-trace.json", trace)
        workspace.write_json("agent-result.json", result)
    # 只输出状态和脱敏分类，不打印异常原文或模型消息。
    print(json.dumps({"status": result["status"], "failures": result.get("failures", []),
                      "target_build": "not_run"}), flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
