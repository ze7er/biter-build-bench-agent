"""比赛接口层：集中解释平台路径，原子写入结果，不参与修复决策。

input 只能读取；repo 是唯一允许修改目标源码的目录；output 只放结果。
路径在启动时验证，防止错误挂载或符号链接把写操作引向输入或外部目录。
"""
from __future__ import annotations

import json
import os
# python的标准库：帮数据类自动写初始化等常用方法
from dataclasses import dataclass
# python的标准库：处理文件和目录路径的模块
from pathlib import Path

# 自动生成初始化，frozen=true表示创建后不能重新赋值了，“冻住”了
@dataclass(frozen=True)
class Workspace:
    """平台目录的规范化表示；从此所有模块使用同一组路径。"""
    # workspace是工作区，通过root记录
    root: Path
    # 输入区，用于读取案例信息和初始构建失败的证据（日志）
    input: Path
    # 在这里修改源码，平台会根据这里的代码生成修复补丁
    repo: Path
    # 这个不是比赛需要提交的，而是给我们看的结果报告agent-result.json：修复了哪里、是否修复完成等信息
    output: Path
    # 这句话的目的：可以直接调用workspace.load()，而不需要创建workspace对象
    @classmethod
    # 函数的整体任务是：找到本次案例的工作区，检查目录是否符合预期，然后创建并返回一个workspace对象
    def load(cls) -> "Workspace":
        """允许本地 BB_WORKSPACE 覆盖，正式默认值为 /workspace。"""
        # 获取工作区，默认是/workspace，resolve是得到规范化的绝对路径
        root = Path(os.environ.get("BB_WORKSPACE", "/workspace")).resolve()
        # paths列表，分别存储输入区、修改区和输出报告区
        paths = [root / "input", root / "work" / "repo", root / "output"]
        for path in paths:
            # 自底向上的检查各个区的各级目录
            for part in (path, *path.parents):
                if part == root:
                    break
                # 检查是否为符号链接
                if part.is_symlink():
                    raise ValueError("workspace paths must not contain symlinks")
            # 先获得当前这个区的绝对路径，然后检查它是否在root也就是workspace这个工作区
            if not path.resolve().is_relative_to(root):
                raise ValueError("workspace path escaped root")
        # 检查输入和修改区是否已经存在，如果不存在就报错
        if not paths[0].is_dir() or not paths[1].is_dir():
            raise ValueError("workspace input and work/repo directories are required")
        # 创建输出区目录，exist_ok如果存在也没事
        # 为什么前两个区必须实现存在呢？
        # 答：必须实现存在才能让agent继续运行，如果不存在就会报错；output不同，它是写结果的，所以不一定要事先存在
        paths[2].mkdir(parents=True, exist_ok=True)
        # 返回workspace和三个区的路径
        return cls(root, *paths)
    # 写入结果报告
    def write_json(self, name: str, value: dict | list) -> None:
        """先写临时文件再替换，避免进程中断留下半个 JSON。"""
        # result记录修改了哪些文件、遇到了什么问题；trace记录了运行过程中经过了哪些阶段、调用过哪些工具等
        if name not in {"agent-result.json", "agent-trace.json"}:
            raise ValueError("unsupported result filename")
        target = self.output / name
        # 为什么要先写入临时文件呢？
        # 答：防止写一半中断留下不完整、无法读取的json文件
        # 中断后都会重写，那加入临时文件有什么意义呢？
        # 答：如果原文件本身有完整的内容，直接写入原文件会把所有内容替换，那么原来的内容就消失了
        # 有了临时文件就会不出现这个问题了
        temporary = self.output / (name + ".tmp")
        if target.is_symlink() or temporary.is_symlink():
            raise ValueError("result files must not be symbolic links")
        temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(target)
    