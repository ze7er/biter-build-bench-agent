"""Debian 符号清单的有限结构检查与架构标签编辑，不执行构建。

这里不推断符号为什么缺失，也不把所有缺失符号改成可选。
只处理可明确解析的普通符号行；引号、模式和 include 等扩展保留原文，
返回未覆盖信息，避免把有限检查冒充完整的 dpkg-gensymbols 检查。
"""
from __future__ import annotations
# 正则表达式模块，用一段规则来判断文字的格式是否符合要求
import re
from dataclasses import dataclass
from pathlib import PurePosixPath


# 使用 Debian 打包名称，覆盖当前需要的三种架构；不同于 uname 的 x86_64/aarch64。
# 这里只验证编辑参数，不判断符号应在哪个架构导出；也不猜测通配符或否定条件。
# frozenset表明集合不可修改
EDIT_ARCHITECTURES = frozenset({"amd64", "arm64", "riscv64"})
ARCHITECTURE_ALIASES = {"x86_64": "amd64", "aarch64": "arm64",
                        "amd64": "amd64", "arm64": "arm64", "riscv64": "riscv64"}
# re.compile()把规则准备成一个可以重复使用的对象
SYMBOLS_PATH = re.compile(r"(?:[^/]+\.)?symbols(?:\.[A-Za-z0-9_-]+)?$")
# 上一条规则检查文件名，这条规则用于解析符号清单中的一行内容
ENTRY = re.compile(
    r"^(?P<indent>[ \t]+)(?:\((?P<tags>[^()\r\n]*)\))?"
    r"(?P<symbol>[^\s()\"']+@[^\s()\"']+)[ \t]+"
    r"(?P<version>\S+)(?P<tail>[^\r\n]*)$"
)

# 保存解析出来的一条符号记录
@dataclass(frozen=True) # 会根据下面声明的字段自动生成初始化等方法 避免处理过程中意外改变已解析的记录
class SymbolEntry:
    """一行普通符号的可编辑部分；版本和尾部依赖字段原样保留。"""
    # 举例： (arch=amd64)jody_block_hash_avx2@Base 2.0.1
    indent: str # “ ”
    tags: tuple[str, ...] # (arch=amd64)
    symbol: str # jody_block_hash_avx2@Base
    version: str # 2.0.1
    tail: str # “”

""" 
debian/libjodycode2.symbols        → True
debian/libdemo.symbols.riscv64    → True
src/libjodycode2.symbols          → False
debian/subdir/libdemo.symbols     → False 
"""
def is_symbols_path(path: str) -> bool:
    """只识别 debian/ 直属 symbols 清单，不把任意同名源码当成打包清单。"""
    # 先用//替换\，然后按POSIX路径规则理解这个字符串，pure表示只处理路径文字，不访问磁盘也不检查文件是否存在
    # .parts将路径拆分，取出各个组成部分，拼成元组
    parts = PurePosixPath(path.replace("\\", "/")).parts
    # 对比是否匹配
    return len(parts) == 2 and parts[0] == "debian" and bool(SYMBOLS_PATH.fullmatch(parts[1]))

# 负责拆分数据
def parse_entry(line: str) -> SymbolEntry | None:
    """不支持的扩展行返回 None；编辑器不得猜测其结构。"""
    # 删掉字符串中的回车和换行，再匹配
    match = ENTRY.fullmatch(line.rstrip("\r\n"))
    if not match:
        return None
    tags = tuple(match["tags"].split("|")) if match["tags"] is not None else ()
    return SymbolEntry(match["indent"], tags, match["symbol"], match["version"], match["tail"])


def normalize_architecture(name: str | None) -> str | None:
    """只转换已知平台名称；未知架构返回 None，不从机器运行环境猜目标。"""
    return ARCHITECTURE_ALIASES.get(name) if isinstance(name, str) else None


def symbol_architecture_scope(text: str, symbol: str, target: str | None) -> dict:
    """解释唯一普通符号的精确正向 arch 标签；复杂条件明确返回未覆盖。

    这里只回答清单在当前目标架构上是否要求该符号，不证明源代码的架构性质。
    不支持 include、多库同名、否定、通配符及位数/字节序条件，避免猜测。
    """
    target = normalize_architecture(target)
    entries = [entry for line in text.splitlines() if (entry := parse_entry(line))
               and entry.symbol == symbol]
    if target is None or len(entries) != 1:
        return {"status": "unsupported", "required": None, "architectures": []}
    entry = entries[0]
    tags = [tag for tag in entry.tags if tag.partition("=")[0]
            in {"arch", "arch-bits", "arch-endian"}]
    if not tags:
        return {"status": "known", "required": True, "architectures": [],
                "version": entry.version}
    if len(tags) != 1 or not tags[0].startswith("arch="):
        return {"status": "unsupported", "required": None, "architectures": []}
    names = tags[0][5:].split()
    if not names or len(set(names)) != len(names) or any(n not in EDIT_ARCHITECTURES for n in names):
        return {"status": "unsupported", "required": None, "architectures": []}
    return {"status": "known", "required": target in names,
            "architectures": sorted(names), "version": entry.version}


def build_feature_exclusions(changes: list[tuple[str, str, str]]) -> list[str]:
    """有限识别只新增关闭功能的构建修改，返回需要核对原始参数的开关名。

    这不是 Make/CMake 解释器。仅覆盖新增 NO_/DISABLE_ 开关或 ENABLE_=OFF，
    且没有其他可执行修改的情况。关闭 LTO/IPO 优化可能恢复导出，另行调查。
    只有原始编译参数证明这些开关已经生效，调用者才能拦截重复排除候选。
    新关闭某条路径可能启用可移植回退，不能仅凭关闭开关一概拒绝。
    遇到源码修改、删除语句或不认识的构建语句，返回空列表而不误拦截。
    """
    import difflib

    disabled = set()
    for path, before, after in changes:
        if PurePosixPath(path).name.lower() not in {"makefile", "gnumakefile", "cmakelists.txt", "rules", "meson.build"}:
            return []
        for line in difflib.ndiff(before.splitlines(), after.splitlines()):
            if line[:2] not in {"+ ", "- "}:
                continue
            statement = line[2:].strip()
            if not statement or statement.startswith("#"):
                continue
            if line.startswith("- "):
                return []
            if re.match(r"^(?:ifn?eq\b|ifn?def\b|endif\b|else\b)", statement):
                continue
            match = re.fullmatch(r"(?:export\s+)?(?P<name>[A-Z][A-Z0-9_]*)\s*[:?+]?=\s*(?P<value>1|0|ON|OFF|TRUE|FALSE|true|false)(?:\s*#.*)?", statement)
            if not match or re.search(r"(?:^|_)(?:LTO|IPO|OPTIMIZ\w*)(?:_|$)", match["name"]):
                return []
            name, value = match["name"], match["value"].upper()
            if ((name.startswith(("NO_", "DISABLE_")) and value in {"1", "ON", "TRUE"})
                    or (name.startswith("ENABLE_") and value in {"0", "OFF", "FALSE"})):
                disabled.add(name)
                if len(disabled) > 16:
                    return []  # 核对原始日志的工作量保持有限。
            else:
                return []
    return sorted(disabled)


def inspect_symbols(text: str) -> dict:
    """查常见格式问题，明确列出未支持行；不读取或验证共享库的实际符号。"""
    # 已经识别出的格式问题，当前检查器无法处理的行号
    issues, unsupported = [], []
    header_lines = {}
    # 计数器，每成功解析一条普通符号记录就加一
    checked = 0
    # 记录已经出现的符号集合
    seen: set[str] = set()
    # 把编号交给number，把文字交给line
    for number, line in enumerate(text.splitlines(), 1):
        # 删除字符串左端的空白
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") and not stripped.startswith("#include"):
            continue
        # SONAME 标头及 * 元数据没有符号行的前导空白，不在本检查器范围内。
        if not line[:1].isspace() and not stripped.startswith("#include"):
            if not stripped.startswith("*"):
                header = re.match(r"^([^\s]+\.so(?:\.[^\s]+)?)\s+\S+\s+#MINVER#(?:\s|$)", line)
                if header:
                    soname = header[1]
                    if soname in header_lines:
                        issues.append({"line":number, "code":"duplicate_soname_section", "soname":soname,
                                       "first_line":header_lines[soname],
                                       "hint":"Inspect all SONAME headers, the exports inside each section, and the package install list. Restore the correct library ownership; keep distinct C and C++ wrappers separate."})
                    else:
                        header_lines[soname] = number
                seen.clear()  # 同一文件可描述多个库，各库可以导出同名符号。
            continue
        # Debian 标签必须紧贴符号；(optional) 后的空格是明确格式错误。
        if re.match(r"^[ \t]+\([^()\r\n]*\)[ \t]+\S", line):
            issues.append({"line": number, "code": "space_after_tag",
                           "hint": "Tags must touch the symbol: (optional)name@Base 1.0"})
            continue
        entry = parse_entry(line)
        if entry is None:
            unsupported.append(number)
            continue
        checked += 1
        if entry.symbol in seen:
            issues.append({"line": number, "code": "duplicate_symbol", "symbol": entry.symbol})
        seen.add(entry.symbol)
        names = [tag.partition("=")[0] for tag in entry.tags]
        if any(not tag for tag in entry.tags) or len(names) != len(set(names)):
            issues.append({"line": number, "code": "invalid_or_duplicate_tag"})
        if "arch=" in entry.tags:
            issues.append({"line": number, "code": "empty_architecture_tag"})
        # 最小版本后只允许数字依赖模板编号；行末 amd64 / (optional) 均不是标签。
        # 行内 # 注释不擅自判为错误，而是报告未覆盖，等待 Debian 工具核对。
        tail = entry.tail.strip()
        if tail.startswith("#"):
            unsupported.append(number)
        elif tail and (not tail.isascii() or not tail.isdigit()):
            issues.append({"line": number, "code": "invalid_trailing_field",
                           "hint": "Put tags before the symbol: (arch=amd64)name@Base 1.0"})
    return {"status": "source_error" if issues else "unavailable" if unsupported or not checked else "passed",
            "scope": "ordinary_symbol_structure", "checked_symbol_count": checked,
            "issues": issues, "unsupported_lines": unsupported,
            "target_build": "not_run", "library_symbols": "not_checked"}
