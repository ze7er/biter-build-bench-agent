"""SIMD 移植线索：有界读取当前源码，不执行编译器或预处理器。

输入是仓库、受限读取函数和案例目标架构；输出头文件、调用和对齐参数。
这里只做词法盘点，不能证明某个翻译单元一定参与构建，也不能证明条件分支
在目标机器上一定启用。模型仍须核对构建入口及公开接口，决定是否使用适配。
"""
from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import re

from src.analysis.source_adapter import SourceCapabilityError
from src.analysis.source_adapter import walk_files
from src.domains.portability.architecture import SSE_HEADERS
from src.domains.portability.architecture import X86_HEADERS
from src.domains.portability.architecture import INTRINSIC
from src.domains.portability.architecture import ARCH_GUARD

SOURCE_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'}
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"\n]+)[>"]', re.M)
COMMENTS = re.compile(r'/\*.*?\*/|//[^\n]*', re.S)
STRINGS = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
CMAKE_MINIMUM = re.compile(r'(cmake_minimum_required\s*\(\s*VERSION\s+)([0-9]+(?:\.[0-9]+){1,2})(\s*(?:FATAL_ERROR\s*)?\))', re.I)
NON_X86 = {'aarch64', 'arm64', 'arm', 'armhf', 'armel', 'riscv64', 'riscv32', 'ppc64el', 'ppc64', 's390x', 'loongarch64'}


def uncomment(text: str) -> str:
    """保留换行数，让盘点行号仍对应原始文件；结果不是完整 C/C++ 语法树。"""
    return COMMENTS.sub(lambda match: ''.join('\n' if c == '\n' else ' ' for c in match[0]), text)


def call_arguments(code: str, name: str) -> list[list[str]]:
    """读取普通函数调用的顶层参数，保留 sizeof(...) 内部的括号。"""
    result = []
    for match in re.finditer(r'\b' + re.escape(name) + r'\s*\(', code):
        depth, start, args = 1, match.end(), []
        for index in range(start, len(code)):
            char = code[index]
            if char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
                if depth == 0:
                    result.append(args + [code[start:index].strip()])
                    break
            elif char == ',' and depth == 1:
                args.append(code[start:index].strip())
                start = index + 1
        if depth:
            raise ValueError('unbalanced intrinsic call; use generic investigation tools')
    return result


def inspect_source(path: str, text: str) -> dict | None:
    """返回一个文件的 SIMD 线索；架构条件只记录存在，不推断分支语义。"""
    code = uncomment(text)
    headers = [{'name': match[1], 'line': code.count('\n', 0, match.start()) + 1}
               for match in INCLUDE.finditer(code) if match[1] in X86_HEADERS]
    executable_text = STRINGS.sub('""', code)
    calls = Counter(INTRINSIC.findall(executable_text))
    if not headers and not calls:
        return None
    allocations = []
    for args in call_arguments(executable_text, '_mm_malloc'):
        value = args[1] if len(args) == 2 else None
        literal = re.fullmatch(r'(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*', value or '')
        alignment = int(literal[1], 16 if literal and literal[1].lower().startswith('0x') else 10) if literal else None
        allocations.append({'alignment_expression': (value or '')[:80], 'literal_alignment': alignment})
    return {'path': path, 'headers': headers, 'intrinsics': sorted(calls)[:128],
            'intrinsics_truncated': len(calls) > 128, 'call_count': sum(calls.values()),
            'allocations': allocations[:64], 'allocations_truncated': len(allocations) > 64,
            'architecture_guards_present': bool(ARCH_GUARD.search(code))}


def inspect_simd_sources(root: Path, read, target_arch: str | None, check_time=lambda: None,
                         prefix: str = '', max_files: int = 256, imported_files=None) -> dict:
    """按需扫描最多 256 个、总计 8MB 的源码文本，明确报告遗漏和截断。"""
    items, skipped, scanned, total_bytes, truncated = [], [], 0, 0, False
    try:
        for path in walk_files(root):
            check_time()
            relative = path.relative_to(root).as_posix()
            if not relative.startswith(prefix) or path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            # 已由本工具部署的依赖不再作为业务源码重复调查。
            if 'bb_simd_vendor' in path.parts:
                continue
            if imported_files and relative in imported_files:
                if hashlib.sha256(path.read_bytes()).hexdigest() == imported_files[relative]:
                    continue
            if scanned >= max_files or total_bytes + path.stat().st_size > 8_000_000:
                truncated = True
                break
            scanned += 1
            total_bytes += path.stat().st_size
            try:
                item = inspect_source(relative, read(relative))
            except (ValueError, OSError, UnicodeError):
                skipped.append(relative)
                continue
            if item:
                items.append(item)
    except SourceCapabilityError:
        truncated = True
    return {'scope': 'lexical_simd_inventory_not_build_selection',
            'target_arch': target_arch, 'non_x86_target': target_arch in NON_X86,
            'items': items[:40], 'total': len(items), 'scanned_files': scanned,
            'truncated': truncated or len(items) > 40, 'skipped': skipped[:12],
            'skipped_count': len(skipped),
            'note': 'Headers may be intentionally excluded by build rules. Read callers, source guards and installation rules before applying a portability repair.'}


def required_cmake_floor(rows) -> str | None:
    """只接受原始日志明确写出的兼容下限，不猜测官网将使用哪个 CMake。"""
    versions = []
    for row in rows:
        match = re.search(r'Compatibility with CMake < ([0-9]+(?:\.[0-9]+){1,2}) has been removed', row['text'])
        if match:
            versions.append(match[1])
    return max(versions, key=lambda value: tuple(map(int, value.split('.')))) if versions else None
