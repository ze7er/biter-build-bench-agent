"""架构调查共用规则：匹配线索，不认定目标 CPU 能力或构建根因。

这里集中维护架构别名、常见接口、指令特征和参数形式。规则并非完整 ISA
数据库；未知汇编也应被报告，不能因为没有命中某条规则就认为它可移植。
现有 SIMD 专用模块复用同一组 SSE 规则，避免两份清单逐渐产生分歧。
"""
from __future__ import annotations

import re

SSE_HEADERS = {'mmintrin.h', 'xmmintrin.h', 'emmintrin.h', 'pmmintrin.h'}
X86_HEADERS = SSE_HEADERS | {'immintrin.h', 'x86intrin.h', 'tmmintrin.h', 'smmintrin.h', 'nmmintrin.h', 'wmmintrin.h'}
INTRINSIC = re.compile(r'\b_mm(?:256|512)?_[A-Za-z0-9_]+\b')
ARCH_GUARD = re.compile(r'__(?:SSE\w*|AVX\w*|MMX|x86_64|i386)__|_M_(?:X64|IX86)|__ARM_NEON')

ALIASES = {'amd64': 'x86_64', 'x64': 'x86_64', 'x86_64': 'x86_64',
           'i386': 'x86', 'i486': 'x86', 'i586': 'x86', 'i686': 'x86', 'x86': 'x86',
           'aarch64': 'aarch64', 'arm64': 'aarch64', 'arm': 'arm', 'armhf': 'arm', 'armel': 'arm',
           'riscv64': 'riscv64', 'riscv32': 'riscv32', 'ppc64el': 'ppc64le',
           'ppc64le': 'ppc64le', 'ppc64': 'ppc64', 's390x': 's390x', 'loongarch64': 'loongarch64'}


def normalize_architecture(value: str | None) -> str | None:
    """只规范化已知名称/目标三元组；不从名称推断 AVX、SVE 或 RVV 支持。"""
    if not isinstance(value, str):
        return None
    value = value.lower().strip()
    head = value.split('-', 1)[0]
    if head.startswith(('armv6', 'armv7', 'armv8l')):
        return 'arm'
    return ALIASES.get(head)


HEADER_FEATURES = {name: ('x86', 'simd_intrinsics') for name in X86_HEADERS}
HEADER_FEATURES.update({
    'cpuid.h': ('x86', 'cpu_query'), 'x86gprintrin.h': ('x86', 'cpu_intrinsics'),
    'sys/io.h': ('x86', 'platform_io_interface'),
    'arm_neon.h': ('arm', 'neon'), 'arm_sve.h': ('arm', 'sve'),
    'arm_acle.h': ('arm', 'cpu_intrinsics'), 'riscv_vector.h': ('riscv', 'vector'),
})
# 端口访问是平台/权限接口线索，不因函数名称推断所有 OS 都支持它。
PORT_IO_CALL = re.compile(r'\b(?:iopl|ioperm|i386_iopl|in[bwl]|out[bwl]|ins[bwl]|outs[bwl])(?:_p)?\s*\(')
INTRINSIC_FEATURES = (
    (PORT_IO_CALL, 'x86', 'platform_io_interface'),
    (INTRINSIC, 'x86', 'simd_intrinsics'),
    (re.compile(r'\b(?:__get_cpuid(?:_count)?|__cpuid(?:ex)?|_xgetbv)\b'), 'x86', 'cpu_query'),
    (re.compile(r'\b(?:__?rdtscp?|_rdtscp?)\b'), 'x86', 'timestamp_counter'),
    (re.compile(r'\b_(?:pdep|pext|andn|bzhi)_(?:u32|u64)\b'), 'x86', 'bit_manipulation'),
    (re.compile(r'\b__builtin_ia32_\w+\b'), 'x86', 'cpu_intrinsics'),
    (re.compile(r'\bv(?:add|sub|mul|ld1|st1|dup|get|set|reinterpret)q?_[usfp]\d+\b'), 'arm', 'neon'),
    (re.compile(r'\bsv(?:add|sub|mul|ld1|st1|whilelt|cntw|ptrue)\w*\b'), 'arm', 'sve'),
    (re.compile(r'\b__crc32\w*\b'), 'arm', 'crc'),
    (re.compile(r'\b(?:__riscv_v\w+|__builtin_riscv_\w+)\b'), 'riscv', 'cpu_intrinsics'),
)
ASSEMBLY_FEATURES = (
    (re.compile(r'\b(?:cpuid|rdtsc|rdtscp|xgetbv|inb|outb|pdep|pext)\b|%(?:[er](?:ax|bx|cx|dx)|[xyz]mm\d+)\b', re.I), 'x86'),
    (re.compile(r'\b(?:mrs|msr|ldxr|stxr|aese|aesmc|cntvct_el0|vld1|vst1)\b', re.I), 'arm'),
    (re.compile(r'\b(?:rdcycle|rdtime|vsetvli|vsetivli|vle\d+\.v|amo\w+\.[wd])\b', re.I), 'riscv'),
)
ARCH_CONDITION = re.compile(r'\b__(?:x86_64|i386|aarch64|arm|riscv|SSE|AVX|ARM)\w*\b|_M_(?:X64|IX86|ARM\w*)\b|target_arch|CARGO_CFG_TARGET_ARCH|CMAKE_SYSTEM_PROCESSOR', re.I)
CONFIG_ARCH_ASSIGNMENT = re.compile(r'^\s*(?:export\s+|override\s+)?(?:[A-Za-z_]*ARCH|[A-Za-z_]*TARGET|[A-Za-z_]*CPU)\s*(?:[?:+]?=)', re.I)
CONFIG_TARGET_PATH = re.compile(r'[^\s]+\$\((?:[A-Za-z_]*ARCH|[A-Za-z_]*TARGET)\)[^\s]*', re.I)
PLATFORM_SELECTION = re.compile(r'\b(?:platform\.machine|sysconfig\.get_platform|CARGO_CFG_TARGET_ARCH|CMAKE_SYSTEM_PROCESSOR|Unsupported architecture)\b|\buname\s+-m\b', re.I)
OPTION = re.compile(
    r'(?<![\w-])(?:-m(?:arch|cpu|tune|abi|fpu|float-abi)(?:=|\s+)[^\s"\';,]{1,120}'
    r'|-m(?:no-)?(?:sse[\w.]*|avx[\w.]*|neon|sve[\w.]*)\b'
    r'|--target=[^\s"\';,]{1,120}|-target\s+[^\s"\';,]{1,120})'
)
ASSEMBLY_ERROR = re.compile(r'\b(?:unknown|unrecognized|unsupported|invalid|no such)\s+(?:instruction|opcode|register|mnemonic)\b|\binvalid operand\b', re.I)
OPTION_ERROR = re.compile(r'unrecognized command.line option|unknown (?:argument|target cpu)|bad value .*-(?:march|mcpu)|unsupported (?:option|architecture)|target specific option mismatch|target-specific option mismatch', re.I)


def failure_hint(text: str) -> str | None:
    """把错误现象标作调查方向；SIGILL 也可能由错误执行文件等原因造成。"""
    if ASSEMBLY_ERROR.search(text):
        return 'assembly_or_target_option'
    if OPTION_ERROR.search(text):
        return 'compiler_option_or_target_selection'
    if re.search(r'\billegal instruction\b|\bsigill\b', text, re.I):
        return 'runtime_instruction_or_invocation'
    return None
