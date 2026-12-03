"""源码表示适配层：识别可编辑源码树，保护源码包原始表示。

当前协议的本地 canonical patch 只接受 UTF-8 文本，不能把 tar.gz 的二进制
重写当作可重放补丁。因此目录输入直接修复；仅含压缩源码包的输入明确报告
能力缺口。展开后的开发案例由 development-tools/materialize_case.py 提供。
本模块不调用 Docker，不修改平台元数据，也不假称已经支持 Debian 重建。
"""
from __future__ import annotations

import os
from pathlib import Path


class SourceCapabilityError(RuntimeError):
    """源码表示不在已实现能力内；属于准备失败，不能驱动模型乱改。"""


EXCLUDED = {".git", ".hg", ".svn", ".pc", "__pycache__", "node_modules", ".venv", ".env"}
SOURCE_SUFFIXES = {".py", ".c", ".h", ".cpp", ".hpp", ".rs", ".go", ".js", ".ts", ".hs", ".sh", ".f", ".f90", ".r", ".java", ".s", ".cc"}
from src.build.build_entry import BUILD_MARKERS
MARKERS = set(BUILD_MARKERS)
SOURCE_SUFFIXES.update({".pl", ".pm", ".xs", ".cxx"})


def walk_files(root: Path, limit: int = 20000):
    """有界遍历普通文件；不进入符号链接目录，不读取 Git 或依赖缓存。"""
    visited = 0
    for parent, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = sorted(d for d in directories if d not in EXCLUDED and not (Path(parent) / d).is_symlink())
        for name in sorted(filenames):
            visited += 1
            if visited > limit:
                raise SourceCapabilityError("repository_scan_limit")
            path = Path(parent) / name
            if not path.is_symlink() and path.is_file():
                yield path


def prepare_source(root: Path) -> dict:
    """判定输入表示，不把独立 .dsc 描述文件误认为完整可编辑源码。"""
    archives, source_count, file_count = [], 0, 0
    for path in walk_files(root):
        file_count += 1
        name = path.name.lower()
        if name.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".zip", ".dsc")):
            archives.append(path.relative_to(root).as_posix())
        if path.suffix.lower() in SOURCE_SUFFIXES or name in MARKERS:
            source_count += 1
    if archives and not source_count:
        raise SourceCapabilityError("archive_only_input_requires_materialization_and_package_rebuild")
    return {"kind": "directory", "file_count": file_count, "archive_count": len(archives), "round_trip": "pending"}


def finalize_source(root: Path, modified_paths: list[str]) -> dict:
    """目录模式无需重新压缩；逐个回读最终文件以确认修改确实落盘。"""
    for relative in modified_paths:
        path = root / relative
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise SourceCapabilityError("final_path_escaped_repository")
        data = path.read_bytes()
        if b"\0" in data:
            raise SourceCapabilityError("binary_patch_not_supported")
        data.decode("utf-8")
    return {"kind": "directory", "round_trip": "verified", "verified_files": len(modified_paths)}
