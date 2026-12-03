"""上下文层的压缩包只读检查器，不是源码包展开/回写器。
输入：源码树内的 tar/tar.gz/tar.xz 及成员筛选函数。
输出：ArchivedText 列表，路径使用 archive:// 作为只读标识。
步骤：查找归档→检查成员类型和路径→限制文本读取→返回诊断资料。
链接、设备、危险路径和过大成员不会成为可编辑文件。
源码表示支持范围由 source_adapter.py 独立判断。
"""
from __future__ import annotations

import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable


MAX_ARCHIVES = 6
MAX_ARCHIVE_MEMBERS = 10_000
MAX_MEMBER_BYTES = 256_000


@dataclass(frozen=True)
class ArchivedText:
    archive: str
    member: str
    content: str

    @property
    def virtual_path(self) -> str:
        return f"archive://{self.archive}!/{self.member}"


def is_supported_tar(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz"))


def _safe_member_name(name: str) -> str | None:
    normalized = PurePosixPath(name.replace("\\", "/"))
    if normalized.is_absolute() or not normalized.parts or ".." in normalized.parts:
        return None
    if normalized.parts[0] in {".git", ".hg", ".svn"}:
        return None
    return normalized.as_posix()


def inspect_tar_archives(
    repo_dir: Path,
    *,
    accepts_member: Callable[[str], bool],
) -> tuple[list[ArchivedText], list[str]]:
    """Read bounded UTF-8 text members without extracting anything to disk."""
    from src.analysis.source_adapter import walk_files
    archives = sorted(path for path in walk_files(repo_dir) if is_supported_tar(path))
    notes: list[str] = []
    results: list[ArchivedText] = []

    if len(archives) > MAX_ARCHIVES:
        notes.append(
            f"Archive inspection limited to {MAX_ARCHIVES} of {len(archives)} archives."
        )
        archives = archives[:MAX_ARCHIVES]

    for archive_path in archives:
        relative_archive = archive_path.relative_to(repo_dir).as_posix()
        try:
            with tarfile.open(archive_path, mode="r:*") as archive:
                # 逐个读成员，避免 getmembers 先把所有头信息装入内存。
                # 遇到巨大成员立即停止该归档，防止跳过成员时仍解压大量数据。
                logical_bytes = 0
                for index, member in enumerate(archive):
                    logical_bytes += member.size
                    if index >= MAX_ARCHIVE_MEMBERS or logical_bytes > 32_000_000:
                        notes.append(f"Archive budget reached: {relative_archive}")
                        break
                    safe_name = _safe_member_name(member.name)
                    if (
                        safe_name is None
                        or not member.isfile()
                        or member.size > MAX_MEMBER_BYTES
                        or not accepts_member(safe_name)
                    ):
                        continue
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        continue
                    data = extracted.read(MAX_MEMBER_BYTES + 1)
                    if len(data) > MAX_MEMBER_BYTES or b"\x00" in data[:8192]:
                        continue
                    results.append(
                        ArchivedText(
                            archive=relative_archive,
                            member=safe_name,
                            content=data.decode("utf-8", errors="replace"),
                        )
                    )
                    if sum(len(item.content) for item in results) >= 2_000_000:
                        notes.append("Archive text budget reached")
                        return results, notes
        except (OSError, tarfile.TarError) as exc:
            notes.append(f"Could not inspect archive {relative_archive}: {exc}")

    if results:
        notes.append(f"Read {len(results)} candidate text members from source archives.")
    return results, notes
