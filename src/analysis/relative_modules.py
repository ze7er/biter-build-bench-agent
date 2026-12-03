"""Literal local JS/TS import clues, without executing code or following links.

One hop only. These are reading suggestions, not proof that a module executes.
Package resolution, computed imports and conditional loading remain model work.
"""
from __future__ import annotations
import posixpath
import re
from pathlib import Path, PurePosixPath
from src.analysis.source_adapter import EXCLUDED

MAX_IMPORT_CHARS = 28_000
MAX_IMPORTS = 32
SUFFIXES = ('.js', '.cjs', '.mjs', '.ts', '.tsx', '.jsx', '.json')
RESERVED = EXCLUDED
IMPORT_RE = re.compile(
    r'''(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|\bimport\s+)["'](?P<path>\.{1,2}/[^"'\r\n]+)["']'''
)

def ordinary_local_path(root: Path, relative: str) -> Path | None:
    """Check every unresolved component before resolving; reject links in parents."""
    parts = PurePosixPath(relative).parts
    if not parts or relative.startswith('/') or any(p in RESERVED or p == '..' or ':' in p or '\\' in p for p in parts):
        return None
    path = root
    try:
        for part in parts:
            path = path / part
            if path.is_symlink():
                return None
        if not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
            return None
    except (OSError, ValueError):
        return None
    return path

def relative_module_paths(root: Path, parent: str, content: str) -> list[str]:
    if PurePosixPath(parent).suffix.lower() not in SUFFIXES[:-1]:
        return []
    result = []
    for match in list(IMPORT_RE.finditer(content[:MAX_IMPORT_CHARS]))[:MAX_IMPORTS]:
        raw = match.group('path')
        normalized = posixpath.normpath(posixpath.join(posixpath.dirname(parent), raw))
        if normalized.startswith('../') or normalized == '..':
            continue
        # Deliberately avoid package.json resolution and external package imports.
        choices = [normalized] if PurePosixPath(normalized).suffix else [normalized, *(normalized+s for s in SUFFIXES), *(normalized+'/index'+s for s in SUFFIXES)]
        for candidate in choices:
            if ordinary_local_path(root, candidate) is not None:
                if candidate not in result:
                    result.append(candidate)
                break
    return result
