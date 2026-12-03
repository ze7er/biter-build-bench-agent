"""只读硬件访问调查：整理证据，不把接口名字当成根因或可用后端。

扫描当前仓库的有限文件页；不读取 Agent 宿主机 /sys、/dev，不访问硬件。
函数引用只是词法位置，不是调用图；接口字符串也不证明实现参与了构建。
模型需要回读证据、确认语义和实际选择，决定复用实现还是编写新实现。
"""
from __future__ import annotations

from pathlib import Path
import re

from src.domains.portability.investigation import SOURCE_SUFFIXES
from src.domains.portability.investigation import BUILD_SUFFIXES
from src.domains.portability.investigation import source_views
from src.build.make_configuration import safe_path as _safe_relative
from src.domains.portability.architecture import PORT_IO_CALL
from src.build.build_entry import BUILD_MARKERS
from src.analysis.source_adapter import walk_files
from src.analysis.source_adapter import SourceCapabilityError

ENDPOINTS = (
    ('linux_hwmon', re.compile(r'/sys/(?:class/hwmon|devices/[^"\n]*hwmon)')),
    ('linux_thermal', re.compile(r'/sys/class/thermal')),
    ('linux_i2c_device', re.compile(r'/dev/i2c-')),
    ('physical_memory', re.compile(r'/dev/(?:mem|kmem)\b')),
    ('port_device', re.compile(r'/dev/(?:port|io)\b')),
    ('bsd_smbus', re.compile(r'(?:machine/smb\.h|/dev/smb)')),
)


def inspect_platform_io(root: Path, read, target_arch: str | None, *, paths=None,
                        prefix='', interfaces=None, offset=0, limit=12,
                        check_time=lambda: None) -> dict:
    """返回按文件分页的接口引用和系统数据入口；无线索不代表可移植。

    interfaces 由模型从前端/声明确认，用来找接口的调用与实现候选；不猜名字。
    单页最多 24 文件、512 KiB/文件、2 MiB 总量，每文件最多 8 条短证据。
    """
    interfaces = interfaces or []
    if len(interfaces) > 12 or any(not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', s) for s in interfaces):
        raise ValueError('Expected at most 12 C interface identifiers')
    if offset < 0 or not 1 <= limit <= 24 or (paths is not None and len(paths) > 40):
        raise ValueError('Invalid platform I/O page')
    prefix = _safe_relative(root, prefix).rstrip('/') + '/' if prefix else ''
    if prefix and not (root / prefix).is_dir():
        raise ValueError('prefix must name a repository directory')
    truncated = False
    if paths is not None:
        names = sorted({_safe_relative(root, p) for p in paths})
    else:
        names = []
        try:
            for path in walk_files(root / prefix if prefix else root):
                check_time()
                if 'bb_simd_vendor' in path.parts:
                    continue
                name = path.relative_to(root).as_posix()
                if path.suffix.lower() in SOURCE_SUFFIXES | BUILD_SUFFIXES or path.name.lower() in BUILD_MARKERS or name == 'debian/rules':
                    names.append(name)
        except SourceCapabilityError:
            truncated = True
        names.sort()
    items, skipped, index, used = [], [], offset, 0
    while index < len(names) and index - offset < limit:
        check_time()
        name = names[index]
        evidence = []
        try:
            _safe_relative(root, name)
            size = (root / name).stat().st_size
            if size > 512 * 1024:
                skipped.append({'path': name, 'reason': 'file_byte_limit; use bounded read_file'})
                index += 1
                continue
            if used + size > 2 * 1024 * 1024:
                break
            text = read(name)
            used += size
            build = Path(name).suffix.lower() not in SOURCE_SUFFIXES
            commentless, code = source_views(text, build)
            def add(kind, match, detail):
                evidence.append({'kind': kind, 'line': text.count('\n', 0, match.start()) + 1,
                                 'detail': detail[:120]})
            for match in PORT_IO_CALL.finditer(code):
                add('port_io_reference', match, match[0])
            for feature, pattern in ENDPOINTS:
                for match in pattern.finditer(commentless):
                    add('os_interface_candidate', match, feature + ': ' + match[0])
            for interface in interfaces:
                for match in re.finditer(r'\b' + re.escape(interface) + r'\s*\(', code):
                    add('requested_interface_reference', match, interface)
            # 引用可能在条件分支或未选中的文件里，不把出现认定为实际执行。
            if evidence:
                evidence.sort(key=lambda row: row['line'])
                items.append({'file_index': index, 'path': name, 'evidence': evidence[:8],
                              'evidence_count': len(evidence), 'evidence_truncated': len(evidence) > 8,
                              'build_selection': 'not_confirmed'})
        except (ValueError, OSError, UnicodeError) as exc:
            skipped.append({'path': name, 'reason': type(exc).__name__})
        index += 1
    return {'scope': 'platform_io_clues', 'status': 'partial' if skipped or truncated else 'observed',
            'target_arch': target_arch, 'interfaces': interfaces, 'items': items,
            'offset': offset, 'next_offset': index, 'has_more': index < len(names),
            'total': len(names), 'inventory_truncated': truncated, 'scanned_bytes': used,
            'skipped': skipped[:6], 'skipped_count': len(skipped), 'target_build': 'not_run',
            'note': 'Lexical references only, not a call graph or a proven backend. Inspect callers, OS semantics, units, failure behavior and build selection. Never read host sensors to infer the Case target.'}
