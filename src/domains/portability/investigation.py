"""通用架构调查：受限盘点源码与原始日志，提供可回读的证据位置。

输入为固定仓库、受限读取器、OriginalLog 和案例架构；输出为只读线索页。
offset/limit 按候选文件计数，超限可继续下一页；单文件摘要截断则明确提示。
文件出现、实际参与构建和目标 CPU 支持能力始终分开，不执行构建/汇编代码，
不把每个线索变成必须修复的错误，也不改变 run_check 的通过条件。
"""
from __future__ import annotations

from pathlib import Path, PurePosixPath
import re

from src.domains.portability.architecture import ARCH_CONDITION
from src.domains.portability.architecture import ASSEMBLY_FEATURES
from src.domains.portability.architecture import HEADER_FEATURES
from src.domains.portability.architecture import INTRINSIC_FEATURES
from src.domains.portability.architecture import OPTION
from src.domains.portability.architecture import PLATFORM_SELECTION
from src.domains.portability.architecture import failure_hint
from src.domains.portability.architecture import normalize_architecture
from src.domains.portability.architecture import CONFIG_ARCH_ASSIGNMENT
from src.domains.portability.architecture import CONFIG_TARGET_PATH
from src.domains.portability.architecture import PORT_IO_CALL
from src.build.build_entry import BUILD_MARKERS
from src.analysis.source_adapter import EXCLUDED
from src.analysis.source_adapter import SourceCapabilityError
from src.analysis.source_adapter import walk_files

SCOPE = 'architecture_dependency_clues'
SOURCE_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx', '.s', '.asm', '.rs'}
BUILD_SUFFIXES = {'.cmake', '.mk', '.am', '.ac', '.in', '.pl', '.pm', '.py', '.toml', '.json', '.cfg', '.sh'}
# 字符串先于其中的 // 被识别，避免把 URL/字符串内容误当代码注释。
TOKENS = re.compile(r'(?P<string>"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\\n])\')|(?P<comment>//[^\n]*|/\*.*?\*/)', re.S)
INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"\n]+)[>"]', re.M)
ASM = re.compile(r'\b(?:__asm__|__asm|asm|global_asm)\s*(?:(?:volatile|__volatile__|inline|goto)\s*)*!?\s*\(')
LOG_QUERIES = ('-march', '-mcpu', '-mabi', '-mavx', '-msse', '-mfpu', '--target',
               'unrecognized command-line option', 'unknown instruction', 'unknown mnemonic', 'no such instruction', 'Bad substitution',
               'Unsupported architecture', 'Illegal instruction')


def _blank(text: str) -> str:
    return ''.join('\n' if char == '\n' else ' ' for char in text)


def source_views(text: str, build_script: bool = False) -> tuple[str, str]:
    """生成去注释视图与代码视图，均保留字符位置；不是完整语法分析器。"""
    if build_script:
        # 配置文件中的字符串本身可能包含编译选项；只去掉整行注释。
        commentless = re.sub(r'(?m)^\s*#[^\n]*', lambda match: _blank(match[0]), text)
        return commentless, commentless
    commentless = TOKENS.sub(lambda match: _blank(match[0]) if match.lastgroup == 'comment' else match[0], text)
    code = TOKENS.sub(lambda match: _blank(match[0]), text)
    return commentless, code


def source_findings(path: str, text: str) -> list[dict]:
    """记录实际匹配行；普通字符串不会被当作 intrinsic，但保留汇编字符串。"""
    suffix = Path(path).suffix.lower()
    is_assembly = suffix in {'.s', '.asm'}
    is_build = suffix in BUILD_SUFFIXES or Path(path).name.lower() in BUILD_MARKERS or path == 'debian/rules'
    commentless, code = source_views(text, is_build and suffix not in SOURCE_SUFFIXES)
    findings = {}
    overflow = False

    def add(kind, position, detail, architecture=None, feature=None):
        nonlocal overflow
        key = kind, detail[:100], architecture
        if key in findings:
            findings[key]['occurrences'] += 1
            return
        if len(findings) >= 512:
            overflow = True
            return
        findings[key] = {'kind': kind, 'line': text.count('\n', 0, position) + 1,
                         'detail': detail[:100], 'architecture_hint': architecture,
                         'feature': feature, 'occurrences': 1}

    if is_assembly:
        # 汇编注释形式因架构而异；仅剔除整行注释，再给出明确的非语义分析标记。
        assembly = re.sub(r'(?m)^\s*[#;][^\n]*', '', text)
        hints = sorted({architecture for pattern, architecture in ASSEMBLY_FEATURES if pattern.search(assembly)})
        add('assembly_source', 0, 'Assembly file; dialect/target and build selection need investigation', ','.join(hints) or None)
    for match in INCLUDE.finditer(commentless):
        if match[1] in HEADER_FEATURES:
            architecture, feature = HEADER_FEATURES[match[1]]
            add('architecture_header', match.start(), match[1], architecture, feature)
    for pattern, architecture, feature in INTRINSIC_FEATURES:
        for match in pattern.finditer(code):
            add('architecture_intrinsic', match.start(), match[0], architecture, feature)
    if PORT_IO_CALL.search(code) or re.search(r'#\s*include\s*[<"]sys/io\.h[>"]', commentless):
        position = PORT_IO_CALL.search(code)
        add('hardware_backend_investigation', position.start() if position else 0,
            'Trace frontend interfaces, existing OS backends and actual source selection',
            feature='inspect_platform_io')
    for match in ASM.finditer(code):
        # 用剔除字符串后的括号计算边界，再回到原文读取汇编字符串。
        depth, end = 1, match.end()
        while end < min(len(code), match.end() + 8192) and depth:
            depth += (code[end] == '(') - (code[end] == ')')
            end += 1
        body = commentless[match.end():end]
        hints = sorted({architecture for pattern, architecture in ASSEMBLY_FEATURES if pattern.search(body)})
        add('inline_assembly', match.start(), body.strip()[:100], ','.join(hints) or None)
    position = 0
    for line in commentless.splitlines(keepends=True):
        if ARCH_CONDITION.search(line) and (re.match(r'\s*#\s*(?:if|elif|ifdef|ifndef)\b', line)
                                            or 'cfg' in line or is_build):
            add('architecture_condition', position, line.strip(), feature='condition_not_evaluated')
        if is_build and CONFIG_ARCH_ASSIGNMENT.search(line):
            add('architecture_variable', position, line.strip(), feature='value_and_consumers_need_review')
        if is_build and CONFIG_TARGET_PATH.search(line):
            add('target_source_path', position, line.strip(), feature='variable_selected_source')
        if is_build and re.match(r'\s*-?include\s+', line):
            add('configuration_include', position, line.strip(), feature='inspect_make_configuration')
        if is_build and re.match(r'\s*[@+\-]*cp\s+[^;&|]+(?:config|\.mk)', line):
            add('configuration_copy', position, line.strip(), feature='generated_configuration_may_be_overwritten')
        position += len(line)
    for match in PLATFORM_SELECTION.finditer(commentless if is_build else code):
        add('platform_selection', match.start(), match[0], feature='host_target_selection_needs_review')
    for match in OPTION.finditer(commentless if is_build else code):
        add('build_option', match.start(), match[0], feature='host_dependent' if '=native' in match[0] else 'cpu_requirement_not_verified')
    # 同一文件的重复调用只保留首个位置与计数，避免大量循环调用挤满工具输出。
    unique = sorted(findings.values(), key=lambda value: value['line'])
    if overflow:
        unique.append({'kind': 'finding_limit', 'line': 1, 'detail': 'Additional unique matches omitted; narrow/read this file.',
                       'architecture_hint': None, 'feature': None, 'occurrences': 1})
    return unique


def original_log_clues(log, check_time=lambda: None) -> dict:
    """复用原始日志全文搜索；长命令行按命中位置取片段，不只看行首。"""
    items, seen = [], set()
    truncated = False
    for query in LOG_QUERIES:
        check_time()
        result = log.search(query, limit=2)
        truncated |= bool(result.get('has_more') or result.get('truncated'))
        for row in result['matches']:
            key = row['line'], row.get('text_start_column', 1)
            if key in seen:
                continue
            seen.add(key)
            text = row['text']
            options = [match[0] for match in OPTION.finditer(text)]
            hint = failure_hint(text)
            if not options and not hint and 'unsupported architecture' not in text.lower() and 'bad substitution' not in text.lower():
                continue
            if len(items) >= 6:
                truncated = True
                continue
            items.append({'line': row['line'], 'column': row.get('text_start_column', 1),
                          'text': text[:200], 'options': [option[:100] for option in options[:4]], 'failure_hint': hint,
                          'text_truncated': bool(row.get('text_truncated')) or len(text) > 200,
                          'options_truncated': len(options) > 4 or any(len(option) > 100 for option in options),
                          'build_selection_verified': False})
    return {**log.metadata(), 'items': items, 'truncated': truncated,
            'note': 'Observed options/errors are clues, not proof of CPU extension support or the failing root cause. Use search_log/read_log for more context.'}


def _safe_relative(root: Path, relative: str) -> str:
    """独立校验路径，保护直接调用与工具调用；不允许链接或保留目录。"""
    value = PurePosixPath(relative.replace('\\', '/'))
    if value.is_absolute() or not value.parts or any(part == '..' or ':' in part or part in EXCLUDED for part in value.parts):
        raise ValueError('architecture inspection requires relative repository paths')
    target = root
    for part in value.parts:
        target = target / part
        if target.is_symlink():
            raise ValueError('architecture inspection does not follow symlinks')
    if not target.resolve().is_relative_to(root.resolve()):
        raise ValueError('architecture inspection path escaped root')
    return value.as_posix()


def inspect_architecture_dependencies(root: Path, read, target_arch: str | None, *,
                                      source_arch: str | None = None, prefix: str = '',
                                      paths: list[str] | None = None, preferred_paths: list[str] | None = None,
                                      offset: int = 0, limit: int = 20,
                                      check_time=lambda: None, max_bytes: int = 8_000_000) -> dict:
    """返回按候选文件游标分页的线索；每个文件仅提供短摘要，更多内容由 read_file 回读。"""
    if offset < 0 or not 1 <= limit <= 40 or (paths is not None and len(paths) > 40):
        raise ValueError('invalid architecture investigation page')
    prefix = _safe_relative(root, prefix).rstrip('/') + '/' if prefix else ''
    if prefix and not (root / prefix).is_dir():
        raise ValueError('prefix must be a repository directory; use paths for individual files')
    names, inventory_truncated = [], False
    if paths is not None:
        names = sorted({_safe_relative(root, path) for path in paths})
    else:
        try:
            for path in walk_files(root / prefix if prefix else root):
                check_time()
                name = path.relative_to(root).as_posix()
                if 'bb_simd_vendor' in path.parts:
                    continue
                if not name.startswith(prefix):
                    continue
                lower = path.name.lower()
                if path.suffix.lower() in SOURCE_SUFFIXES | BUILD_SUFFIXES or lower in BUILD_MARKERS or name == 'debian/rules':
                    names.append(name)
        except SourceCapabilityError:
            inventory_truncated = True
    preferred = preferred_paths or []
    def priority(name):
        evidence = any(name == path or name.endswith('/' + path) or path.endswith('/' + name) for path in preferred)
        build = Path(name).name.lower() in BUILD_MARKERS or name == 'debian/rules'
        source = name.startswith(('src/', 'include/', 'arch/'))
        return (-int(evidence), -int(build), -int(source), name)
    names.sort(key=priority)
    items, skipped, scanned, used, index = [], [], 0, 0, offset
    while index < len(names) and scanned < limit:
        check_time()
        name = names[index]
        size = (root / name).stat().st_size if (root / name).is_file() else 0
        if used + size > max_bytes and scanned:
            break
        if size > max_bytes:
            skipped.append({'path': name, 'reason': 'scan_byte_limit'})
            index += 1
            scanned += 1
            continue
        try:
            findings = source_findings(name, read(name))
        except (ValueError, OSError, UnicodeError) as exc:
            skipped.append({'path': name, 'reason': type(exc).__name__})
            findings = []
        if findings:
            items.append({'file_index': index, 'path': name, 'findings': findings[:5],
                          'finding_count': len(findings), 'findings_truncated': len(findings) > 5,
                          'build_selection': 'not_confirmed'})
        used += size
        index += 1
        scanned += 1
    return {'scope': SCOPE, 'status': 'partial' if skipped or inventory_truncated else 'observed' if items else 'no_clues_in_page',
            'source_arch': normalize_architecture(source_arch),
            'target_arch': normalize_architecture(target_arch), 'reported_target_arch': target_arch,
            'cpu_extensions_verified': False, 'items': items, 'total': len(names),
            'offset': offset, 'next_offset': index, 'has_more': index < len(names),
            'scanned_files': scanned, 'scanned_bytes': used, 'returned': len(items),
            'inventory_truncated': inventory_truncated, 'total_is_lower_bound': inventory_truncated,
            'skipped': skipped[:6], 'skipped_count': len(skipped),
            'target_build': 'not_run',
            'note': 'File presence, actual build selection and CPU feature support are distinct. These lexical clues are not mandatory repair errors. Continue next_offset pages, or read a selected path for full context.'}
