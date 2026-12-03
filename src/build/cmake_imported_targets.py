"""Read-only CMake imported-target evidence."""
import re
from typing import Annotated

from pydantic import Field


def build_tools(toolbox):
    def inspect_cmake_imported_targets(
        paths: Annotated[list[str], Field(min_length=1, max_length=4)],
        offset: Annotated[int, Field(ge=0, le=10000)] = 0,
    ) -> dict:
        """只读检查指定仓库 CMake 文件的依赖、导入目标和属性线索，按 next_offset 分页。

        是带行号的静态片段，不求值宏、变量或目标图。外部导出文件仅在仓库提供时可读。
        如有依赖文件索引，另用 inspect_dependency_files 查实际 .mod 路径；缺索引不能猜目录。
        """
        matches = []
        pattern = re.compile(r'find_(?:package|dependency)|IMPORTED|INTERFACE_(?:SYSTEM_)?INCLUDE_DIRECTORIES|target_link_libraries|include\s*\(', re.I)
        for name in paths:
            path = toolbox.path(name).relative_to(toolbox.root).as_posix()
            content = toolbox.read(path)
            for number, line in enumerate(content.splitlines(), 1):
                toolbox.budget.check_time()
                hit = pattern.search(line)
                if hit and not line.lstrip().startswith('#'):
                    start = max(0, hit.start() - 120)
                    matches.append({'path': path, 'line': number, 'text': line[start:start+700],
                                    'start_column': start+1, 'line_truncated': start > 0 or len(line) > start+700})
        return {'scope': 'static_clues_not_evaluated_target_graph', 'matches': matches[offset:offset+12],
                'next_offset': offset+12 if len(matches) > offset+12 else None,
                'total': len(matches), 'target_build': 'not_run',
                'next_step': 'Read complete calls and dependency exports; cover sibling targets and installed consumer config.'}

    return {'inspect_cmake_imported_targets': inspect_cmake_imported_targets}
