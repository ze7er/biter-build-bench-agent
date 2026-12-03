"""Bounded literal search; a returned excerpt always contains its query."""
import json

from src.analysis.source_adapter import walk_files
from src.runtime.text_limits import MAX_SOURCE_LINE_CHARS


def search_source(toolbox, query, prefix, offset, max_chars):
    if not query or len(query) > 500 or not 0 <= offset <= 1000:
        raise ValueError('query must contain 1..500 characters; offset must be 0..1000')
    result = {'matches': [], 'offset': offset, 'has_more': False, 'next_offset': None}
    seen = 0
    # Reserve pagination metadata even on the last full page.
    budget = max_chars - 100
    for path in walk_files(toolbox.root):
        toolbox.budget.check_time()
        relative = path.relative_to(toolbox.root).as_posix()
        if not relative.startswith(prefix):
            continue
        try:
            content = toolbox.read(relative)
        except (ValueError, OSError, UnicodeError):
            continue
        for number, line in enumerate(content.splitlines(), 1):
            at = line.find(query)
            if at < 0:
                continue
            seen += 1
            if seen <= offset:
                continue
            start = max(0, min(at - 200, len(line) - MAX_SOURCE_LINE_CHARS))
            end = min(len(line), start + MAX_SOURCE_LINE_CHARS)
            row = {'path': relative, 'line': number, 'text': line[start:end],
                   'start_column': start + 1, 'end_column': end,
                   'line_length': len(line), 'line_truncated': start > 0 or end < len(line)}
            if len(result['matches']) >= 30:
                result.update(has_more=True, next_offset=offset + len(result['matches']))
                return result
            result['matches'].append(row)
            if len(json.dumps(result, ensure_ascii=False)) > budget:
                result['matches'].pop()
                if not result['matches']:
                    # Path and escaped line content can consume the budget. Retain
                    # the literal hit even for control-character-heavy source.
                    row.update(text=query, start_column=at + 1, end_column=at + len(query),
                               line_truncated=len(line) != len(query))
                    result['matches'].append(row)
                    if len(json.dumps(result, ensure_ascii=False)) > budget:
                        raise ValueError('search result metadata exceeds output budget')
                    continue
                result.update(has_more=True, next_offset=offset + len(result['matches']))
                return result
    return result
