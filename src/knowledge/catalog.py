"""只读通用经验检索：返回待核对的调查建议，不选择案例答案、不执行修复。

条目随 Agent 版本冻结。检索不联网、不调用第二个模型、不读取官方反馈。
经验中的修复选项必须由当前原始日志和仓库证据确认其适用条件。
"""
from __future__ import annotations

import copy
from functools import lru_cache
import json
import math
from pathlib import Path
import re

DIRECTORY = Path(__file__).resolve().parent / 'entries'
FIELDS = {'schema_version', 'id', 'title', 'category', 'triggers', 'tags', 'hypotheses',
          'investigation', 'repair_options', 'avoid', 'checks', 'confidence', 'provenance'}
LISTS = ('triggers', 'tags', 'hypotheses', 'investigation', 'avoid', 'checks')


def validate_entry(entry: dict) -> dict:
    """使用与 schema.json 一致的有界结构；拒绝案例答案字段和预制补丁。"""
    if not isinstance(entry, dict) or set(entry) != FIELDS:
        raise ValueError('Knowledge entry has missing or unsupported fields')
    if entry['schema_version'] != '1.0' or not isinstance(entry['id'], str) or not re.fullmatch(r'[a-z][a-z0-9_]{1,79}', entry['id']):
        raise ValueError('Invalid knowledge schema or ID')
    if entry['confidence'] != 'reviewed_guidance_not_verified_repair':
        raise ValueError('Knowledge cannot declare a verified repair')
    for key in ('title', 'category'):
        if not isinstance(entry[key], str) or not 1 <= len(entry[key]) <= 160:
            raise ValueError('Invalid knowledge title/category')
    for key in LISTS:
        values = entry[key]
        if not isinstance(values, list) or not 1 <= len(values) <= 16:
            raise ValueError('Expected a bounded nonempty knowledge list')
        if any(not isinstance(value, str) or not 1 <= len(value) <= 600 for value in values):
            raise ValueError('Knowledge list text exceeds limits')
    options = entry['repair_options']
    if not isinstance(options, list) or not 1 <= len(options) <= 8:
        raise ValueError('Expected bounded conditional repair options')
    for option in options:
        if not isinstance(option, dict) or set(option) != {'when', 'action'} or any(
                not isinstance(value, str) or not 1 <= len(value) <= 600 for value in option.values()):
            raise ValueError('Repair options require a condition and action')
    provenance = entry['provenance']
    if (not isinstance(provenance, dict) or set(provenance) != {'kind', 'scope'}
            or provenance['kind'] != 'curated_general_pattern'
            or not isinstance(provenance['scope'], str) or not 1 <= len(provenance['scope']) <= 600):
        raise ValueError('Knowledge provenance must describe a general pattern')
    text = json.dumps(entry, ensure_ascii=False)
    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, list):
            for child in value:
                yield from strings(child)
        elif isinstance(value, dict):
            for child in value.values():
                yield from strings(child)
    content = '\n'.join(strings(entry))
    if len(text) > 6000 or re.search(r'launchpad-[a-z0-9_-]+|(?m:^--- [ab]/)|(?m:^\+\+\+ [ab]/)', content):
        raise ValueError('Knowledge must be bounded general guidance, not Case answers or patches')
    return copy.deepcopy(entry)


@lru_cache(maxsize=1)
def load_entries() -> tuple[dict, ...]:
    """只从固定的包内目录读取；模型不能指定路径。"""
    paths = sorted(DIRECTORY.glob('*.json'))
    if len(paths) > 1000 or DIRECTORY.is_symlink():
        raise ValueError('Invalid knowledge directory')
    entries, seen = [], set()
    for path in paths:
        if path.is_symlink() or path.stat().st_size > 24_000:
            raise ValueError('Invalid knowledge file')
        entry = validate_entry(json.loads(path.read_text(encoding='utf-8')))
        if entry['id'] in seen:
            raise ValueError('Duplicate knowledge ID')
        entries.append(entry)
        seen.add(entry['id'])
    return tuple(entries)


def term_matches(term: str, text: str) -> bool:
    """Match complete ASCII words/options; 'io' must not match 'protection'."""
    term = term.casefold()
    left = r'(?<![a-z0-9_])' if re.match(r'[a-z0-9_-]', term) else ''
    right = r'(?![a-z0-9_])' if re.search(r'[a-z0-9_]$', term) else ''
    return re.search(left + re.escape(term) + right, text.casefold()) is not None


def relevance(entry: dict, query: str, entries=None) -> dict:
    entries = entries if entries is not None else load_entries()
    triggers = [t for t in entry['triggers'] if term_matches(t, query)]
    tags = [t for t in entry['tags'] if term_matches(t, query)]
    weights = {}
    for term in triggers + tags:
        frequency = sum(any(term.casefold() == t.casefold() for t in e['triggers'] + e['tags']) for e in entries)
        specificity = 1 + math.log((len(entries) + 1) / (frequency + 1))
        weights[term] = round(specificity * (4 if term in triggers else 1), 3)
    return {'trigger_terms': triggers, 'matched_terms': triggers + tags,
            'term_weights': weights, 'score': round(sum(weights.values()), 3)}


def search(query: str, limit: int = 3) -> dict:
    """确定性关键词检索；无命中时明确返回空，不强行猜测问题类型。"""
    if not isinstance(query, str) or not 1 <= len(query.strip()) <= 2000:
        raise ValueError('Use a query of 1..2000 characters')
    if type(limit) is not int or not 1 <= limit <= 5:
        raise ValueError('Use limit 1..5')
    ranked = []
    entries = load_entries()
    for entry in entries:
        match = relevance(entry, query, entries)
        if match['score']:
            ranked.append((match['score'], entry['id'], entry, match))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    matches = [{'entry': copy.deepcopy(item[2]), **item[3]}
               for item in ranked[:limit]]
    return {'scope': 'general_repair_guidance', 'status': 'matched' if matches else 'no_match',
            'matches': matches, 'total_matches': len(ranked), 'returned': len(matches),
            'semantics': 'Advisory hypotheses only. Verify conditions against original inputs and current source; no match does not limit independent investigation.'}
