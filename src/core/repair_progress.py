"""通用修复事项：明确记录未完成，不解析最终自然语言来猜测成功。

candidate 只表示已应用的未验证候选；读取摘要时核对登记后的文件是否变化。
记录依据由模型提供，不能代替工具检查或目标构建。每例独立、最多 16 项。
"""
from __future__ import annotations

import hashlib
import re


BLOCKER_KINDS = ('missing_input', 'conflicting_evidence', 'static_counterexample', 'edit_constraint')


def source_blocker(blocker, evidence_paths, missing_paths, original_log):
    """Check the category and its citation; the stated fact is a source assessment."""
    if not isinstance(blocker, dict) or set(blocker) - {'kind', 'fact', 'log_line', 'log_quote'}:
        raise ValueError('Provide a source blocker with kind, fact, and a repository or original-log citation.')
    kind, fact = blocker.get('kind'), blocker.get('fact')
    if kind not in BLOCKER_KINDS or not isinstance(fact, str) or not 10 <= len(fact.strip()) <= 600:
        raise ValueError('Choose a source blocker category and state the concrete fact that prevents a repair.')
    result = {'kind': kind, 'fact': fact.strip()}
    if 'log_line' in blocker or 'log_quote' in blocker:
        line, quote = blocker.get('log_line'), blocker.get('log_quote')
        if (type(line) is not int or not 1 <= line <= 10_000_000
                or not isinstance(quote, str) or not quote.strip() or len(quote) > 250):
            raise ValueError('Cite a positive original log line with a nonempty exact excerpt of up to 250 characters.')
        rows = original_log.read(line, 1)['lines']
        if not rows or rows[0]['number'] != line or quote not in rows[0]['text']:
            raise ValueError('The excerpt must match the cited line of the supplied original log.')
        result.update(log_line=line, log_quote=quote, log_evidence_id=rows[0]['evidence_id'])
    elif kind == 'missing_input':
        if not missing_paths:
            raise ValueError('Cite the absent input path or an exact original log excerpt describing the missing input.')
    elif not evidence_paths:
        raise ValueError('Cite an existing repository file or an exact original log excerpt for this source blocker.')
    return result


class RepairProgress:
    def __init__(self):
        self.records = {}

    def record(self, item_id, status, description, evidence_paths, changed_paths, read, modified, *, blocker=None):
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}', item_id):
            raise ValueError('Expected a short stable issue ID')
        if status not in {'open', 'candidate', 'unresolved'}:
            raise ValueError('Use open/candidate/unresolved; no local tool can declare official success')
        if not 10 <= len(description.strip()) <= 600 or len(evidence_paths) > 8 or len(changed_paths) > 12:
            raise ValueError('Provide a bounded explanation and repository evidence')
        if item_id not in self.records and len(self.records) >= 16:
            raise ValueError('Repair progress item limit reached')
        if status == 'unresolved' and not blocker:
            raise ValueError('Unresolved items require a cited source blocker.')
        snapshots = {}
        if status == 'candidate':
            if not changed_paths or any(path not in modified for path in changed_paths):
                raise ValueError('Candidate must cite actual modified paths')
            for path in changed_paths:
                snapshots[path] = hashlib.sha256(read(path).encode('utf-8')).hexdigest()
        self.records[item_id] = {'id': item_id, 'status': status, 'description': description,
                                 'evidence_paths': evidence_paths, 'changed_paths': changed_paths,
                                 'snapshots': snapshots}
        if status == 'unresolved':
            self.records[item_id]['blocker'] = blocker

    def summary(self, read, modified):
        for record in self.records.values():
            if record['status'] != 'candidate':
                continue
            for path, checksum in record['snapshots'].items():
                try:
                    fresh = path in modified and hashlib.sha256(read(path).encode('utf-8')).hexdigest() == checksum
                except (OSError, ValueError, UnicodeError):
                    fresh = False
                if not fresh:
                    record['status'] = 'open'
                    record['refresh_reason'] = 'candidate_changed_or_restored'
                    break
        counts = {state: sum(r['status'] == state for r in self.records.values())
                  for state in ('open', 'candidate', 'unresolved')}
        items = [{'id': r['id'], 'status': r['status'], 'description': r['description'][:240],
                  'evidence_paths': [p[:160] for p in r['evidence_paths'][:2]],
                  'changed_paths': [p[:160] for p in r['changed_paths'][:2]],
                  **({'blocker': r['blocker']} if r['status'] == 'unresolved' else {}),
                  # 未创建路径只说明剩余工作，单独列出，不能当成存在的证据或已应用修改。
                  **({'unavailable_evidence_paths': r['unavailable_evidence_paths'],
                      'unapplied_paths': r['unapplied_paths']} if 'unavailable_evidence_paths' in r else {})}
                 for r in self.records.values()]
        return {'scope': 'model_reported_repair_progress', **counts, 'total': len(items),
                'ids': {r['id']: r['status'] for r in self.records.values()},
                'items': items[:3], 'items_truncated': len(items) > 3 or any(len(r['description']) > 240 or len(r['evidence_paths']) > 2 or len(r['changed_paths']) > 2 for r in self.records.values()),
                'target_build': 'not_run', 'semantics': 'model_assessment_and_file_fingerprints_only'}
