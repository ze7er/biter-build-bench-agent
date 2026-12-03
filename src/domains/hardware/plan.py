"""硬件迁移计划的有界记录与通用接口资料，不包含案例修复代码。

计划由模型依据仓库行号提出；程序只检查范围、路径与记录是否过期。
资料来自公开内核 ABI 文档，不访问宿主设备，也不证明目标机器有传感器。
"""
from __future__ import annotations

import re
import hashlib
import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError, model_validator
from pydantic_core import PydanticCustomError

from src.tools.errors import ToolFailure
from src.tools.errors import error_feedback
from src.runtime.text_limits import MAX_READ_LINES
from src.runtime.text_limits import MAX_PLAN_EVIDENCE_LINES


# 将约束直接公布在工具 JSON Schema 中，模型无需靠连续报错猜测字段结构。
# strict=True 阻止把 True 当作行号、把数字偷偷转为字符串等隐式转换。
PlanPath = Annotated[str, StringConstraints(strict=True, min_length=1, max_length=1000)]
InterfaceName = Annotated[str, StringConstraints(strict=True, pattern=r'^[A-Za-z_]\w{0,63}$')]
PlanNote = Annotated[str, StringConstraints(strict=True, strip_whitespace=True, min_length=20, max_length=800)]
ReferenceTopic = Literal['linux_hwmon', 'legacy_port_io']


class HardwarePlanEvidence(BaseModel):
    """仓库中的一个短证据范围；字段和行号规则会随工具参数一起公开。"""

    model_config = ConfigDict(extra='forbid', strict=True)
    path: PlanPath = Field(description='Repository-relative evidence file path; no parent traversal or symlinks.')
    start_line: int = Field(ge=1, description='First included source line, starting at 1.')
    end_line: int = Field(ge=1, description=f'Last included source line, inclusive; end_line >= start_line and end_line-start_line+1 <= {MAX_READ_LINES}. Copy read_file evidence_range when appropriate.')

    @model_validator(mode='after')
    def check_range(self):
        """只检查不依赖文件的范围关系；文件存在性由 validate_plan 检查。"""
        count = self.end_line - self.start_line + 1
        details = {'start_line': self.start_line, 'end_line': self.end_line,
                   'observed_lines': count, 'max_lines': MAX_READ_LINES,
                   'suggested_start_line': self.start_line}
        if count < 1:
            raise PydanticCustomError('evidence_range_reversed',
                'end_line={end_line} is before start_line={start_line}. Set end_line >= {start_line}; a one-line example is {start_line}..{suggested_end_line}.',
                {**details, 'suggested_end_line': self.start_line})
        if count > MAX_READ_LINES:
            raise PydanticCustomError('evidence_range_too_long',
                'Range {start_line}..{end_line} contains {observed_lines} lines; maximum is {max_lines}. A bounded example is {suggested_start_line}..{suggested_end_line}; select the lines that actually contain the required evidence.',
                {**details, 'suggested_end_line': self.start_line + MAX_READ_LINES - 1})
        return self


class HardwarePlan(BaseModel):
    """硬件迁移方案的显式输入模型；它不代表方案已经获得语义验证。"""

    model_config = ConfigDict(extra='forbid', strict=True)
    target_os: Annotated[str, StringConstraints(strict=True, strip_whitespace=True, min_length=1, max_length=40)] = Field(description='Target operating system established from Case/repository evidence.')
    backend_kind: Literal['existing_backend', 'os_measurement_interface', 'raw_port_io', 'other']
    frontend_interfaces: list[InterfaceName] = Field(min_length=1, max_length=12, description='Actual C interface identifiers to preserve; each must occur in cited evidence.')
    implementation_paths: list[PlanPath] = Field(min_length=1, max_length=8, description='Repository-relative implementation files; new intended files may not exist yet.')
    build_paths: list[PlanPath] = Field(min_length=1, max_length=4, description='Maintained build-selection files; at least one must be cited in evidence.')
    evidence: list[HardwarePlanEvidence] = Field(min_length=1, max_length=6, description=f'Existing source/build ranges; at most {MAX_PLAN_EVIDENCE_LINES} lines total. Each range follows the read_file limit; copy evidence_range and retain frontend plus build evidence.')
    data_flow: PlanNote = Field(description='Explain how actual measurements reach the preserved frontend and units.')
    error_flow: PlanNote = Field(description='Explain how unavailable measurements and read/parse errors reach callers.')
    build_selection: PlanNote = Field(description='Explain target source selection and preservation of existing branches.')
    preserved_behavior: PlanNote = Field(description='Explain which existing interfaces and supported OS/CPU behavior remain intact.')
    reference_topics: list[ReferenceTopic] = Field(default_factory=list, max_length=2)


REFERENCE_ENTRIES = {'linux_hwmon': 'linux_hwmon_interface_contracts', 'legacy_port_io': 'legacy_port_io_contracts'}


def interface_reference(topic):
    """Compatibility view of public facts now maintained in knowledge entries."""
    if topic not in REFERENCE_ENTRIES:
        raise ToolFailure('reference_topic_invalid', 'Choose linux_hwmon or legacy_port_io', details={'field':'topic'})
    from src.knowledge.catalog import load_entries
    entry = next(e for e in load_entries() if e['id'] == REFERENCE_ENTRIES[topic])
    return {'scope':'generic_os_interface_reference','topic':topic,
            'sources':re.findall(r'https?://\S+',entry['provenance']['scope']),
            'facts':entry['hypotheses'],'review_questions':entry['investigation'],
            'target_build':'not_run','hardware_presence':'not_checked',
            'note':'Public ABI facts; verify applicability against current evidence.'}


def suggest_evidence(plan, texts):
    """Find small existing-source ranges; never invent identifiers or source text.

    This is a location aid for a rejected plan. It neither records the plan nor
    changes its API/build requirements or the six-range/120-line limits.
    """
    required = {('api', name) for name in plan['frontend_interfaces']} | {('build', '')}
    candidates = {}
    for name, text in texts.items():
        if text is None:
            continue
        lines = text.splitlines()
        hits = {}
        for interface in plan['frontend_interfaces']:
            pattern = re.compile(r'\b' + re.escape(interface) + r'\b')
            matches = 0
            for number, line in enumerate(lines, 1):
                if pattern.search(line):
                    hits.setdefault(number, set()).add(('api', interface))
                    matches += 1
                    if matches >= 8:
                        break
        if name in plan['build_paths']:
            build_lines = [i for i, line in enumerate(lines, 1) if re.search(
                r'\b(?:OBJS|OBJECTS|SOURCES|AC_SUBST|AM_CONDITIONAL)\b|\b\w+_(?:OBJ|SOURCES)\b', line)]
            for number in build_lines[:24] or [1]:
                if lines:
                    hits.setdefault(number, set()).add(('build', ''))
        for number in hits:
            for width in (1, 5, 20):
                start, end = max(1, number - width // 2), min(len(lines), number + (width - 1) // 2)
                coverage = set().union(*(value for line, value in hits.items() if start <= line <= end))
                candidates[(name, start, end)] = coverage
    selected, covered, used = [], set(), 0
    while required - covered and len(selected) < 6:
        remaining = [(key, value - covered) for key, value in candidates.items()
                     if value - covered and used + key[2] - key[1] + 1 <= MAX_PLAN_EVIDENCE_LINES]
        if not remaining:
            return None
        key, addition = max(remaining, key=lambda pair: (len(pair[1]), -(pair[0][2] - pair[0][1] + 1)))
        selected.append({'path': key[0], 'start_line': key[1], 'end_line': key[2]})
        covered.update(addition)
        used += key[2] - key[1] + 1
    return selected if required <= covered else None


def validate_plan(plan, path, read, revision, exists):
    """保留旧调用接口，汇总可纠正问题，同时继续严格验证接口与构建证据。

    所有路径先经过调用方的仓库边界检查；任何不安全路径立即失败，
    不能为了“收集更多错误”而读取剩余文件。对安全路径的证据问题则
    尽量一次返回，避免模型每请求一次只发现下一个漏填字段。
    """
    try:
        parsed = plan if isinstance(plan, HardwarePlan) else HardwarePlan.model_validate(plan)
    except ValidationError as exc:
        feedback = error_feedback(exc, 'record_hardware_plan')
        raise ToolFailure('hardware_plan_fields', feedback['reason'],
                          details=feedback['details'], hint=feedback['hint']) from exc
    result = parsed.model_dump()
    result['frontend_interfaces'] = sorted(set(parsed.frontend_interfaces))
    result['reference_topics'] = sorted(set(parsed.reference_topics))

    # 先规范化全部路径，再读取任何证据。path 回调负责目录穿越和符号链接检查。
    for key in ('implementation_paths', 'build_paths'):
        result[key] = sorted({path(value).as_posix() for value in result[key]})
    for item in result['evidence']:
        item['path'] = path(item['path']).as_posix()
    result['revision'] = revision
    if len(json.dumps(result, ensure_ascii=False)) > 6000:
        raise ToolFailure('hardware_plan_too_long',
                          'Hardware plan is too long; shorten notes and paths to fit 6000 characters',
                          details={'field': 'plan'}, hint='Keep evidence paths and notes concise; do not drop required fields.')

    issues, excerpts, checked = [], [], []
    total = sum(item['end_line'] - item['start_line'] + 1 for item in result['evidence'])
    if total > MAX_PLAN_EVIDENCE_LINES:
        issues.append({'field': 'evidence', 'code': 'evidence_total_lines',
                       'observed_lines': total, 'max_lines': MAX_PLAN_EVIDENCE_LINES, 'excess_lines': total - MAX_PLAN_EVIDENCE_LINES,
                       'message': f'Hardware plan evidence has {total} lines; at most {MAX_PLAN_EVIDENCE_LINES} total. Remove at least {total - MAX_PLAN_EVIDENCE_LINES} cited lines; retain the frontend and build evidence.'})
    # 同一文件可能被多处引用；这一次验证只读一遍，减少重复 I/O。
    texts = {}
    for index, item in enumerate(result['evidence']):
        name = item['path']
        field = 'evidence.' + str(index)
        if name not in texts:
            if not exists(name):
                texts[name] = None
            else:
                try:
                    texts[name] = read(name)
                except FileNotFoundError:
                    # 文件可能在存在性检查后消失；仍作为这一项证据缺失返回。
                    texts[name] = None
        if texts[name] is None:
            issues.append({'field': field, 'code': 'evidence_file_missing', 'path': name,
                           'message': 'Evidence must name an existing repository file.'})
            continue
        lines = texts[name].splitlines()
        start, end = item['start_line'], item['end_line']
        if end > len(lines):
            issues.append({'field': field, 'code': 'evidence_range_missing', 'path': name,
                           'start_line': start, 'end_line': end, 'total_lines': len(lines),
                           'message': f'File has {len(lines)} lines but the citation is {start}..{end}. Select an existing range of 1..{MAX_READ_LINES} lines; reread the file if needed.'})
            continue
        excerpt = '\n'.join(lines[start - 1:end])
        if len(excerpt) > 8000 or not excerpt.strip():
            issues.append({'field': field, 'code': 'evidence_text_limit', 'path': name,
                           'message': 'Hardware plan evidence exceeds range/character limit or is empty.'})
            continue
        checked.append(item)
        excerpts.append(excerpt)
    combined = '\n'.join(excerpts)
    missing_interfaces = [name for name in result['frontend_interfaces']
                          if not re.search(r'\b' + re.escape(name) + r'\b', combined)]
    if missing_interfaces:
        issues.append({'field': 'frontend_interfaces', 'code': 'frontend_evidence_missing',
                       'missing_interfaces': missing_interfaces,
                       'message': 'Cite repository ranges containing these missing frontend identifiers: ' +
                                  ', '.join(missing_interfaces) + '. Keep the correct API list; update the evidence ranges.'})
    if not any(item['path'] in result['build_paths'] for item in checked):
        issues.append({'field': 'build_paths', 'code': 'build_evidence_missing',
                       'message': 'Cite the maintained build selection in repository evidence.'})
    if issues:
        # reason 保持原来的简短文本，完整的有界问题列表留给 details，便于一次修正。
        reason = '; '.join(item['message'] for item in issues)
        details = {'issues': issues}
        suggested = suggest_evidence(result, texts)
        if suggested:
            details['suggested_evidence'] = suggested
        raise ToolFailure('hardware_plan_evidence', reason[:500], details=details,
                          hint=f'Correct all listed evidence fields together. Each range is 1..{MAX_READ_LINES} inclusive lines and the sum must be <={MAX_PLAN_EVIDENCE_LINES}. When supplied, replace the entire evidence field with details.suggested_evidence; those are real repository locations containing the required API/build identifiers. Review context as needed; suggestions do not validate the repair.')

    fingerprints, byte_count = {}, 0
    tracked = set(result['implementation_paths'] + result['build_paths'] + [e['path'] for e in checked])
    for name in sorted(tracked):
        # 尚未创建的实现可以进入计划，指纹为 None；证据文件则已经严格要求存在。
        text = texts.get(name) if name in texts else read(name) if exists(name) else None
        data = text.encode('utf-8') if text is not None else None
        byte_count += len(data) if data is not None else 0
        if byte_count > 8_000_000:
            raise ToolFailure('hardware_plan_evidence_size', 'Hardware plan tracked evidence exceeds 8 MB',
                              details={'field': 'evidence'}, hint='Cite focused implementation/build files.')
        fingerprints[name] = hashlib.sha256(data).hexdigest() if data is not None else None
    result['fingerprints'] = fingerprints
    return result


def plan_summary(plan, revision, exists, read):
    """计划随硬件修改过期；未知构建关系不自动升级为已验证。"""
    if plan is None:
        return {'status': 'not_recorded', 'scope': 'model_assessed_hardware_plan', 'target_build': 'not_run'}
    missing = [p for p in plan['implementation_paths'] + plan['build_paths'] if not exists(p)]
    changed = []
    for name, checksum in plan['fingerprints'].items():
        try:
            current = hashlib.sha256(read(name).encode('utf-8')).hexdigest() if exists(name) else None
        except (OSError, ValueError, UnicodeError):
            changed.append(name)
            continue
        if current != checksum:
            changed.append(name)
    return {**{k: v for k, v in plan.items() if k not in {'revision', 'fingerprints'}},
            'status': 'needs_refresh' if plan['revision'] != revision or changed else 'planned_files_missing' if missing else 'recorded',
            'changed_evidence_paths': changed,
            'missing_paths': missing, 'scope': 'model_assessed_hardware_plan',
            'target_build': 'not_run', 'hardware_tests': 'not_run',
            'note': 'Evidence range existence and edit revision checked; semantic correctness and successful target build are not established.'}
