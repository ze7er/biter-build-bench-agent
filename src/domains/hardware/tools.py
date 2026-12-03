"""当前工作区绑定的src.domains.hardware工具；复用统一权限、预算与轨迹包装。"""
from __future__ import annotations

from src.domains.hardware.plan import HardwarePlan
from src.tools.errors import ToolFailure
from src.domains.hardware.integration import public_report as backend_public
from src.domains.hardware.integration import inspect_backend_integration as inspect_backend
from src.domains.hardware.plan import interface_reference
import re
from src.domains.hardware.plan import validate_plan
from src.tools.toolbox import concise_plan_observation

def build_tools(self):
    def get_platform_io_reference(topic: str) -> dict:
        """查通用 OS 接口事实与审查要点；topic 为 linux_hwmon 或 legacy_port_io。

            不是案例答案。不会访问网络、/sys、/dev；不能据此推断目标机器有传感器。
            """
        return interface_reference(topic)

    def record_hardware_plan(plan: HardwarePlan) -> dict:
        """登记并回看硬件方案，编辑前调查、编辑后更新；不证明修复正确。

            必填 target_os/backend_kind/frontend_interfaces/implementation_paths/build_paths/evidence/
            data_flow/error_flow/build_selection/preserved_behavior，可选 reference_topics。
            backend_kind: existing_backend/os_measurement_interface/raw_port_io/other。
            evidence 是 {path,start_line,end_line} 列表，须引用前端 API 和构建入口。
            可复制 read_file.evidence_range；每片和所有片段合计都最多120行，首尾均包含。
            描述原始问题、真实数据如何进入前端、单位/标签/缺失值、逐层错误传播、
            目标分支如何选中实现并保留其他架构。计划中的新实现可尚未创建。
            可按需重新查看最终方案；登记只保留观察，不创建强制修复待办。
            """
        adjustment = None
        def validate(value):
            return validate_plan(value, lambda p: self.path(p).relative_to(self.root),
                                 self.read, self.hardware_revision, lambda p: self.path(p).is_file())
        try:
            candidate = validate(plan.model_dump())
        except ToolFailure as exc:
            suggested = exc.details.get('suggested_evidence')
            codes = {item.get('code') for item in exc.details.get('issues', [])}
            if (exc.code != 'hardware_plan_evidence' or codes != {'evidence_total_lines'} or not suggested
                    or not self.investigation.error_count('record_hardware_plan', 'hardware_plan_evidence')):
                raise
            # One explicit correction opportunity has already been provided.
            # Repair only citation metadata, then apply the SAME strict
            # validator. Missing files/APIs/ranges and all source gates remain.
            canonical = plan.model_dump()
            canonical['evidence'] = suggested
            candidate = validate(canonical)
            adjustment = {'scope': 'evidence_location_normalization_not_semantic_review',
                'submitted_lines': sum(e.end_line - e.start_line + 1 for e in plan.evidence),
                'recorded_lines': sum(e['end_line'] - e['start_line'] + 1 for e in suggested),
                'recorded_evidence': suggested,
                'note': 'Only source locations were compacted after a repeated format error; API/build requirements and all limits were revalidated. Review the recorded locations before treating the plan as a repair.'}
        modified = self.modified_paths()
        self.hardware_plan = candidate
        self.hardware_investigated = True
        execution = self.plan_execution_summary(compact=True)
        result = {**concise_plan_observation(self.hardware_plan_summary()),
            'source_versions': candidate['fingerprints'],
            'plan_execution': execution, 'repair_progress': self.repair_progress.summary(self.read, modified),
            'next_step': execution['next_action']['instruction']}
        if adjustment is not None:
            result['evidence_adjustment'] = adjustment
        # 引用接口资料只补充通用 ABI 事实，不从名称生成修复或假定目标存在传感器。
        if candidate['backend_kind'] == 'os_measurement_interface' and re.search(
                r'\bhwmon\b|/sys/class/hwmon', candidate['data_flow'], re.I):
            result['interface_reference'] = interface_reference('linux_hwmon')
        return result

    def inspect_backend_integration(implementations: list[str], interfaces: list[str] | None = None,
                                    build_entry: str = '', object_variable: str = 'OBJS', reason: str = '',
                                    contract_id: str = 'primary', action: str = 'replace') -> dict:
        """检查有限 C API 引用、简单 Make 对象选择与可达端口汇编；不编译。

            至多8个实现文件/12个公共函数；模型引用源码说明 reason 后登记，run_check 回读。
            复杂配置保持未知；可配合 inspect_autotools_selection，不以命中次数证明运行正确。
            默认替换 primary；多组关系用不同 contract_id。action=inspect 只调查不登记，
            remove 删除指定项，clear 或空 implementations 清空登记；未登记关系不自动扫描。
            """
        if not 10 <= len(reason.strip()) <= 600:
            raise ValueError('Explain the frontend/build relationship using repository evidence')
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,48}', contract_id) or action not in {'replace', 'inspect', 'remove', 'clear'}:
            raise ValueError('Use a stable short contract_id and replace/inspect/remove/clear')
        paths = [self.path(p).relative_to(self.root).as_posix() for p in implementations]
        entry = self.path(build_entry).relative_to(self.root).as_posix() if build_entry else ''
        contract = {'implementations': paths, 'interfaces': interfaces or [],
                    'build_entry': entry, 'object_variable': object_variable}
        if action == 'clear' or (not paths and action == 'replace'):
            self.backend_contracts.clear()
            return {'registration_cleared': True, 'automatic_review': 'not_scheduled', 'target_build': 'not_run'}
        if action == 'remove':
            removed = self.backend_contracts.pop(contract_id, None) is not None
            return {'registration_removed': removed, 'contract_id': contract_id, 'automatic_review': 'not_scheduled', 'target_build': 'not_run'}
        report = inspect_backend(self.root, self.read, target_arch=self.target_arch,
                                 check_time=self.budget.check_time, **contract)
        integrity = self.backend_integrity_reports()
        if integrity:
            report['integrity_reviews'] = [{
                'scope': item['scope'], 'status': item['status'],
                'issue_count': len(item.get('issues', [])),
                'review_hints': item.get('review_hints', [])[:3],
                'limitations': item.get('limitations', [])[:3]} for item in integrity]
            report['issues'] = [*report['issues'], *(issue for item in integrity for issue in item.get('issues', []))]
            report['issue_count'] = len(report['issues'])
            if report['issues']:
                report['status'] = 'source_error'
        if action == 'inspect':
            return backend_public(report)
        if contract_id not in self.backend_contracts and len(self.backend_contracts) >= 4:
            raise ValueError('Backend contract limit reached')
        self.backend_contracts[contract_id] = contract
        self.hardware_investigated = True
        return backend_public(report)
    return {'get_platform_io_reference': get_platform_io_reference, 'record_hardware_plan': record_hardware_plan, 'inspect_backend_integration': inspect_backend_integration}
