"""Bounded correction of proven errors introduced in the current edits."""
from __future__ import annotations
from src.core.decision_window import DecisionWindow


class RepairActionCheckpoint:
    def __init__(self):
        self.active = None
        self.decision = DecisionWindow()
        self.last_rejection = None

    def policy(self, toolbox, tool_names=()):
        if toolbox.recovery.stop is not None:
            self.active = None
            return None
        window = toolbox.recovery.active
        if window and window.get('kind') == 'source_structure':
            return {'scope': 'program_owned_action_checkpoint', 'phase': 'correct',
                'revision': toolbox.edit_revision, 'task_id': window['task_id'],
                'allowed_tools': ['replace_text', 'replace_text_group', 'insert_text', 'create_file', 'restore_snapshot', 'record_repair_progress']
                    + ([] if window['gap_used'] else ['read_file']),
                'focused_read_remaining': not window['gap_used'],
                'read_paths': window['related_paths'],
                'instruction': 'Correct the current proven source structure errors with evidence-backed edits, '
                    'or record this task as unresolved. '
                    + ('One focused read of the failed file or a known dependency remains; '
                       if not window['gap_used'] else 'The focused-read allowance is exhausted; use the retained source evidence. ')
                    + 'Do not inventory unrelated files. '
                    'The existing recovery deadline remains in force across incomplete edits.',
                'target_build': 'not_run'}
        # Domain knowledge and optional investigations never restrict the action
        # set or force a hardware plan/integration audit.
        self.active = None
        return self.decision.policy(toolbox, tool_names)

    def validate(self, toolbox, messages, policy):
        """Validate the whole response before any parallel tool can have an effect."""
        self.last_rejection = None
        def reject(reason, **details):
            self.last_rejection = {'reason': reason, **details}
            return 'model_response_action_checkpoint'
        if policy is None:
            return None
        if policy.get('scope') == 'bounded_investigation_decision':
            reason = self.decision.validate(toolbox, messages, policy)
            self.last_rejection = self.decision.last_rejection
            return reason
        calls = [call for message in messages for call in message.tool_calls]
        if len(calls) != 1:
            return reject('source_correction_requires_one_action', requested=len(calls), maximum=1)
        if any(call['name'] not in policy['allowed_tools'] for call in calls):
            return reject('focused_read_exhausted' if calls[0]['name']=='read_file' else 'tool_not_allowed',
                          tools=[call['name'] for call in calls])
        reads = [call for call in calls if call['name'] == 'read_file']
        if len(reads) > 1:
            return reject('multiple_focused_reads', maximum=1)
        for call in calls:
            args = call['args']
            allowed_status = {'unresolved'}
            if call['name'] == 'record_repair_progress' and (
                    args.get('item_id') != policy.get('task_id', 'hardware_backend')
                    or args.get('status') not in allowed_status):
                return reject('unresolved_task_record_required')
            if call['name'] != 'read_file':
                continue
            ranges = args.get('ranges')
            if ranges is None:
                ranges = [args]
            if not isinstance(ranges, list) or len(ranges) != 1 or not isinstance(ranges[0], dict):
                return reject('multiple_or_invalid_read_ranges', maximum=1)
            item = ranges[0]
            start, count = item.get('start_line', 1), item.get('max_lines', 60)
            if (not isinstance(item.get('path'), str) or not item['path'] or type(start) is not int
                    or type(count) is not int or start < 1 or not 1 <= count <= 120):
                return reject('read_range_out_of_bounds', minimum_start=1, maximum_lines=120)
            try:
                if not toolbox.path(item['path']).is_file():
                    return reject('invalid_read_path')
                if 'read_paths' in policy and item['path'] not in policy['read_paths']:
                    return reject('read_path_not_related', path=item['path'])
            except (ValueError, OSError):
                return reject('invalid_read_path')
        if reads:
            toolbox.recovery.active['gap_used'] = True
        return None

    def policy_recovery(self, toolbox, policy):
        """Bound policy corrections within their original window, not JSON retries."""
        decision = policy.get('scope') == 'bounded_investigation_decision'
        state = self.decision.active if decision else toolbox.recovery.active
        count = state.get('policy_corrections', 0) if state else self.decision.POLICY_CORRECTIONS
        enough = toolbox.budget.settings.max_model_calls - toolbox.budget.model_calls > self.decision.REVIEW_RESERVE + 1
        retry = bool(state and count < self.decision.POLICY_CORRECTIONS
                     and toolbox.budget.model_calls < state['deadline'] and enough)
        if retry:
            state['policy_corrections'] = count + 1
        else:
            # End only the source-structure window that owns this policy;
            # ordinary edits/rollback never reset a deadline or read quota.
            if not decision:
                toolbox.recovery.active = None
            self.decision.finish_for_policy(toolbox)
        return {'action': 'correct' if retry else 'finish',
                'rejection': self.last_rejection or {'reason': 'action_not_allowed'},
                'corrections_used': state.get('policy_corrections', count) if state else count,
                'correction_limit': self.decision.POLICY_CORRECTIONS,
                'deadline': state['deadline'] if state else toolbox.budget.model_calls,
                'focused_read_remaining': policy.get('focused_read_remaining', 'read_file' in policy['allowed_tools']),
                'allowed_tools': policy['allowed_tools'] if retry else [],
                'read_paths': policy.get('read_paths'), 'target_build': 'not_run'}
