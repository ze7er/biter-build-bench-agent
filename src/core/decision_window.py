"""Finite action windows after repeated investigation, within the shared budget.

No case identity, preferred patch, extra model call or source execution is used.
A window can finish without an edit; the outer checks still own completion.
"""
from __future__ import annotations
import re


class DecisionWindow:
    ACTION_CALLS = 8
    EXTENSION_CALLS = 2
    CORRECTION_CALLS = 10
    REVIEW_RESERVE = 3
    POLICY_CORRECTIONS = 2
    MAX_CORRECTIONS = 2
    EXTRA_DOCUMENT_CORRECTIONS = 2
    READ_TOOLS = {'read_file', 'read_log'}
    BASE_TOOLS = {'replace_text', 'replace_text_group', 'insert_text', 'create_file', 'restore_snapshot', 'run_check', 'show_diff',
                  'compare_scalar_paths', 'review_repair_candidate', 'activate_repair_capability',
                  'inspect_interface_contracts', 'inspect_interface_occurrences'}
    PREREQUISITES = {'inspect_debian_symbols', 'inspect_debian_lto',
                     'inspect_symbol_repair_plan', 'preview_repair_candidate', 'inspect_build_failure_contracts', 'inspect_interface_contracts',
                     'inspect_dependency_files', 'inspect_dependency_source'}
    ACTION_PREFIXES = ('apply_', 'record_', 'set_', 'enable_', 'disable_')

    def __init__(self):
        self.active = None
        self.correction_used = False
        self.correction_count = 0
        self.last_rejection = None

    @property
    def finish_requested(self):
        return bool(self.active and self.active['finished'])

    @staticmethod
    def evidence(toolbox):
        counts = toolbox.investigation.progress_snapshot()['counts']
        return counts.get('source_evidence', 0) + counts.get('log_evidence', 0) + counts.get('applied_edits',0)

    def _start(self, toolbox, reason, calls):
        used = toolbox.budget.model_calls
        files=len({s['path'] for s in getattr(toolbox,'_interface_sites',[])})
        interface_read_limit=min(8,max(1,files))
        if files>1:calls=max(calls,min(24,8+2*files))
        # The finish response consumes one more call; leave three afterwards
        # for independent review and its bounded correction/final response.
        final_at = max(0, toolbox.budget.settings.max_model_calls - self.REVIEW_RESERVE - 1)
        self.active = {'started_call': used, 'deadline': min(used + calls, final_at),
            'reason': reason, 'evidence_at_start': self.evidence(toolbox),
            'extended': False, 'read_used': False, 'inspections_used': [], 'finished': False,
            'policy_corrections': 0, 'read_count': 0, 'read_limit': interface_read_limit,
            'applied_edits_at_start':toolbox.investigation.progress_snapshot()['counts'].get('applied_edits',0)}
        if getattr(toolbox, '_finishing_phase', None) == 'final_response':
            toolbox._finishing_phase = None
        toolbox.trace.append({'event': 'decision_window_start', **self.active,
                              'global_model_limit': toolbox.budget.settings.max_model_calls})

    def policy(self, toolbox, tool_names):
        budget = toolbox.budget
        if self.active is None:
            investigation = toolbox.investigation.summary()
            idle = investigation['no_new_observation_rounds']
            late = budget.settings.max_model_calls >= 24 and budget.model_calls >= budget.settings.max_model_calls * 3 // 4
            original_files={s['path'] for s in getattr(toolbox,'_interface_sites',[])}
            read_files={k[0] for k in getattr(toolbox,'recent_reads',{})}
            counts=toolbox.investigation.progress_snapshot()['counts']
            previews=getattr(toolbox,'document_project_previews',0)
            doc_decision = (getattr(toolbox, 'document_failure_active', False) and not counts.get('applied_edits',0)
                and ((previews and budget.model_calls>=4 and investigation.get('repeated_observations',0)>=1)
                     or (budget.model_calls>=5 and investigation.get('repeated_observations',0)>=2
                         and counts.get('source_evidence',0))))
            family=(budget.settings.max_model_calls>=48 and len(original_files)>=3
                and len(original_files & read_files)>=2 and not counts.get('applied_edits',0)
                and budget.model_calls>=min(24,budget.settings.max_model_calls//3))
            if idle < toolbox.investigation.IDLE_NOTICE and not late and not family and not doc_decision:
                return None
            reason = ('document_producer_decision' if doc_decision else 'multi_file_interface_action' if family
                      else 'repeated_investigation' if not late else 'remaining_budget')
            self._start(toolbox, reason, 12 if doc_decision and previews>=2 else self.ACTION_CALLS)
            if doc_decision:
                # A generator, its build rule and its installer can live in different files.
                self.active['read_limit'] = max(4 if previews>=2 else 3, self.active['read_limit'])
        state = self.active
        if budget.model_calls >= state['deadline'] and not state['finished']:
            final_at = max(0, budget.settings.max_model_calls - self.REVIEW_RESERVE - 1)
            applied=toolbox.investigation.progress_snapshot()['counts'].get('applied_edits',0)
            if (getattr(toolbox,'document_failure_active',False) and state['deadline']<final_at
                    and state.get('doc_extensions',0)<2
                    and applied>state.get('last_extension_edits',state['applied_edits_at_start'])):
                added=min(8,final_at-state['deadline'])
                state['deadline']+=added
                state['doc_extensions']=state.get('doc_extensions',0)+1
                state['last_extension_edits']=applied
                state['read_limit']+=2
                state['read_used']=state['read_count']>=state['read_limit']
                toolbox.trace.append(dict(event='decision_window_extension',deadline=state['deadline'],
                    reason='new_model_authored_edits',extra_calls=added))
            elif (not state['extended'] and self.evidence(toolbox) > state['evidence_at_start']
                    and state['deadline'] < final_at):
                state['extended'] = True
                state['deadline'] = min(state['deadline'] + self.EXTENSION_CALLS, final_at)
                toolbox.trace.append({'event': 'decision_window_extension', 'deadline': state['deadline'],
                                      'reason': 'new_actual_source_or_log_lines', 'extra_calls': self.EXTENSION_CALLS})
            if budget.model_calls >= state['deadline']:
                state['finished'] = True
                toolbox.trace.append({'event': 'decision_window_finish', 'model_call': budget.model_calls,
                                      'reason': state['reason'], 'target_build': 'not_run'})
        allowed = []
        if not state['finished']:
            for name in tool_names:
                if (name in self.BASE_TOOLS or name.startswith(self.ACTION_PREFIXES)
                        or name in self.PREREQUISITES and name not in state['inspections_used']
                        or name in self.READ_TOOLS and not state['read_used']):
                    allowed.append(name)
        return {'scope': 'bounded_investigation_decision', 'phase': 'finish' if state['finished'] else 'act',
            'reason': state['reason'], 'remaining_action_requests': max(0, state['deadline'] - budget.model_calls),
            'global_model_limit': budget.settings.max_model_calls, 'reserved_review_calls': self.REVIEW_RESERVE,
            'allowed_tools': allowed, 'focused_read_remaining': not state['read_used'],
            'routes': ['source_repair', 'evidence_backed_metadata_repair', 'explicit_unresolved'],
            'instruction': 'Use the retained current log/source evidence to choose and APPLY a supported route. '
                'Metadata edits require their own source justification; no route is mandatory. '
                'An explanation, cause, decision or plan is not an applied repair. Account for all original items. '
                'For a multi-file interface family, complete a supported source-file repair once its declarations and callers are understood, then advance to the next unresolved file. Do not reread the entire family before the first edit. '
                + ('The supplied source delivery records direct upstream edits with dpkg-source. Keep the existing applied patch history replayable and focus on the maintained source. '
                   if getattr(toolbox,'delivery_auto_commit',False) else
                   'The runner records the effective working-tree delta. Preserve the applied patch history and review the source consumed by the build. '
                   if getattr(toolbox,'canonical_worktree_delivery',False) else
                   'Prioritize original source obligations before maintenance-patch synchronization. Refresh a verified owning patch from final source when required. ')
                + (f"At most ONE read tool call per response, with ONE range of at most 120 lines, may resolve a named missing fact. {state['read_limit']-state['read_count']} reads remain across this finite window. Never batch two read_file/read_log calls; "
                 if not state['read_used'] else 'The focused-read allowance is exhausted; use retained evidence, edits, checks or a final explanation. ')
                + 'Do not refresh known pages '
                'or repeat global searches. State that specific gap in the response before requesting its range. '
                'Edits, rollback, new wording and repeated checks do not restart this deadline. '
                'Use run_check and show_diff; record a concrete source/input blocker if unresolved. '
                'The outer checker and independent review still run after the final explanation. '
                'No patch is required merely to satisfy this action window; no local check proves a target build.',
            'target_build': 'not_run'}

    def validate(self, toolbox, messages, policy):
        self.last_rejection = None
        def reject(reason, **details):
            self.last_rejection = {'reason': reason, **details}
            return 'model_response_action_checkpoint'
        calls = [call for message in messages for call in message.tool_calls]
        # Honest final/no-change explanations are allowed during the window.
        if not calls:
            return None
        disallowed = [call['name'] for call in calls if call['name'] not in policy['allowed_tools']]
        if disallowed:
            reason = 'focused_read_exhausted' if any(name in self.READ_TOOLS for name in disallowed) and self.active['read_used'] else 'tool_not_allowed'
            return reject(reason, tools=disallowed)
        reads = [call for call in calls if call['name'] in self.READ_TOOLS]
        if len(reads) > 1:
            return reject('multiple_focused_reads', requested=len(reads), maximum=1)
        for call in reads:
            args = call['args']
            if call['name'] == 'read_file':
                ranges = args.get('ranges') or [args]
                if not isinstance(ranges, list) or len(ranges) != 1 or not isinstance(ranges[0], dict):
                    return reject('multiple_or_invalid_read_ranges', maximum=1)
                args = ranges[0]
                try:
                    if not isinstance(args.get('path'), str) or not toolbox.path(args['path']).is_file():
                        return reject('invalid_read_path')
                except (ValueError, OSError):
                    return reject('invalid_read_path')
            start, count = args.get('start_line', 1), args.get('max_lines', 60)
            if type(start) is not int or start < 1 or type(count) is not int or not 1 <= count <= 120:
                return reject('read_range_out_of_bounds', minimum_start=1, maximum_lines=120)
        # All calls are validated before consuming the one read allowance.
        if reads:
            self.active['read_count'] += 1
            self.active['read_used'] = self.active['read_count'] >= self.active['read_limit']
        for call in calls:
            if call['name'] in self.PREREQUISITES:
                self.active['inspections_used'].append(call['name'])
        return None

    def finish_for_policy(self, toolbox):
        """End this window normally; outer checks still decide correction."""
        if self.active is None:
            self._start(toolbox, 'policy_refusals', 0)
        self.active['finished'] = True
        toolbox.trace.append({'event': 'decision_window_finish', 'model_call': toolbox.budget.model_calls,
                              'reason': 'bounded_policy_refusals', 'target_build': 'not_run'})

    def pending_interface_work(self,toolbox,report):
        """Actual edits plus still-original literal pointer boundaries merit closure.

        This does not label an unchanged call a compiler error. It allows the
        existing bounded correction route to account for it before finalizing.
        """
        if not self.active:return False
        edits=toolbox.investigation.progress_snapshot()['counts'].get('applied_edits',0)
        if edits<=self.active.get('applied_edits_at_start',edits):return False
        rows=report.get('interface_coverage',{}).get('unchanged_original_sites',[])
        return any(r.get('code')=='E0308' and re.search(r'\*(?:const|mut)\s+i8\b',r.get('text','')) for r in rows)

    def after_check(self, toolbox, report, fresh_review=False):
        """True asks the outer graph to finalize, AFTER check/review execution."""
        if not self.finish_requested:
            return False
        needs_correction = fresh_review or self.pending_interface_work(toolbox,report) or (report.get('status') in {'source_error', 'repair_incomplete'}
                                            and bool(toolbox.modified_paths()))
        if (needs_correction and not self.correction_used
                and toolbox.budget.settings.max_model_calls - toolbox.budget.model_calls > self.REVIEW_RESERVE + 2):
            self.correction_used = True
            self.correction_count += 1
            self._start(toolbox, 'current_candidate_check_feedback', self.CORRECTION_CALLS)
            return False
        return True

    def correction_limit(self, toolbox):
        return self.MAX_CORRECTIONS + (self.EXTRA_DOCUMENT_CORRECTIONS if getattr(toolbox,'document_failure_active',False) else 0)

    def start_final_correction(self, toolbox, report, fresh_review=False):
        """Allow additional document edits only for new, concrete reviewer findings."""
        needs = (fresh_review or self.pending_interface_work(toolbox,report) or report.get('status') in {'source_error', 'repair_incomplete'}) and bool(toolbox.modified_paths())
        if self.correction_count>=self.MAX_CORRECTIONS:
            review=getattr(toolbox,'source_model_review',None) or {}
            needs=needs and fresh_review and review.get('status')=='changes_required' and bool(review.get('findings'))
        if (not needs or self.correction_count >= self.correction_limit(toolbox)
                or toolbox.budget.settings.max_model_calls - toolbox.budget.model_calls <= self.REVIEW_RESERVE + 2):
            return False
        self.correction_used = True
        self.correction_count += 1
        self._start(toolbox, 'final_source_check_feedback', self.CORRECTION_CALLS)
        return True
