"""Prove a changed series disagrees with the supplied applied Quilt state."""
from src.build.source_patches import quilt_metadata, PatchProblem


def names(text):
    return [line.split('#',1)[0].split()[0] for line in text.splitlines() if line.split('#',1)[0].split()]


def inspect(toolbox,sources):
    report=dict(issues=[],facts=[],unknown=[],next_steps=[])
    path='debian/patches/series';prior=toolbox.before.get(path)
    if path not in sources or prior is None:return report
    old=names(prior.decode(errors='replace'));new=names(sources[path])
    if old==new:return report
    try:applied=quilt_metadata(toolbox,'applied-patches').splitlines()
    except (OSError,ValueError,PatchProblem):return report
    if applied==old and applied!=new:
        code='changed_Quilt_series_disagrees_with_applied_state'
        report['issues'].append(dict(type=code,code=code,path=path,
            original_applied_series=applied,current_series=new,
            reason='The submitted series removes or reorders original patches while the supplied fully applied Quilt state still records the original sequence. The clean/unapply/reapply packaging lifecycle and maintained source no longer agree.'))
        report['next_steps'].append('Restore the original series with restore_snapshot and choose a source-compatible repair while preserving its patch lifecycle. Refresh an owned existing patch from actual source edits when needed. Do not edit .pc, silently drop the de-bundling patch, or treat unsupported patch retirement as successful replay.')
    return report
