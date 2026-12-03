"""Retain response-length feedback through reads until an actual source edit."""
INSTRUCTION=('The last model response was truncated at the output limit; none of its actions ran. '
    'Keep reasoning and public explanation brief; request one small action and leave room for complete JSON. '
    'Do not repeat a whole-file or large duplicated old/new payload. Choose ONE compact edit per response. '
    'Prefer insert_text at a unique anchor for added code, or a short explicit replacement. '
    'For repeated literals use an explicit counted group in ONE file; inspect other files separately. '
    'Keep the next edit payload small (about 1500 characters when feasible), no reproduced surrounding file. '
    'This reminder persists through evidence reads; it does not add retries, calls or output budget.')

def remember(box,facts):
    if facts.get('finish_reason')=='length':
        box._truncated_edit_start=box.investigation.progress_snapshot()['counts'].get('applied_edits',0)

def pending(box):
    start=getattr(box,'_truncated_edit_start',None)
    if start is None:return None
    if box.investigation.progress_snapshot()['counts'].get('applied_edits',0)>start:
        box._truncated_edit_start=None;return None
    return INSTRUCTION
