"""Identify an observed load-time requester. Resolution and ownership need separate evidence."""
import re


SYSTEM_IMPORT = re.compile(
    r'^\s*ImportError:\s+(?P<library>/(?:usr/)?lib(?:64)?/[\w./+-]+\.so(?:\.[\w.-]+)?)'
    r': undefined symbol: (?P<symbol>[\w@$.-]+)\s*$'
)


def loader_failure(rows):
    for index, text in enumerate(rows):
        match = SYSTEM_IMPORT.fullmatch(text)
        if match is None:
            continue
        start = max(0, index - 30)
        if not any('Traceback (most recent call last):' in row for row in rows[start:index]):
            continue
        return dict(kind='system_dso_unresolved_symbol_at_import', line=index+1, **match.groupdict(),
                    evidence='observed_target_loader_error',
                    next_check='Trace the dependency chain and verify the required export in the target provider. Retain required imports and their tests; establish a compatible provider before changing package selection.')
    return None
