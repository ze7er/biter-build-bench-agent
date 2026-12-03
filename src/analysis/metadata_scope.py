"""Narrow packaging contradictions supported by literal source and original log.

No repository execution or general Make evaluation. Unknown, truncated, included,
conditional or ambiguous inputs are not used to reject a candidate.
"""
import re
from collections import defaultdict
from src.domains.symbols.format import is_symbols_path, parse_entry, symbol_architecture_scope

MAX_ROWS = 20000
MAX_LOG_CHARS = 2000000
MAX_SOURCE_CHARS = 200000
MAX_SYMBOL_SOURCE_CHARS = 2000000


def _text(value):
    return value.decode('utf-8') if isinstance(value, bytes) else value or ''


def _rows(log, check_time):
    if log is None:
        return None
    rows=[]; size=0
    for row in log.iter_line_excerpts():
        check_time();size+=len(row['text'])
        if len(rows)>=MAX_ROWS or size>MAX_LOG_CHARS:
            return None
        rows.append(row)
    return rows


def inspect_present_export_relaxation(changes, records, notes, *, original_log, target_arch, check_time):
    """A metadata-only missing-export repair must not relax present context exports.

    This is a current-failure scope check, not a claim of stable ABI or a build
    result. Absence from a parser's missing set alone never produces an issue.
    """
    wanted=[n for n in notes if n.get('type')=='new_optional_not_in_parsed_missing_set' and not n.get('symbol_truncated')]
    if not wanted or not records or any(not is_symbols_path(c.path) for c in changes):
        return []
    if any(not r.get('supported') or not r.get('path') for r in records):
        return []
    rows=_rows(original_log,check_time)
    if rows is None:
        return []
    contexts={}; bad_paths=set(); path=None; old_left=new_left=0
    hunk=re.compile(r'^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@')
    for row in rows:
        check_time(); line=row['text']
        if line.startswith('--- '):
            if path and (old_left or new_left):bad_paths.add(path)
            parts=line[4:].split();path=parts[0] if parts and is_symbols_path(parts[0]) else None
            old_left=new_left=0
            continue
        if path is None:
            continue
        if row.get('text_truncated') or row.get('text_start_column',1)!=1:
            if old_left or new_left:bad_paths.add(path)
            continue
        match=hunk.match(line)
        if match:
            if old_left or new_left:bad_paths.add(path)
            old_left=int(match[1] or 1);new_left=int(match[2] or 1)
            continue
        if not (old_left or new_left):
            continue
        if line.startswith(' '):
            old_left-=1;new_left-=1
            entry=parse_entry(line[1:])
            if entry:contexts[(path,entry.symbol,entry.version)]=row
        elif line.startswith('-'):old_left-=1
        elif line.startswith('+'):new_left-=1
        elif not line.startswith('\\ No newline'):
            bad_paths.add(path);old_left=new_left=0
        if old_left<0 or new_left<0:bad_paths.add(path)
    if path and (old_left or new_left):bad_paths.add(path)
    by_path={c.path:c for c in changes}; issues=[]
    for note in wanted:
        path=note['path'];symbol=note['symbol']; change=by_path.get(path)
        if not change or path in bad_paths or path not in {r['path'] for r in records}:
            continue
        before,after=_text(change.before),_text(change.after)
        if len(before)+len(after)>MAX_SYMBOL_SOURCE_CHARS or re.search(r'^\s*#include\b',before+'\n'+after,re.M):
            continue
        old=[x for s in before.splitlines() if (x:=parse_entry(s)) and x.symbol==symbol]
        new=[x for s in after.splitlines() if (x:=parse_entry(s)) and x.symbol==symbol]
        if len(old)!=1 or len(new)!=1 or old[0].version!=new[0].version:
            continue
        row=contexts.get((path,symbol,old[0].version))
        if not row or symbol_architecture_scope(before,symbol,target_arch).get('required') is not True:
            continue
        issues.append(dict(type='present_export_relaxed_outside_missing_repair',path=path,line=note['line'],
            message='This metadata-only repair makes a previously required export optional even though the original diff retains that exact export as unchanged context. Restore its requirement and keep the missing-export repair scoped to the actual missing entries. Shared template naming is not a reason to widen this repair; this is a scope mismatch, not proof of stable ABI.',
            evidence=dict(symbol=symbol,version=old[0].version,log_line=row['number'],log_text=row['text'])))
    return issues[:16]


def inspect_all_package_arch_hook(changes, *, read, original_log, check_time):
    """Direct literal dh_install -p<all-package> in the observed arch hook only."""
    change=next((c for c in changes if c.path=='debian/rules'),None)
    if change is None or read is None or original_log is None:
        return []
    text=_text(change.after)
    from src.analysis.debhelper_control_evidence import _hooks
    hooks=_hooks(text,check_time)
    if not hooks or hooks==_hooks(_text(change.before),check_time):return []
    guarded={name for name,lines in hooks.items() if re.search(
        r'(?:^|\s|;)(?:if|then|else|elif|fi|for|while|case|esac)\b','\n'.join(lines))}
    if len(text)>MAX_SOURCE_CHARS or re.search(r'^(?:ifn?eq|ifn?def|else|endif|define|override|export)\b',text,re.M):
        return []
    if re.search(r'\$\((?:eval|call|foreach)\b|^[^\t#\n]+:\s*(?:override\s+)?[A-Za-z_]\w*\s*[:+?]?=',text,re.M):
        return []
    for line in text.splitlines():
        if re.match(r'^\s*-?include\s',line) and line.strip() not in {
            'include /usr/share/dpkg/pkg-info.mk','include /usr/share/dpkg/architecture.mk',
            'include /usr/share/dpkg/buildtools.mk','include /usr/share/dpkg/buildflags.mk'}:
            return []
    try:
        control_change=next((c for c in changes if c.path=='debian/control'),None)
        control=_text(control_change.after) if control_change else read('debian/control')
    except (OSError,ValueError,UnicodeError,KeyError):
        return []
    if not isinstance(control,str) or len(control)>64000:
        return []
    packages=defaultdict(list)
    for block in re.split(r'\n\s*\n',control):
        names=re.findall(r'^Package:\s*([a-z0-9][a-z0-9+.-]*)\s*$',block,re.M)
        arch=re.findall(r'^Architecture:[ \t]*([^\n]+)$',block,re.M)
        if names and (len(names)!=1 or len(arch)!=1 or re.search(r'^Architecture:[^\n]*\n[ \t]',block,re.M)):
            return []
        if len(names)==len(arch)==1 and arch[0].strip() in {'all','any'}:
            packages[names[0]].append(arch[0].strip())
    all_packages={p for p,arch in packages.items() if arch==['all']}
    if not all_packages:
        return []
    rows=_rows(original_log,check_time)
    if rows is None:return []
    phase=next((r for r in rows if not r.get('text_truncated') and
        re.match(r'^(?:fakeroot\s+)?(?:(?:\./)?debian/rules|dh)\s+binary-arch(?:\s|$)',r['text'].strip())),None)
    if phase is None:return []
    assignments=defaultdict(list)
    for number,line in enumerate(text.splitlines(),1):
        match=re.match(r'^([A-Za-z_]\w*)\s*([:+?]?=)\s*(.*?)\s*$',line)
        if match:assignments[match[1]].append((match[2],match[3],number))
    hook=None;issues=[]
    target=re.compile(r'^(?P<name>(?:override|execute_(?:before|after))_dh_install(?:-arch|-indep)?)\s*:$')
    command=re.compile(r'^\t\s*dh_install\s+-p(?P<pkg>\$\([A-Za-z_]\w*\)|[a-z0-9][a-z0-9+.-]*)\s+(?P<rest>.+)$')
    for number,line in enumerate(text.splitlines(),1):
        check_time();hit=target.fullmatch(line)
        if hit:hook=hit['name'];continue
        if line.strip() and not line.startswith('\t') and not line.lstrip().startswith('#'):
            hook=None
        if hook is None or hook.endswith('-indep') or hook in guarded:continue
        match=command.fullmatch(line)
        if not match or re.search(r'[;|&`]|(?:^|\s)-',match['rest']):continue
        package=match['pkg'];definition=None
        if package.startswith('$('):
            values=assignments[package[2:-1]]
            if len(values)!=1 or values[0][0] not in {'=',':='}:continue
            _,package,definition=values[0]
        if package not in all_packages:continue
        issues.append(dict(type='all_package_installed_in_observed_arch_hook',path='debian/rules',line=number,
            message='This direct install selects an Architecture: all package inside a hook reached by the original binary-arch invocation. The inherited arch selection excludes that package; keep its complete staging and consumers in the independent phase. A DKMS sequence does not change Architecture: all.',
            evidence=dict(package=package,architecture='all',hook=hook,command=line,
                package_definition_line=definition,original_entry_line=phase['number'],original_entry=phase['text'])))
    return issues[:16]
