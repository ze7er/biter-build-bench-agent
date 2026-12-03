"""Prioritize actual known header declarations for changed C providers.

Known headers and their bounded immediate siblings are read; no package or
interface names are embedded. This covers an include chain without a repo walk.
Excerpts are source evidence, not preprocessing, ABI or execution proof.
"""
import re


def provider_contract_ranges(toolbox, modified):
    symbols=set();words=set()
    # Object stems are search clues only. An actual header declaration/call
    # must be found before any corresponding source excerpt is retained.
    from src.core.backend_inventory_context import backend_inventory_context
    inventory=backend_inventory_context(toolbox)
    if inventory:
        for family in inventory['families']:
            for member in family['members']:
                for obj in member['objects_in_other_members_only']:
                    name=obj.rsplit('/',1)[-1].split('.',1)[0]
                    if re.fullmatch(r'[A-Za-z_]\w*',name):symbols.add(name)
    for path in modified:
        if not path.endswith(('.c','.cc','.cpp')) or not toolbox.path(path).is_file():
            continue
        text=toolbox.read(path)
        if len(text)>128000:continue
        text=re.sub(r'/\*.*?\*/|//[^\n]*',' ',text,flags=re.S)
        for m in re.finditer(r'(?m)^[ \t]*(?:[\w*]+[ \t]+)*(\w+)[ \t]*\([^;{}]*\)[ \t]*\n?[ \t]*\{',text):
            if m[1] not in {'if','for','while','switch'}:
                symbols.add(m[1]);words.update(re.findall(r'\b\w+\b',m[0]))
    if not symbols:return []
    names='|'.join(re.escape(n) for n in sorted(symbols)[:16])
    known=set(toolbox.current_source_paths)|{key[0] for key in toolbox.recent_reads}
    parents={toolbox.path(p).parent for p in known if p.endswith(('.h','.hpp'))}
    for directory in sorted(parents)[:4]:
        try:
            siblings=sorted(p for p in directory.iterdir() if p.suffix in {'.h','.hpp'} and p.is_file() and not p.is_symlink())
            known.update(p.relative_to(toolbox.root).as_posix() for p in siblings[:32])
        except (OSError,ValueError):
            continue
    ranges=[]
    for path in sorted(p for p in known if p.endswith(('.h','.hpp')))[:48]:
        toolbox.budget.check_time()
        try:
            text=toolbox.read(path)
        except (OSError,ValueError,UnicodeError):continue
        if len(text)>128000:continue
        lines=text.splitlines();declarations=[];aliases=[];header_words=set(words)
        for i,line in enumerate(lines):
            if re.search(r'\b(?:'+names+r')\s*\([^{}]*\)\s*;',line):
                declarations.append((path,max(1,i-3),min(len(lines),i+5)))
                header_words.update(re.findall(r'\b\w+\b',line))
        for i,line in enumerate(lines):
            macro=re.match(r'\s*#\s*define\s+(\w+)\s+\w+\s*$',line)
            if macro and macro[1] in header_words:
                aliases.append((path,max(1,i-5),min(len(lines),i+6)))
        if declarations:ranges.extend((declarations+aliases)[:8])
        if len(ranges)>=16:break
    # Retain short already-known consumers with their whole CPP guard, even
    # when the candidate edits only the selector and no provider source yet.
    for path in sorted(p for p in known if p.endswith(('.c','.cc','.cpp')) and p not in modified)[:48]:
        toolbox.budget.check_time()
        try:text=toolbox.read(path)
        except (OSError,ValueError,UnicodeError):continue
        lines=text.splitlines()
        if len(text)>16000 or len(lines)>160:continue
        if re.search(r'\b(?:'+names+r')\s*\(',text):ranges.append((path,1,len(lines)))
        if len(ranges)>=20:break
    return sorted(set(ranges))[:20]
