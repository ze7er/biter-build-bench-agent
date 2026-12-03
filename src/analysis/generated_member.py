"""Reuse an existing guarded field selector at the compiler-reported access only."""
import re

def guarded_literal_replacement(before, after):
    """Detect replacement of an existing two-layout selector with one field in shared code."""
    pairs=re.findall(r"(?m)^#if(?:def|ndef)\s+(\w+)\s*\n#define\s+(\w+)\s+(\w+)\s*\n#else\s*\n#define\s+\2\s+(\w+)\s*\n#endif",before)
    old_lines=before.splitlines();new_lines=after.splitlines()
    if len(old_lines)!=len(new_lines):return None
    scopes=[]
    for old,new in zip(old_lines,new_lines):
        if re.match(r"^\s*#\s*if(?:def|ndef)?\b",old):scopes.append(old)
        if re.match(r"^\s*#\s*endif\b",old) and scopes:scopes.pop()
        if old==new:continue
        for flag,macro,a,b in pairs:
            if any(re.search(r"\b"+flag+r"\b",scope) for scope in scopes):continue
            if "->"+macro in old and any(old.replace("->"+macro,"->"+field)==new for field in (a,b)):
                return macro
    return None

