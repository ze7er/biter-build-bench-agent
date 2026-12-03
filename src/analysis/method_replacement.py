"""A narrow Rust E0599 counterexample: only unconnected free functions added.

This is not name resolution. Any changed receiver/import/dependency/impl or
unsupported insertion makes the check defer to source review instead.
"""
import difflib,re


def mask(text):
    """Preserve positions while hiding comments and Rust literal contents."""
    chars=list(text);i=0;n=len(text)
    while i<n:
        start=i;end=None
        if text.startswith('//',i):
            end=text.find('\n',i);end=n if end<0 else end
        elif text.startswith('/*',i):
            depth=1;j=i+2
            while j<n and depth:
                if text.startswith('/*',j):depth+=1;j+=2
                elif text.startswith('*/',j):depth-=1;j+=2
                else:j+=1
            if depth:return None
            end=j
        else:
            raw=re.match(r'(?:br|cr|r)(#*)"',text[i:]) if i==0 or not (text[i-1].isalnum() or text[i-1]=='_') else None
            if raw:
                j=text.find('"'+raw[1],i+raw.end())
                if j<0:return None
                end=j+1+len(raw[1])
            elif text[i]=='"':
                j=i+1
                while j<n:
                    if text[j]=='\\':j+=2
                    elif text[j]=='"':end=j+1;break
                    else:j+=1
                if end is None:return None
            elif text[i]=="'":
                char=re.match(r"'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|[^\n]))'",text[i:])
                if char:end=i+char.end()
        if end is None:i+=1;continue
        for j in range(start,end):
            if chars[j]!='\n':chars[j]=' '
        i=end
    return ''.join(chars)


def free_functions(text):
    """Only ordinary whole free-function items; everything else is unknown."""
    code=mask(text)
    if code is None:return None
    names=[];i=0
    while i<len(code):
        if code[i].isspace():i+=1;continue
        match=re.match(r'(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)\s*[^{};]*\{',code[i:])
        if not match:return None
        names.append(match[1]);i+=match.end();depth=1
        while i<len(code) and depth:
            if code[i]=='{':depth+=1
            elif code[i]=='}':depth-=1
            i+=1
        if depth:return None
    return names


def gaps(box,unchanged):
    paths=box.modified_paths()
    # Other edits can legitimately change the available method or receiver.
    if len(paths)!=1 or not paths[0].endswith('.rs'):return []
    path=paths[0];before=box.before.get(path)
    if not before:return []
    try:old=before.decode('utf-8')
    except UnicodeError:return []
    current=box.read(path);masked=mask(old)
    if masked is None:return []
    old_rows=old.splitlines(True);new_rows=current.splitlines(True);names=[]
    for tag,a,b,c,d in difflib.SequenceMatcher(a=old_rows,b=new_rows,autojunk=False).get_opcodes():
        if tag=='equal':continue
        if tag!='insert':return []
        prefix=masked[:sum(len(x) for x in old_rows[:a])]
        if prefix.count('{')!=prefix.count('}'):return []
        added=free_functions(''.join(new_rows[c:d]))
        if added is None:return []
        names.extend(added)
    findings=[]
    for row in unchanged:
        method=row.get('original_missing_method')
        if row['path']!=path or row['code']!='E0599' or method not in names:continue
        if not re.search(r'\.\s*'+re.escape(method)+r'\s*\(',row['text']):continue
        findings.append(dict(row,type='missing_method_replacement_not_connected',method=method,
            basis='Original missing method call is unchanged; the only source changes add module-level free functions, including its name.',
            hint='A module-level free function does not become a receiver method with the same name. Connect the actual call to the available helper, including its receiver argument, or provide a valid method implementation. Verify the current call syntax and definition together. This is a narrow source counterexample, not a target build.'))
    return findings
