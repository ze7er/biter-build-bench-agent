"""Bounded current script/generator source reached from edited link rules."""
import re


def ranges(toolbox, modified):
    if not re.search(r'assertion fail|is referenced by DSO|ld terminated with signal', toolbox.log):
        return []
    found = [];callers=[]
    references = set()
    for path in modified[:16]:
        try:
            if toolbox.path(path).stat().st_size > 200000:
                continue
            text = toolbox.read(path)
        except (OSError, ValueError, UnicodeError):
            continue
        references.update(re.findall(r'\bscripts/([a-zA-Z][a-zA-Z0-9_-]{0,60})\b', text))
        lines=text.splitlines()
        # Preserve the literal producer and shared-link rules in a generated
        # Makefile's owner, not only a +/-6 line window around the changed list.
        for i,line in enumerate(lines):
            if 'scripts/' in line and re.search(r'ofiles|\.so(?:\.|\b)|-shared',line):
                lo,hi=max(1,i-8),min(len(lines),i+14)
                if callers and callers[-1][0]==path and lo<=callers[-1][2]+1:
                    callers[-1]=(path,callers[-1][1],max(hi,callers[-1][2]))
                elif len(callers)<3:callers.append((path,lo,hi))
    for name in sorted(references, key=lambda name:(not bool(re.search(r'ifunc|dispatch|shared|ofiles|link',name)), name))[:24]:
        for path in ('scripts/' + name, 'scripts-build/' + name):
            try:
                target = toolbox.path(path)
                if not target.is_file() or target.stat().st_size > 40000:
                    continue
                lines = toolbox.read(path).splitlines()
            except (OSError, ValueError, UnicodeError):
                continue
            # Link input enumeration and generated symbol definitions must be
            # assessed together, even when only their caller was edited.
            if re.search(r'ifunc|ofiles|\-shared', '\n'.join(lines)):
                if len(lines)>100:
                    center=next((i for i,line in enumerate(lines) if re.search(r'ifunc|\-shared|ofiles/\*',line)),0)
                    found.append((path,max(1,center-30),min(len(lines),center+56)))
                else:
                    found.append((path, 1, len(lines)))
                if len(found) >= 6:break
    def priority(row):
        text=toolbox.read(row[0])
        return (0 if '-shared' in text else 1 if 'ifunc' in text else
                2 if 'shutil.copy' in text else 3,
                row[2]-row[1],row[0])
    return callers+sorted(found,key=priority)[:4]
