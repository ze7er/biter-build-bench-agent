"""Read evidence for the active documentation producer from the release tree."""
import ast
from pathlib import Path
import re


def matching_lines(box, path, pattern, maximum=7):
    file=box.root/path
    if (not file.is_file() or file.is_symlink() or not file.resolve().is_relative_to(box.root)
            or file.stat().st_size>850000):
        return []
    lines=box.read(path).splitlines()
    return [dict(number=n,text=line[:400]) for n,line in enumerate(lines,1)
            if not line.lstrip().startswith('# ') and re.search(pattern,line)][:maximum]


def build_chain(box, scanner_paths, native_cli):
    windows=[]
    def add(path, pattern, maximum=7):
        rows=matching_lines(box,path,pattern,maximum)
        if rows:
            windows.append(dict(origin='native_build_source',path=path,lines=rows))
    for path in scanner_paths[:2]:
        add(path,r'^\{\w+\}.*\*|^\s*return\s*\(\s*IDENTIFIER\s*\)')
        lexer=re.escape(Path(path).name)
        for make in ('Makefile.in','Makefile.am','Makefile'):
            add(str(Path(path).parent/make),r'^[^#]*:\s*.*\b'+lexer+r'\b|\$[({](?:F?LEX|FLEXFLAGS)[)}].*'+lexer)
    if native_cli:
        add('debian/rules',r'FLAGS|buildflags\.mk|configure|help2man')
        add('configure',r'^\w+="?\$\{?CFLAGS\}?\s+\$\{?CPPFLAGS|CFLAGS=.*\$\w*[Pp]ass\w*|s.(@CC@|@CFLAGS@).*\$CFLAGS')
        for name in ('makefile.in','Makefile.in','Makefile.am','Makefile'):
            add(name,r'^\s*(CC|CFLAGS)\s*=\s*@|^%\.o.*:|^\s*\$\(CC\)\s+.*-c\s|^\s*\$\(LD\).*main\.o')
        for file in sorted((box.root/'src').glob('*.h'))[:256]:
            if len(windows)>=10:
                break
            path=file.relative_to(box.root).as_posix()
            casts=matching_lines(box,path,r'\(\s*(?:struct\s+)?\w+\s*\*\s*\)\s*&\s*\(\w+\).*sizeof',2)
            if casts:
                windows.append(dict(origin='native_build_source',path=path,lines=casts))
                add(path,r'^\s*struct\s*\{\s*\\|^\s*TYPE\s*\*|typedef\s+\w+\s*\(|\*\(\w+\)\.\w+\+\+',5)
    return windows


def stub_examples(box, project_frames):
    modules=set()
    for path in project_frames:
        try:
            tree=ast.parse(box.read(path))
        except (SyntaxError,UnicodeError,ValueError):
            continue
        if not any(isinstance(n,ast.Attribute) and n.attr=='__doc__' for n in ast.walk(tree)):
            continue
        for node in ast.walk(tree):
            if isinstance(node,(ast.Import,ast.ImportFrom)):
                modules.update(alias.name.split('.')[-1] for alias in node.names)
    results=[]
    for name in sorted(n for n in modules if n.isidentifier() and n[0].isupper())[:12]:
        for file in box.root.glob('src/*/'+name+'.pyi'):
            if file.is_symlink() or not file.resolve().is_relative_to(box.root) or file.stat().st_size>850000:
                continue
            path=file.relative_to(box.root).as_posix()
            source=box.read(path)
            try:
                tree=ast.parse(source)
            except (SyntaxError,ValueError):
                continue
            lines=source.splitlines()
            for cls in (node for node in tree.body if isinstance(node,ast.ClassDef)):
                fields=[item.lineno for item in cls.body if isinstance(item,ast.AnnAssign)
                        and isinstance(item.annotation,ast.Name) and item.annotation.id in ('int','bool','float','str')]
                methods=[item for item in cls.body if isinstance(item,ast.FunctionDef) and item.returns
                         and any(isinstance(d,ast.Name) and d.id=='classmethod' for d in item.decorator_list)]
                if fields and methods:
                    m=methods[0]
                    rows=sorted({cls.lineno,*fields[:4],m.lineno,m.decorator_list[-1].lineno})
                    results.append(dict(origin='shipped_type_declarations',path=path,
                        lines=[dict(number=n,text=lines[n-1][:400]) for n in rows]))
                    break
    return results


def sphinx_launch(box):
    """Read the active command including continued environment assignments."""
    result=[]
    for path in ('debian/rules','Makefile','docs/Makefile','doc/Makefile'):
        matches=matching_lines(box,path,r'^\s*(?!#).*?(?:\bsphinx-build\b|\$\(SPHINXBUILD\))',3)
        if not matches:
            continue
        lines=box.read(path).splitlines()
        indices=set()
        for item in matches:
            n=item['number']-1
            start=n
            while start>0 and n-start<15 and lines[start-1].rstrip().endswith('\\'):
                start-=1
            indices.update(range(start,n+1))
        result.append(dict(origin='sphinx_launcher',path=path,
            lines=[dict(number=n+1,text=lines[n][:350]) for n in sorted(indices)]))
    for path in ('docs/conf.py','doc/conf.py','docs/source/conf.py','CMakeLists.txt'):
        rows=matching_lines(box,path,r'os\.environ|os\.getenv|_VERSION\s+["\d]|re\.search\(|\bversion\w*\s*=|\.setup\(\)|html_theme_options',7)
        if rows:
            result.append(dict(origin='sphinx_configuration_inputs',path=path,lines=rows))
    return result


def python_input_evidence(box, paths):
    """Expose source-level value transport and descriptor consumers for model review."""
    if not getattr(box,'document_failure_active',False):
        return []
    evidence=[]
    for path in paths:
        if not path.endswith('.py') or not box.path(path).is_file():
            continue
        text=box.read(path)
        if len(text)>500000:
            continue
        try:
            tree=ast.parse(text)
        except (SyntaxError,ValueError):
            continue
        lines=text.splitlines()
        rows=set()
        if Path(path).name=='conf.py':
            for node in tree.body:
                if isinstance(node,(ast.Assign,ast.AnnAssign)):
                    rows.add(node.lineno)
            for node in ast.walk(tree):
                if isinstance(node,ast.Attribute) and node.attr in ('environ','putenv','setdefault'):
                    rows.add(node.lineno)
            observation='module assignments and visible process environment operations'
        elif '__doc__' in text:
            for node in ast.walk(tree):
                if isinstance(node,ast.FunctionDef) and any(
                    isinstance(part,ast.Constant) and isinstance(part.value,str)
                    and ('__objclass__' in part.value or '@property' in part.value)
                    for part in ast.walk(node)):
                    rows.update(range(node.lineno,min(node.end_lineno+1,node.lineno+45)))
            observation='current emitter paths for descriptor ownership and property return annotations'
        else:
            continue
        if rows:
            evidence.append(dict(path=path,observation=observation,
                lines=[dict(number=n,text=lines[n-1][:350]) for n in sorted(rows)[:60]]))
    return evidence


def make_expansions(box, paths):
    """Classify dollars in current recipe text, without running a Makefile."""
    result=[]
    for path in paths:
        if not (path=='debian/rules' or Path(path).name.lower().startswith('makefile') or path.endswith('.mk')):
            continue
        if not box.path(path).is_file():
            continue
        for number,line in enumerate(box.read(path).splitlines(),1):
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            operations=[]
            for match in re.finditer(r'(\$+)\((shell\b)?',line):
                if len(match[1])==2 and line.startswith('\t'):
                    operations.append('escaped dollar followed by left parenthesis, passed to recipe shell')
                elif len(match[1])==1 and match[2]:
                    operations.append('GNU Make shell function')
            if operations:
                result.append(dict(path=path,line=number,text=line[:420],observed=operations[:6]))
    return result[:14]
