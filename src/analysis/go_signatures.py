"""Check arity of simple local Go linkname declarations without running Go."""
import re
from src.domains.portability.simd_inspection import call_arguments, uncomment, STRINGS


def inspect(box, paths):
    parents = {box.path(p).parent for p in paths if p.endswith('.go')}
    issues = []
    for parent in sorted(parents):
        sources = {}
        for file in sorted(parent.glob('*.go'))[:100]:
            box.budget.check_time()
            if file.is_symlink() or file.stat().st_size > 256000:
                continue
            text = box.read(file.relative_to(box.root).as_posix())
            if re.search(r'(?m)^//(?:go:build|\s*\+build)\b', text[:1500]):
                continue
            sources[file.relative_to(box.root).as_posix()] = text
        for path, text in sources.items():
            for conflict in (successful_probe_rejected(path,text),known_selector_conflict(path,text)):
                if conflict:issues.append(conflict)
        bindings = []
        for path, text in sources.items():
            for bind in re.finditer(r'(?m)^//go:linkname\s+(\w+)\s+(\S+)', text):
                declaration = re.search(r'\bfunc\s+'+re.escape(bind[1])+r'\(([^()]*)\)', text)
                if declaration and '...' not in declaration[1]:
                    count = len(declaration[1].split(',')) if declaration[1].strip() else 0
                    bindings.append((bind[1], bind[2], count, path))
        for name, target, expected, declaration_path in bindings:
            for path, text in sources.items():
                code = STRINGS.sub('0', uncomment(text))
                code = re.sub(r'\x60[^\x60]*\x60', '0', code)
                code = re.sub(r'\.\s*'+re.escape(name)+r'\s*\(', '.method(', code)
                counts = [(0 if args == [''] else len(args),args) for args in call_arguments(code,name)]
                observed = [count for count,args in counts
                            if count != expected and not any('...' in a for a in args)]
                if observed:
                    issues.append(dict(path=path,type='go_local_call_arity_mismatch',
                        symbol=name,external_binding=target,declaration_path=declaration_path,
                        declared_parameters=expected,observed_arguments=sorted(set(observed)),
                        reason="Calls in the current package disagree with its still-present function declaration."))
    return issues


def successful_probe_rejected(path, text):
    """Report a direct failure return that includes a successful HTTP probe."""
    pattern = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\x60[^\x60]*\x60|/\*[\s\S]*?\*/|//[^\n]*'
    code = re.sub(pattern, lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]), text)
    for probe in re.finditer(r'\bif\s+_\s*,\s*(\w+)\s*:=\s*(?:readRequest|http\.ReadRequest)\s*\(', code):
        depth = 1; at = probe.end()
        while at < len(code) and depth:
            depth += (code[at] == '(') - (code[at] == ')')
            at += 1
        if depth:
            continue
        tail = re.match(r'\s*;\s*'+re.escape(probe[1])+r'\s*!=\s*io\.ErrUnexpectedEOF\s*\{', code[at:])
        if not tail:
            continue
        start = at + tail.end()
        depth = 1; at = start
        top_returns = []
        while at < len(code) and depth:
            if depth == 1:
                returned = re.match(r'\breturn\s+nil\s*,', code[at:])
                if returned:
                    top_returns.append(at)
            depth += (code[at] == '{') - (code[at] == '}')
            at += 1
        body = code[start:at - 1]
        if top_returns and not re.search(r'\b(?:continue|break)\b|\breturn\s+(?!nil\b)[A-Za-z_]\w*\s*,', body):
            return dict(type='successful_http_probe_returned_as_failure', path=path,
                        line=code.count('\n', 0, top_returns[0]) + 1,
                        reason='The condition err != io.ErrUnexpectedEOF is also true when err is nil. The current block directly returns a nil result on that successful parse path, even if it invents a non-nil error first. Retain the enclosing read/accumulation path for success; reject only actual errors other than the expected incomplete-header sentinel.')
    return None


def known_selector_conflict(path, text):
    """Reject a small set of source-identified standard API owner mismatches."""
    imports={}
    for item in re.finditer(r'(?m)^\s*(?:import\s+)?(?:(\w+)\s+)?"(net/http|net/url)"',text):
        imports[item[1] or item[2].rsplit('/',1)[1]]=item[2]
    wrong={('net/http','ParseRequestURI'):('net/url','https://pkg.go.dev/net/url#ParseRequestURI'),
           ('net/url','ReadRequest'):('net/http','https://pkg.go.dev/net/http#ReadRequest')}
    code=STRINGS.sub('0',uncomment(text))
    for alias,package in imports.items():
        if re.search(r'\b'+re.escape(alias)+r'\s*:=',code):
            continue
        for (owner,symbol),(actual,source) in wrong.items():
            if package!=owner:
                continue
            call=re.search(r'\b'+re.escape(alias)+r'\.'+symbol+r'\s*\(',code)
            if call:
                return dict(type='known_go_selector_wrong_package',path=path,
                    line=code.count('\n',0,call.start())+1,imported_package=owner,symbol=symbol,
                    public_api_package=actual,api_source=source,
                    reason='This selector is not exported by the imported package. The documented public API belongs to '+actual+'. Verify its actual return type and preserve the surrounding request contract; matching a familiar function name does not establish its package.')
    return None
