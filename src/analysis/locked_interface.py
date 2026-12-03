"""Small verified target interface excerpts selected by the current compiler diagnostic."""
import hashlib
import re
from collections import Counter
from pathlib import PurePosixPath

from src.analysis.dependency_files import DependencyFiles


def observed(reader, path):
    row = reader.rows[path]
    identity = row.get('content_blob', '')
    if not re.fullmatch('[a-f0-9]{64}', identity) or row.get('sha256') != identity:
        return ''
    folder = reader.index_path.parent / 'dependency-content'
    blob = folder / identity
    if folder.is_symlink() or blob.is_symlink() or not blob.is_file() or blob.stat().st_size > 1024**2:
        return ''
    raw = blob.read_bytes()
    return raw.decode('utf-8') if hashlib.sha256(raw).hexdigest() == identity else ''


def context(box):
    rules = [('Go JS shim code', 'wasm_host_contract'), ('not enough arguments in call to testing.MainStart', 'go_testing_harness'),
             ('makes inconsistent assumptions over library', 'coq_overlay_closure'), ('was not found in the current environment', 'proof_namespace_rename'),
             ('partly outside array bounds', 'aggregate_copy_extent')]
    matched = {}
    for row in box.original_log.iter_line_excerpts():
        for trigger, key in rules:
            if trigger in row['text']:
                matched[key] = row['text']
    if not matched:
        return ''
    from src.knowledge.catalog import load_entries
    guidance = {e['id']: e for e in load_entries() if e['id'] in matched}
    reader = DependencyFiles(box.root.parents[1] / 'input/dependency-file-index.json')
    evidence = []
    paths = reader.rows if reader.load() else {}
    for key, diagnostic in matched.items():
        if key in guidance:
            entry = guidance[key]
            evidence += [diagnostic, *entry['investigation'], *(o['action'] for o in entry['repair_options']), *entry['checks']]
        for path in paths:
            name = PurePosixPath(path).name
            if key == 'wasm_host_contract' and name in ('wasm_exec.js', 'wasm_exec_node.js'):
                pattern = r'globalThis\.|global\.|require\(|go\.|WebAssembly\.|process\.argv'
            elif key == 'go_testing_harness' and (path.endswith('/src/testing/testing.go') or diagnostic.split(':')[0].endswith('/'+name) and path.endswith('/testscript/'+name)):
                pattern = r'func .*matchStringOnly|func MainStart|type corpusEntry|^\s*(Parent|Path|Data|Values|Generation|IsSeed)\s|func RunMain|runCoverSubcommand|testing.MainStart|func .*nopTestDeps'
            elif key == 'proof_namespace_rename' and path.endswith('.v') and '/user-contrib/' in path:
                word = re.search(r'reference (\w+) was not found', diagnostic)
                if not word:
                    continue
                stem = word[1].split('_')[0]
                if len(stem) < 4:
                    continue
                pattern = r'^(Lemma|Theorem|Notation|Definition)\s+' + re.escape(stem)
            else:
                continue
            matches = [f'{i}: {line[:220]}' for i,line in enumerate(observed(reader,path).splitlines(),1) if re.search(pattern,line)]
            if matches:
                evidence += [path, *matches[:40]]
        if key == 'coq_overlay_closure':
            match = re.search(r'(/[^ )]+/user-contrib/[^/]+)/',diagnostic)
            if match:
                count = Counter(p.rsplit('/',1)[0] for p in paths if p.startswith(match[1]+'/') and p.endswith('.v'))
                evidence.append(str(sorted(count.items())))
    return '\n'.join(evidence)[:13500]
