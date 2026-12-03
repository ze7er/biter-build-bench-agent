"""Prove the default interpreter is the sole ABI supplied by a mandatory native provider."""
import json
import re

from src.analysis.failure_contracts import original_lines


def has_default_only_provider(box, inputs, prior):
    if not prior or not prior['exit_code']:
        return False
    rows = original_lines(box)['text']
    failed_selector = re.search(r'(?m)^dpkg-checkbuilddeps: error: Unmet build dependencies: (python3-all-dev)\s*$', rows)
    configure = re.search(r'(?m)^I: pybuild .*?python(3\.\d+) setup\.py config\s*\nTraceback',rows)
    if not failed_selector and not configure:
        return False
    p = inputs/'interpreter-observations.json'
    if p.is_symlink() or not p.is_file() or p.stat().st_size>32000:
        return False
    try:
        facts=json.loads(p.read_bytes())
        if any(facts[k] != prior[k] for k in ('image_id','log_sha256')):
            return False
        default=facts['default']
        outcomes=facts['interpreters']
        version=lambda s: tuple(map(int,s.split('.')))
        if not re.fullmatch(r'3\.\d+',default) or not all(re.fullmatch(r'3\.\d+',s) for s in outcomes):
            return False
        if len(outcomes)<2 or {s for s,o in outcomes.items() if o['exit']==0}!={default}:
            return False
        if configure and (configure[1] not in outcomes or outcomes[configure[1]]['exit']==0):
            return False
        if facts['default_dev']['exit'] or not facts['default_dev']['stdout'].startswith('installed '):
            return False
        if failed_selector and facts['all_dev']['stdout'].startswith('installed '):
            return False
        pkg=facts['package']
        if pkg['exit'] or pkg['stdout'].split()[0].split(':')[0] != facts['owner']:
            return False
        bounds=pkg['stdout'].partition('\n')[2]
        upper=re.search(r'(?:^|, )python3 \(<< (3\.\d+)(?:~)?\)',bounds)
        lower=re.search(r'(?:^|, )python3 \(>= (3\.\d+)(?:~)?\)',bounds)
        if not upper or not lower:
            return False
        compatible={v for v in outcomes if version(lower[1])<=version(v)<version(upper[1])}
        if compatible!={default}:
            return False
        tags={m[1] for f in facts['files'] if (m:=re.search(r'\.cpython-(\d+)-[^/]+\.so$',f))}
        if tags!={default.replace('.','')} or not re.fullmatch(r'[a-z0-9+-]+',facts['owner']):
            return False
        helper='\n'.join(facts['pybuild_rules'])
        if not all(v in helper for v in ("eq 'python3-all-dev'", "eq 'python3-dev'",'$this->{py3def}','$this->{py3vers}')):
            return False
        source=box.read('debian/control')
        rules=box.read('debian/rules')
        if '--buildsystem=pybuild' not in rules or re.search(r'(?m)^[^#\n]*(?:PYBUILD_INTERPRETERS|DEBPYTHON3_SUPPORTED)',rules):
            return False
        field=re.search(r'(?im)^Build-Depends:[^\n]*(?:\n[ \t]+[^\n]*)*',source)
        if not field or not re.search(r'(?:[:,]\s*)'+re.escape(facts['owner'])+r'\s*(?:,|$)',field[0]):
            return False
        token=re.compile(r'(?<=[\s,])(python3-all(?:-dev)?)(?=\s*(?:,|$))')
        matches=list(token.finditer(field[0]))
        if len(matches)!=1 or (failed_selector and matches[0][1]!=failed_selector[1]):
            return False
        return True
    except (OSError,KeyError,ValueError,TypeError,AttributeError):
        return False


def retained_all_versions(control):
    field = re.search(r'(?im)^Build-Depends:[^\n]*(?:\n[ \t]+[^\n]*)*', control)
    return bool(field and re.search(r'(?<![\w-])python3-all(?:-dev)?(?![\w-])', field[0]))
