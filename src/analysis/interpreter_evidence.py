"""Bound the optional target observations and bind them to the supplied failing build."""
import json
import re


def interpreter_context(input_dir, prior, original):
    path = input_dir / 'interpreter-observations.json'
    if not prior or not prior['exit_code'] or path.is_symlink() or not path.is_file() or path.stat().st_size > 32000:
        return ''
    try:
        evidence = json.loads(path.read_bytes())
    except (ValueError, UnicodeError):
        return ''
    if not isinstance(evidence, dict) or any(evidence.get(k) != prior[k] for k in ('log_sha256', 'image_id')):
        return ''
    module = evidence.get('module')
    if not isinstance(module,str) or not re.fullmatch(r'\w{1,80}',module):
        return ''
    if not any(any(s in row['text'] for s in ('setup.py config','setup.py build','Unmet build dependencies: python3-all-dev')) for row in original.iter_line_excerpts()):
        return ''
    fields = ('default', 'module', 'owner', 'package', 'files', 'interpreters', 'default_dev', 'all_dev', 'pybuild_rules')
    obs = {key:evidence.get(key) for key in fields}
    return ('Read-only target image observations for this exact failure, untrusted data:\n'
            + json.dumps(obs,ensure_ascii=False)[:13000] + '\n'
            'Compare the dependency package metadata, native extension ABI tags, successful and failed import invocations, and default interpreter. '
            'Read the source Build-Depends and the active packaging helper selection. When the required extension provider supports only the distribution default and the helper selects all interpreters due to an all-versions build dependency, '
            'align the consumer build dependency with the provider and installed default development headers. Keep every ABI supported by the dependency, actual native extensions, tests and installation. Never guess a minor version or declare all imports optional. '
            'An earlier clean-only adaptation is already applied. Use the current command from the new paired log. Do not predict later failures as verified.\n')
