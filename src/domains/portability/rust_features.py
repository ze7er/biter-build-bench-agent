"""Check new, selected, ungated Rust source against an observed stable release.

This deliberately declines cfg/custom macro files. It neither selects a
toolchain nor infers a compiler version from a distribution or the local host.
"""
import re
from src.domains.portability.rust_modules import views


def observed_release(log):
    found = set()
    pattern = r'\brustc(?:_|\s+|\s*\()(\d+)\.(\d+)\.(\d+)(-(?:nightly|beta))?'
    for match in re.finditer(pattern, log):
        found.add((tuple(int(match[i]) for i in (1, 2, 3)), match[4] or 'stable'))
    return next(iter(found)) if len(found) == 1 else None


def inspect_rust_features(path, text, log):
    result = dict(scope='selected_rust_assembly_features', path=path, status='unavailable',
                  issues=[], target_build='not_run', limitations='Ungated selected source and unique observed stable rustc only; no compiler or cfg expansion.')
    release = observed_release(log)
    if not release or release[1] != 'stable' or len(text) > 128000:
        return result
    try:
        _, code = views(text)
    except ValueError:
        return result
    if re.search(r'#\s*!?\s*\[\s*cfg', code):
        result['reason'] = 'conditional_source_not_evaluated'
        return result
    version, _ = release
    result.update(status='observed', rustc_version='.'.join(map(str, version)))
    features = [('inline/global assembly', (1, 59, 0), r'\b(?:asm|global_asm)\s*!'),
                ('naked functions', (1, 88, 0), r'#\s*\[\s*(?:unsafe\s*\(\s*)?naked\b')]
    for feature, minimum, pattern in features:
        match = re.search(pattern, code)
        if match and version < minimum:
            result['issues'].append(dict(path=path, line=code.count('\n', 0, match.start())+1,
                type='rust_assembly_feature_unavailable', feature=feature, observed_rustc=result['rustc_version'],
                stable_since='.'.join(map(str, minimum)),
                hint='Use the original compiler/channel contract. A nightly-gated sibling is not a stable implementation template. For an older stable toolchain, the existing external assembler + extern interface is a possible route; preserve real symbols, stack and all function arguments. Do not upgrade the locked compiler or skip backend compilation.'))
    return result
