"""Read-only inventory of the bundled SIMDe reference headers."""
from functools import lru_cache
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

ASSETS = Path(__file__).resolve().parents[2] / 'assets/simde-v0.8.2'

@lru_cache(maxsize=1)
def bundled_assets() -> tuple[dict[str, str], frozenset[str]]:
    """只读取提交包自带的固定版本依赖，每个文件必须符合随包摘要清单。"""
    manifest = json.loads((ASSETS / 'manifest.json').read_text(encoding='utf-8'))
    files, supported = {}, set()
    for name, checksum in manifest['files'].items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('invalid bundled dependency path')
        data = (ASSETS / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != checksum:
            raise ValueError('bundled SIMDe checksum mismatch')
        text = data.decode('utf-8')
        files[name] = text
        if name.endswith('.h'):
            supported.update(re.findall(r'^\s*#\s*define\s+(_mm(?:256|512)?_\w+)\b', text, re.M))
    return files, frozenset(supported | {'_mm_malloc', '_mm_free'})
