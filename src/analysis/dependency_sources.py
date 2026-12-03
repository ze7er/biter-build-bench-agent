"""Bounded, checksum-verified public dependency source; never executes an archive.

The exact source identity must already occur in the supplied locked DEB index.
Only Debian's official immutable snapshot API is contacted. No arbitrary URLs,
credentials, installed-system paths, patch execution, or target builds are used.
"""
from pathlib import PurePosixPath
import hashlib
import io
import json
import re
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from src.analysis.dependency_files import DependencyFiles
from src.tools.errors import ToolFailure

MAX_ARCHIVE = 16 * 1024 * 1024
MAX_TOTAL = 40 * 1024 * 1024
MAX_TEXT = 1024 * 1024


def remaining(deadline):
    seconds=deadline-time.monotonic()
    if seconds<=0:
        raise ToolFailure('dependency_source_deadline','The time reserved for this dependency source read expired.',
                          hint='Use already supplied target observations or inspect the installed dependency files.')
    return seconds


def fetch(path, maximum, deadline=None):
    headers = {'User-Agent': 'BuildBench-dependency-source-reader/1'}
    if path.startswith('mr/'):
        headers['Cache-Control'] = 'no-cache'
    request = urllib.request.Request('https://snapshot.debian.org/' + path,
                                     headers=headers)
    for attempt in range(3):
        try:
            timeout=12 if deadline is None else min(12,remaining(deadline))
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if urllib.parse.urlparse(response.url).hostname != 'snapshot.debian.org':
                    raise ValueError('Unexpected source server redirect')
                if deadline is None:
                    data = response.read(maximum + 1)
                else:
                    data=bytearray()
                    while len(data)<=maximum:
                        remaining(deadline)
                        chunk=response.read1(min(65536,maximum+1-len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                    remaining(deadline)
                    data=bytes(data)
            if len(data) > maximum:
                raise ValueError('Dependency source exceeds bounded download limit')
            return data
        except urllib.error.HTTPError as error:
            if error.code not in {408, 429, 500, 502, 503, 504} or attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == 2:
                raise
        delay=0.5*(attempt+1)
        time.sleep(delay if deadline is None else min(delay,remaining(deadline)))


def source_path(value):
    if not value or '\\' in value or any(ord(c) < 32 for c in value):
        raise ValueError('Invalid source path')
    path = PurePosixPath(value)
    if path.is_absolute() or '..' in path.parts or any(':' in x for x in path.parts):
        raise ValueError('Source archive path must be relative without parent traversal')
    return path.as_posix()


def unpack_text(data):
    """Collect regular UTF-8 source files only; links are never followed."""
    rows = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:*') as archive:
        for index, member in enumerate(archive):
            if index >= 50000:
                raise ValueError('Dependency archive member limit')
            name = source_path(member.name)
            if not member.isfile():
                continue
            total += member.size
            if total > 80 * 1024 * 1024:
                raise ValueError('Dependency archive expanded-size limit')
            if member.size > MAX_TEXT:
                continue
            content = archive.extractfile(member).read(MAX_TEXT + 1)
            if len(content) > MAX_TEXT or b'\0' in content:
                continue
            try:
                text = content.decode('utf-8')
            except UnicodeError:
                continue
            if name in rows:
                raise ValueError('Duplicate dependency source archive path')
            rows[name] = text
    return rows


def fields(text):
    result = {}
    current = None
    for line in text.splitlines():
        if line.startswith('-----BEGIN PGP SIGNATURE'):
            break
        if line.startswith(' ') and current:
            result[current] += '\n' + line.strip()
        elif re.match(r'^[A-Za-z][A-Za-z0-9-]*:', line):
            current, value = line.split(':', 1)
            result[current] = value.strip()
    return result


class DependencySources:
    def __init__(self, index):
        self.dependencies = DependencyFiles(index)
        self.cache = {}

    def identity(self, package, version):
        if not re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,159}', package) or not re.fullmatch(r'[A-Za-z0-9.+:~_-]{1,160}', version):
            raise ValueError('Invalid dependency source identity')
        if not self.dependencies.load():
            raise ToolFailure('dependency_index_unavailable', 'Exact dependency source identities were not supplied.')
        matches = [row for row in self.dependencies.data.get('packages', [])
                   if row.get('source_package') == package and row.get('source_version') == version]
        if not matches:
            raise ToolFailure('dependency_source_not_locked', 'This exact source identity is absent from supplied dependency archives.',
                              hint='Read source_package and source_version in inspect_dependency_files ownership metadata. Do not substitute another version.')
        return matches

    def load(self, package, version, *, time_limit=None):
        self.identity(package, version)
        key = (package, version)
        if key in self.cache:
            return self.cache[key]
        if len(self.cache) >= 2:
            raise ValueError('Dependency source package count limit')
        deadline=None if time_limit is None else time.monotonic()+time_limit
        def download(path,limit):
            return fetch(path,limit) if deadline is None else fetch(path,limit,deadline)
        route = 'mr/package/' + urllib.parse.quote(package, safe='') + '/' + urllib.parse.quote(version, safe='') + '/srcfiles'
        resolution = self.dependencies.index_path.parent / 'dependency-source-resolution.json'
        metadata = None
        if resolution.exists():
            if resolution.is_symlink() or resolution.stat().st_size > 256*1024:
                raise ValueError('Invalid bounded public source resolution cache')
            catalogue = json.loads(resolution.read_text())
            if catalogue.get('schema_version') != 'public-dependency-source-resolutions.v1':
                raise ValueError('Invalid public source resolution schema')
            matches = [row for row in catalogue.get('sources', [])
                       if row.get('package') == package and row.get('version') == version]
            if len(matches) > 1:
                raise ValueError('Duplicate public source identity')
            if matches:
                metadata = matches[0]
        resolution_kind = 'provided_public_immutable_file_catalogue' if metadata else 'official_snapshot_metadata_API'
        if metadata is None:
            metadata = json.loads(download(route, 256 * 1024))
        if metadata.get('package') != package or metadata.get('version') != version:
            raise ValueError('Snapshot source identity mismatch')
        hashes = [x.get('hash') for x in metadata.get('result', [])]
        if not 1 <= len(hashes) <= 6 or any(not isinstance(x, str) or not re.fullmatch(r'[0-9a-f]{40}', x) for x in hashes):
            raise ValueError('Invalid bounded snapshot source file list')
        downloaded = {}
        total = 0
        for checksum in hashes:
            raw = download('file/' + checksum, MAX_ARCHIVE)
            if hashlib.sha1(raw).hexdigest() != checksum:
                raise ValueError('Snapshot content hash mismatch')
            total += len(raw)
            if total > MAX_TOTAL:
                raise ValueError('Dependency total download limit')
            downloaded[checksum] = raw
        descriptors = []
        for checksum, raw in downloaded.items():
            if len(raw) > 256 * 1024 or b'\0' in raw:
                continue
            try:
                obj = fields(raw.decode('utf-8'))
            except UnicodeError:
                continue
            if obj.get('Source') == package and obj.get('Version') == version and 'Checksums-Sha256' in obj:
                descriptors.append((checksum, raw, obj))
        if len(descriptors) != 1:
            raise ValueError('Unique matching source descriptor unavailable')
        descriptor_hash, descriptor, obj = descriptors[0]
        files = {}
        archives = []
        for row in obj['Checksums-Sha256'].splitlines():
            if not row.strip():
                continue
            checksum, size, filename = row.split()
            if not re.fullmatch(r'[0-9a-f]{64}', checksum) or not size.isdecimal() or source_path(filename) != filename or '/' in filename:
                raise ValueError('Invalid source descriptor checksum row')
            candidates = [(sha, data) for sha, data in downloaded.items()
                          if len(data) == int(size) and hashlib.sha256(data).hexdigest() == checksum]
            if len(candidates) != 1:
                raise ValueError('Descriptor archive checksum/size mismatch')
            sha, raw = candidates[0]
            archives.append(dict(filename=filename, sha256=checksum, size=len(raw), snapshot_sha1=sha))
            if re.search(r'(?:\.orig(?:-[^.]+)?|\.debian)\.tar\.(?:gz|xz|bz2)$', filename):
                content = unpack_text(raw)
                # Upstream orig tarballs have one top-level package directory.
                if '.orig' in filename:
                    prefixes = {p.split('/')[0] for p in content}
                    if len(prefixes) == 1 and all('/' in p for p in content):
                        content = {p.split('/', 1)[1]: text for p, text in content.items()}
                if files.keys() & content.keys():
                    raise ValueError('Overlapping dependency source archives')
                files.update(content)
        if not files:
            raise ValueError('No supported dependency text source archive')
        result = dict(package=package, version=version, files=files,
                      provenance=dict(provider='https://snapshot.debian.org/', descriptor_sha256=hashlib.sha256(descriptor).hexdigest(),
                                      descriptor_snapshot_sha1=descriptor_hash, archives=archives,
                                      identity='exact_source_identity_from_supplied_locked_DEBs',
                                      resolution=resolution_kind,
                                      verification='official_HTTPS_and_content_checksums; no GPG trust claim',
                                      patch_state='raw_orig_and_debian_archives; Debian patches NOT executed or applied'))
        self.cache[key] = result
        return result
