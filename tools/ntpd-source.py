# SPDX-License-Identifier: BSD-3-Clause
"""Pinned release-source inputs only; no arbitrary archive extraction or runtime dependency."""
import hashlib
import json
from pathlib import Path
import tarfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PIN = json.loads((ROOT / 'tools/ntpd-source.json').read_text())
CACHE = ROOT / '.tools/ntpd-source'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify(path, expected):
    if path.is_symlink() or not path.is_file() or digest(path) != expected:
        raise ValueError('release-source integrity failure')


def fetch():
    if CACHE.is_symlink():
        raise ValueError('symlinked source cache')
    CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
    assets = {'src.tar.gz': PIN['archive_sha256'], 'SHA256': PIN['manifest_sha256'],
              'SHA256.sig': PIN['signature_sha256'], 'openbsd-79-base.pub': PIN['public_key_sha256']}
    for name, expected in assets.items():
        path = CACHE / name
        if path.is_symlink():
            raise ValueError('symlinked source asset')
        if not path.exists():
            partial = CACHE / (name + '.part')
            if partial.is_symlink():
                raise ValueError('symlinked source download')
            maximum = 256 << 20 if name == 'src.tar.gz' else 65536
            deadline = time.monotonic() + 180
            with urllib.request.urlopen(PIN['base_url'] + name, timeout=30) as response, partial.open('wb') as output:
                total = 0
                while block := response.read(1 << 20):
                    total += len(block)
                    if total > maximum or time.monotonic() >= deadline:
                        raise ValueError('source download limit')
                    output.write(block)
            verify(partial, expected)
            partial.replace(path)
        verify(path, expected)
    manifest = (CACHE / 'SHA256').read_bytes()
    if ('SHA256 (src.tar.gz) = ' + PIN['archive_sha256'] + '\n').encode() not in manifest:
        raise ValueError('archive missing from release manifest')
    return selected(CACHE / 'src.tar.gz')


def selected(archive):
    # Validate the full compressed archive BEFORE opening any member. Stage only
    # fixed regular-file members after every selected hash/duplicate check passes.
    verify(archive, PIN['archive_sha256'])
    files = {}
    with tarfile.open(archive, 'r:gz') as source:
        for member in source:
            if member.name not in PIN['files']:
                continue
            if not member.isfile() or member.name in files or not 0 < member.size <= 1 << 20:
                raise ValueError('invalid selected release member')
            data = source.extractfile(member).read((1 << 20) + 1)
            if len(data) != member.size or hashlib.sha256(data).hexdigest() != PIN['files'][member.name]:
                raise ValueError('selected release member integrity failure')
            files[member.name] = data
    if files.keys() != PIN['files'].keys():
        raise ValueError('missing selected release members')
    return files
