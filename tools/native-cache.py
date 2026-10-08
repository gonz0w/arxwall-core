#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run synthetic cache lifecycle tests as nobody in the isolated OpenBSD VM."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_spike', ROOT / 'tools/native-spike.py')
VM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VM)
REPORT = ROOT / '.tools/native-cache-report.json'
FAILURE = ROOT / '.tools/native-cache-failure.json'
BINARY = ROOT / '.tools/build/cache-test-openbsd-amd64'


class CacheExperiment:
    def source_hashes(self):
        files = [ROOT / 'go.mod', Path(__file__)]
        for directory in ('internal/observation', 'internal/inventory'):
            path = ROOT / directory
            if path.is_symlink() or (ROOT / 'internal').is_symlink():
                raise ValueError('symlinked cache source directory')
            files += sorted(path.glob('*.go'))
        if any(path.is_symlink() or not path.is_file() for path in files):
            raise ValueError('invalid cache source input')
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in files}

    def prepare(self, config, report):
        if BINARY.is_symlink() or not BINARY.is_file():
            raise ValueError('invalid cache test binary')
        report['kind'] = 'native-synthetic-cache-component-not-inventory-or-m1-acceptance'
        report['cache_binary_sha256'] = VM.digest(BINARY)
        rc, info, _ = VM.command(['sh', 'tools/go.sh', 'version', '-m', str(BINARY)])
        if rc:
            raise ValueError('cache build receipt unavailable')
        report['cache_build_info'] = info.decode().splitlines()
        VM.required(config, 'install -d -m 755 /home/arxwall-cache')
        VM.required(config, 'cat > /home/arxwall-cache/cache.test', BINARY.read_bytes(), timeout=180)
        actual = VM.required(config, 'sha256 -q /home/arxwall-cache/cache.test').decode().strip()
        if actual != report['cache_binary_sha256']:
            raise ValueError('guest cache binary integrity failure')
        VM.required(config, 'chmod 555 /home/arxwall-cache/cache.test')
        report['kernel_sha256'] = VM.required(config, 'sha256 -q /bsd').decode().strip()

    def probe(self, config, report):
        script = "ulimit -c 0; su -m nobody -c '/home/arxwall-cache/cache.test -test.v -test.timeout=30s'"
        rc, out, err = VM.remote(config, script, timeout=60)
        report['probes']['cache-unprivileged'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        report['cache_tests_passed'] = rc == 0
        print('cache-unprivileged: exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the cache candidate before qualification')
        # Always rebuild from the clean candidate; a stale executable is not evidence.
        if any(path.is_symlink() for path in (ROOT / '.tools', BINARY.parent, BINARY)):
            raise ValueError('symlinked cache build destination')
        CacheExperiment().source_hashes()
        build_env = VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false',
                        '-o', str(BINARY), './internal/observation'], cwd=ROOT, env=build_env,
                       check=True, timeout=180)
        VM.run(None, CacheExperiment(), REPORT, FAILURE)
        if not json.loads(REPORT.read_text())['cache_tests_passed']:
            raise SystemExit('Native cache tests failed; private diagnostic receipt retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native cache qualification failed; no raw credentials printed.')
