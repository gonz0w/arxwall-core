#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run synthetic cache lifecycle tests as nobody in the isolated OpenBSD VM."""
import importlib.util
import json
import os
import re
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
        for directory in ('internal/observation', 'internal/inventory', 'internal/pfhelper', 'internal/pfruleworker', 'internal/ntpdstatus', 'internal/platform/openbsd'):
            path = ROOT / directory
            if path.is_symlink() or (ROOT / 'internal').is_symlink() or (ROOT / 'internal/platform').is_symlink():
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
        required_tests = set()
        for path in sorted((ROOT / 'internal/observation').glob('*_test.go')):
            required_tests.update(re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.MULTILINE))
        # su -m otherwise inherits root's unreadable working directory. Go's
        # fuzz seed runner probes relative testdata even with only inline seeds.
        script = ("ulimit -c 0; su -m nobody -c 'set -eu\n"
                  "cd /home/arxwall-cache\n"
                  "exec /home/arxwall-cache/cache.test -test.v -test.timeout=90s'")
        rc, out, err = VM.remote(config, script, timeout=120)
        report['probes']['cache-unprivileged'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        passed = set(re.findall(r'^--- PASS: (\w+) \(', out.decode(), re.MULTILINE))
        report['required_cache_tests'] = sorted(required_tests)
        report['cache_tests_passed'] = rc == 0 and bool(required_tests) and required_tests <= passed and out.decode().rstrip().endswith('PASS')
        print('cache-unprivileged: exit ' + str(rc), flush=True)


def qualification_passed(report):
    source_unchanged = all(VM.digest(ROOT / name) == expected for name, expected in report['source_sha256'].items())
    report['qualified_source_unchanged'] = source_unchanged
    return (report['cache_tests_passed'] and source_unchanged and not report['working_tree_dirty']
            and report['bootstrap_key_rejected'] and report['observation_snapshot_unchanged']
            and report['vm_teardown'] and report['baseline_unchanged'])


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
        result = json.loads(REPORT.read_text())
        passed = qualification_passed(result)
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
        if not passed:
            raise SystemExit('Native cache qualification gates failed; private diagnostic receipt retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native cache qualification failed; no raw credentials printed.')
