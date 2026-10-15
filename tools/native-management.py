#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify the backend API boundary with synthetic observations in the isolated VM."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_spike', ROOT / 'tools/native-spike.py')
VM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VM)
REPORT = ROOT / '.tools/native-management-report.json'
FAILURE = ROOT / '.tools/native-management-failure.json'
BINARY = ROOT / '.tools/build/management-test-openbsd-amd64'
EXAMPLES = ROOT / 'docs/contracts/management-v1-examples.json'
ALL_EXAMPLES = ('management-v1-examples.json', 'history-v1-examples.json', 'pf-rules-v1-examples.json', 'services-v1-examples.json', 'service-checks-v1-examples.json')


class ManagementExperiment:
    def source_hashes(self):
        files = [ROOT / 'go.mod', Path(__file__)]
        if any(path.is_symlink() for path in (ROOT / 'docs', EXAMPLES.parent, EXAMPLES)):
            raise ValueError('symlinked public example input')
        files.extend(EXAMPLES.parent / name for name in ALL_EXAMPLES)
        for directory in ('internal/management', 'internal/observation', 'internal/inventory', 'internal/pfhelper', 'internal/pfruleworker', 'internal/ntpdstatus', 'internal/platform/openbsd'):
            path = ROOT / directory
            if path.is_symlink() or (ROOT / 'internal').is_symlink():
                raise ValueError('symlinked management source directory')
            files += sorted(path.glob('*.go'))
        if any(path.is_symlink() or not path.is_file() for path in files):
            raise ValueError('invalid management source input')
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in files}

    def prepare(self, config, report):
        if BINARY.is_symlink() or not BINARY.is_file():
            raise ValueError('invalid management test binary')
        report['kind'] = 'native-management-boundary-synthetic-source-not-m1-acceptance'
        report['management_binary_sha256'] = VM.digest(BINARY)
        rc, info, _ = VM.command(['sh', str(ROOT / 'tools/go.sh'), 'version', '-m', str(BINARY)])
        if rc:
            raise ValueError('management build receipt unavailable')
        report['management_build_info'] = info.decode().splitlines()
        VM.required(config, 'install -d -m 755 /home/arxwall-management')
        VM.required(config, 'cat > /home/arxwall-management/management.test', BINARY.read_bytes(), timeout=180)
        actual = VM.required(config, 'sha256 -q /home/arxwall-management/management.test').decode().strip()
        if actual != report['management_binary_sha256']:
            raise ValueError('guest management binary integrity failure')
        VM.required(config, 'chmod 555 /home/arxwall-management/management.test')
        VM.required(config, 'install -d -m 755 /home/arxwall-management/internal/management /home/arxwall-management/docs/contracts')
        for name in ALL_EXAMPLES:
            path = EXAMPLES.parent / name
            destination = '/home/arxwall-management/docs/contracts/' + name
            VM.required(config, 'cat > ' + destination, path.read_bytes())
            VM.required(config, 'chmod 644 ' + destination)
            if VM.required(config, 'sha256 -q ' + destination).decode().strip() != VM.digest(path):
                raise ValueError('guest contract example integrity failure')
        report['kernel_sha256'] = VM.required(config, 'sha256 -q /bsd').decode().strip()

    def probe(self, config, report):
        passed = True
        scripts = [
            ('management-root-refusal', '/home/arxwall-management/management.test -test.v -test.run=^TestRootServerRefusal$ -test.timeout=30s'),
            ('management-unprivileged', "cd /home/arxwall-management/internal/management; su -m nobody -c '/home/arxwall-management/management.test -test.v -test.timeout=30s'")]
        for name, script in scripts:
            rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=60)
            report['probes'][name] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
            passed = passed and rc == 0
            print(name + ': exit ' + str(rc), flush=True)
        report['management_tests_passed'] = passed


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the management candidate before qualification')
        if any(path.is_symlink() for path in (ROOT / '.tools', BINARY.parent, BINARY)):
            raise ValueError('symlinked management build destination')
        ManagementExperiment().source_hashes()
        build_env = VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false',
                        '-o', str(BINARY), './internal/management'], cwd=ROOT, env=build_env,
                       check=True, timeout=180)
        VM.run(None, ManagementExperiment(), REPORT, FAILURE)
        if not json.loads(REPORT.read_text())['management_tests_passed']:
            raise SystemExit('Native management tests failed; private diagnostic receipt retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native management qualification failed; no raw credentials printed.')
