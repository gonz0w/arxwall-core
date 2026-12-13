#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify browser/API consumer components in Core's pinned disposable guest."""
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT.parent
VM = None  # Loaded only for manual native qualification, not repository CI.
REPORT = ROOT / '.tools/native-console-report.json'
FAILURE = ROOT / '.tools/native-console-failure.json'
PACKAGES = ('backend', 'privatefile', 'console', 'command')
PROBES = ('core-root-refusal', 'console-root-refusal', 'command-root-refusal',
          'core-credential-and-management', *(package + '-unprivileged' for package in PACKAGES))
SERVICE_SNAPSHOT = '/bin/ps -A -o ucomm='


def qualified(report):
    return (report.get('console_tests_passed') is True and
            report.get('service_snapshot_kind') == 'passive-accounting-name-set' and
            all(report.get('probes', {}).get(name, {}).get('exit') == 0 and report.get('probes', {}).get(name, {}).get('required_checks_passed') is True for name in PROBES) and
            all(report.get(name) is True for name in ('observation_snapshot_unchanged',
                'bootstrap_key_rejected', 'vm_teardown', 'baseline_unchanged')))


def process_names(data):
    # Canonicalize on the host: a guest sort pipeline races its own appearance.
    if not data or len(data) > 4 << 20 or not data.endswith(b'\n'):
        raise ValueError('incomplete process-name snapshot')
    rows = data.decode('ascii').splitlines()
    if len(rows) > 16384 or any(not row.strip() or len(row) > 4096 or
                              any(ord(c) < 32 or ord(c) > 126 for c in row) for row in rows):
        raise ValueError('invalid process-name snapshot')
    return ('\n'.join(sorted(set(rows))) + '\n').encode()


def wait_for_boot_build(config):
    # The stock guest can still be building its next kernel after SSH is up.
    # Wait only during preparation. Never filter names or retry either snapshot.
    previous = None
    for attempt in range(1, 25):
        if attempt > 1:
            time.sleep(5)
        names = process_names(VM.required(config, SERVICE_SNAPSHOT, timeout=15))
        if names == previous and {b'make', b'ctfconv'}.isdisjoint(names.splitlines()):
            return attempt
        previous = names
    raise ValueError('guest boot build did not settle')


def configure_snapshots():
    VM.SNAPSHOTS = dict(VM.SNAPSHOTS, services=SERVICE_SNAPSHOT)
    original = VM.snapshot

    def snapshot(config):
        values = original(config)
        return values | {'services': process_names(values['services'])}

    VM.snapshot = snapshot


def source_hashes():
    files = [ROOT / 'go.mod', Path(__file__), ROOT / 'testdata/management-v1-examples.json',
             ROOT / 'testdata/provenance.json', ROOT / 'docs/ui/theme-provenance.json',
             ROOT / 'testdata/history-v1-examples.json', ROOT / 'testdata/history-provenance.json',
             ROOT / 'testdata/pf-v1-examples.json', ROOT / 'testdata/pf-provenance.json',
             ROOT / 'testdata/pf-rules-v1-examples.json', ROOT / 'testdata/pf-rules-provenance.json', ROOT / 'testdata/services-v1-examples.json', ROOT / 'testdata/services-provenance.json', ROOT / 'testdata/service-checks-v1-examples.json', ROOT / 'testdata/service-checks-provenance.json']
    for directory in ('internal/backend', 'internal/privatefile', 'internal/console', 'internal/command', 'cmd/arxwall-console'):
        path = ROOT / directory
        if any(parent.is_symlink() for parent in (path, *path.parents)):
            raise ValueError('symlinked Console input directory')
        files += sorted(path.rglob('*.go'))
    files += [ROOT / 'internal/console/assets/console.css', ROOT / 'internal/console/templates/console.html',
              ROOT / 'internal/console/assets/console.js', ROOT / 'internal/console/assets/htmx.min.js',
              ROOT / 'internal/console/assets/traffic.js', ROOT / 'internal/console/assets/uPlot.iife.min.js',
              ROOT / 'internal/console/assets/uPlot.min.css', ROOT / 'third_party/uplot.json',
              ROOT / 'third_party/uplot-LICENSE.txt', ROOT / 'third_party/htmx.json', ROOT / 'third_party/htmx-LICENSE.txt']
    if any(path.is_symlink() or not path.is_file() or any(parent.is_symlink() for parent in path.parents) for path in files):
        raise ValueError('invalid Console input file')
    return {str(path.relative_to(ROOT)): VM.digest(path) for path in files}


def core_hashes():
    files = [CORE / 'go.mod', CORE / 'docs/contracts/management-v1-examples.json', CORE / 'docs/contracts/history-v1-examples.json',
             CORE / 'docs/contracts/pf-rules-v1-examples.json', CORE / 'docs/contracts/services-v1-examples.json', CORE / 'docs/contracts/service-checks-v1-examples.json']
    for directory in ('internal/management', 'internal/observation', 'internal/inventory',
                      'internal/pfhelper', 'internal/pfruleworker', 'internal/ntpdstatus', 'internal/platform/openbsd'):
        parent = CORE / directory
        if any(path.is_symlink() for path in (parent, *parent.parents)):
            raise ValueError('symlinked Core input directory')
        files += sorted(parent.glob('*.go'))
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid Core input file')
    return {str(path.relative_to(CORE)): VM.digest(path) for path in files}


def required_checks(name):
    if name.endswith('root-refusal'):
        return {'TestRootCommandRefusal' if name == 'command-root-refusal' else 'TestRootServerRefusal'}
    package = name.split('-')[0]
    directory = CORE / 'internal/management' if package == 'core' else ROOT / 'internal' / package
    expected = set()
    for path in directory.glob('*_test.go'):
        expected.update(re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.M))
    # These opt-in servers wait for a human or browser driver. Keep their
    # automated session, asset and rendering tests mandatory in the guest.
    if package == 'console':
        expected -= {'TestTrafficBrowserPreview', 'TestReloadBrowserPreview',
                     'TestRuleBrowserPreview', 'TestServiceBrowserPreview',
                     'TestServiceCheckBrowserPreview', 'TestTrafficQualification',
                     'TestAuthenticatedTrafficBrowser'}
    return expected - {'TestRootServerRefusal', 'TestRootCommandRefusal'}


class ConsoleExperiment:
    def __init__(self, console_inputs=None, core_inputs=None):
        self.console_inputs = console_inputs
        self.core_inputs = core_inputs

    def source_hashes(self):
        # Core's credential fix is qualified in the same guest, separately from
        # Console's synthetic API vectors. No native inventory claim is added.
        current = core_hashes()
        if self.core_inputs is not None and current != self.core_inputs:
            raise ValueError('Core inputs changed after build selection')
        return current

    def prepare(self, config, report):
        original = VM.remote

        def preparation_remote(config, script, data=None, timeout=30):
            # TCG can delay a fresh SSH handshake while staging large binaries.
            # This allowance is fixture preparation only, with no retry.
            return VM.command(['ssh', '-oConnectTimeout=15', '-F', str(config), 'spike', script], timeout, data)

        report['console_preparation_ssh_connect_seconds'] = 15
        VM.remote = preparation_remote
        try:
            self._prepare(config, report)
        finally:
            VM.remote = original

    def _prepare(self, config, report):
        if VM.SNAPSHOTS['services'] != SERVICE_SNAPSHOT:
            raise ValueError('passive service preservation snapshot required')
        report['service_snapshot_kind'] = 'passive-accounting-name-set'
        report['kind'] = 'native-console-browser-and-contract-components-not-m1-acceptance'
        report['console_revision'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        report['console_source_sha256'] = source_hashes()
        if self.console_inputs is not None and report['console_source_sha256'] != self.console_inputs:
            raise ValueError('Console inputs changed after build selection')
        report['console_binary_sha256'] = {}
        VM.required(config, 'install -d -m 755 /home/arxwall-console /home/arxwall-console/testdata /home/arxwall-console/internal/backend /home/arxwall-console/internal/console /home/arxwall-console/core/internal/management /home/arxwall-console/core/docs/contracts')
        binaries = [ROOT / '.tools/build' / (package + '-openbsd.test') for package in PACKAGES]
        binaries += [ROOT / '.tools/build/arxwall-console-openbsd-amd64', CORE / '.tools/build/management-test-openbsd-amd64']
        for binary in binaries:
            if binary.is_symlink() or not binary.is_file():
                raise ValueError('invalid qualified binary')
            name = 'core-management.test' if binary.parent.parent.parent == CORE else binary.name
            target = '/home/arxwall-console/' + name
            expected = VM.digest(binary)
            VM.required(config, 'cat > ' + target, binary.read_bytes(), timeout=180)
            if VM.required(config, 'sha256 -q ' + target).decode().strip() != expected:
                raise ValueError('guest Console binary integrity failure')
            VM.required(config, 'chmod 555 ' + target)
            report['console_binary_sha256'][name] = expected
            print('Staged native binary: ' + name, flush=True)
        for target, source in (
            ('testdata/management-v1-examples.json', ROOT / 'testdata/management-v1-examples.json'),
            ('testdata/history-v1-examples.json', ROOT / 'testdata/history-v1-examples.json'),
            ('testdata/pf-v1-examples.json', ROOT / 'testdata/pf-v1-examples.json'),
            ('testdata/pf-rules-v1-examples.json', ROOT / 'testdata/pf-rules-v1-examples.json'),
            ('testdata/services-v1-examples.json', ROOT / 'testdata/services-v1-examples.json'),
            ('testdata/service-checks-v1-examples.json', ROOT / 'testdata/service-checks-v1-examples.json'),
            ('core/docs/contracts/service-checks-v1-examples.json', CORE / 'docs/contracts/service-checks-v1-examples.json'),
            ('core/docs/contracts/services-v1-examples.json', CORE / 'docs/contracts/services-v1-examples.json'),
            ('core/docs/contracts/pf-rules-v1-examples.json', CORE / 'docs/contracts/pf-rules-v1-examples.json'),
            ('core/docs/contracts/history-v1-examples.json', CORE / 'docs/contracts/history-v1-examples.json'),
            ('core/docs/contracts/management-v1-examples.json', CORE / 'docs/contracts/management-v1-examples.json')):
            destination = '/home/arxwall-console/' + target
            VM.required(config, 'cat > ' + destination, source.read_bytes())
            VM.required(config, 'chmod 644 ' + destination)
            if VM.required(config, 'sha256 -q ' + destination).decode().strip() != VM.digest(source):
                raise ValueError('guest wire example integrity failure')
        report['boot_census_samples'] = wait_for_boot_build(config)
        report['kernel_sha256'] = VM.required(config, 'sha256 -q /bsd').decode().strip()
        info = subprocess.check_output(['sh', 'tools/go.sh', 'version', '-m', '.tools/build/arxwall-console-openbsd-amd64'], cwd=ROOT, text=True)
        report['console_build_info'] = info.splitlines()

    def probe(self, config, report):
        scripts = [
            ('core-root-refusal', '/home/arxwall-console/core-management.test -test.v -test.run=^TestRootServerRefusal$'),
            ('console-root-refusal', '/home/arxwall-console/console-openbsd.test -test.v -test.run=^TestRootServerRefusal$'),
            ('command-root-refusal', '/home/arxwall-console/command-openbsd.test -test.v -test.run=^TestRootCommandRefusal$'),
            ('core-credential-and-management', "cd /home/arxwall-console/core/internal/management; su -m nobody -c '/home/arxwall-console/core-management.test -test.v -test.timeout=90s'")]
        for package in PACKAGES:
            prefix = 'cd /home/arxwall-console/internal/' + package + '; ' if package in ('backend', 'console') else ''
            scripts.append((package + '-unprivileged', prefix + "su -m nobody -c 'ARXWALL_CONSOLE_BINARY=/home/arxwall-console/arxwall-console-openbsd-amd64 /home/arxwall-console/" + package + "-openbsd.test -test.v -test.timeout=90s'"))
        passed = True
        for name, script in scripts:
            rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=120)
            report['probes'][name] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
            expected = required_checks(name)
            actual = set(re.findall(r'^--- PASS: ((?:Test|Fuzz)\w+) ', out.decode(), re.M))
            report['probes'][name]['required_checks'] = sorted(expected)
            report['probes'][name]['required_checks_passed'] = bool(expected) and expected <= actual and '\nPASS\n' in '\n' + out.decode()
            passed = passed and rc == 0 and report['probes'][name]['required_checks_passed']
            print(name + ': exit ' + str(rc), flush=True)
        report['console_tests_passed'] = passed


if __name__ == '__main__':
    os.umask(0o077)
    try:
        # The three repositories are siblings for manual native qualification.
        spec = importlib.util.spec_from_file_location('native_vm', CORE / 'tools/native-spike.py')
        VM = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(VM)
        configure_snapshots()
        for repository in (ROOT, CORE):
            result = subprocess.run(['git', 'status', '--porcelain'], cwd=repository, capture_output=True, check=True)
            if result.stdout:
                raise ValueError('commit both candidates before qualification')
        console_inputs, core_inputs = source_hashes(), core_hashes()
        environment = VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        for package in PACKAGES:
            subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o',
                            '.tools/build/' + package + '-openbsd.test', './internal/' + package],
                           cwd=ROOT, env=environment, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o',
                        '.tools/build/arxwall-console-openbsd-amd64', './cmd/arxwall-console'], cwd=ROOT, env=environment, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o',
                        '.tools/build/management-test-openbsd-amd64', './internal/management'], cwd=CORE, env=environment, check=True, timeout=180)
        VM.run(None, ConsoleExperiment(console_inputs, core_inputs), REPORT, FAILURE)
        if not qualified(json.loads(REPORT.read_text())) or source_hashes() != console_inputs or core_hashes() != core_inputs:
            raise SystemExit('Native Console tests failed; private receipt retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native Console qualification failed; no raw credentials printed.')
