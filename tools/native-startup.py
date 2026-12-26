#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build and qualify explicit foreground startup only in the disposable guest."""
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_bindings', ROOT / 'tools/native-bindings.py')
BINDING = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BINDING)
VM = BINDING.VM
REPORT = ROOT / '.tools/native-startup-report.json'
FAILURE = ROOT / '.tools/native-startup-failure.json'
EXAMPLES = Path('docs/contracts/management-v1-examples.json')
RULE_EXAMPLES = Path('docs/contracts/pf-rules-v1-examples.json')
HISTORY_EXAMPLES = Path('docs/contracts/history-v1-examples.json')
SERVICE_EXAMPLES = Path('docs/contracts/services-v1-examples.json')
CHECK_EXAMPLES = Path('docs/contracts/service-checks-v1-examples.json')
# Runtime inputs for the management tests executed inside the guest.
MANAGEMENT_VECTORS = (Path('docs/milestones/M1/service-health/service-readiness-v1.json'),
                      Path('internal/policycompiler/testdata/initial-baseline.bin'),
                      Path('native/guardian/tests/testdata/pending-candidate.bin'),
                      Path('tools/installed-gateway/policy.json'))
CLI_CHECKS = {
    'offline-draft-edit-review-refusal', 'offline-exposure-and-listener-conflict',
    'offline-access-order-default-and-refusal',
    'explicit-bootstrap-and-observation', 'independent-http-authentication',
    'generation-bound-paging-interface-oracle', 'wire-totals-pf-gap-and-refresh',
    'signal-shutdown-and-restart-expiry', 'history-native-counter-oracle-and-delta',
    'history-cli-and-pinned-cached-reads', 'history-restart-expiry',
    'services-cache-api-cli-and-fixture', 'services-restart-expiry',
}
DIRECTORIES = ('cmd/arxwall-core', 'cmd/arxwallctl', 'internal/commands',
               'internal/management', 'internal/observation', 'internal/inventory', 'internal/policy',
               'internal/gateway', 'internal/policycompiler', 'internal/adminverifier',
               'internal/pfhelper', 'internal/pfruleworker', 'internal/ntpdstatus', 'internal/platform/openbsd',
               'tools/native-startup')


def source_files():
    files = [ROOT / 'go.mod', ROOT / EXAMPLES, ROOT / HISTORY_EXAMPLES, ROOT / RULE_EXAMPLES, ROOT / SERVICE_EXAMPLES, ROOT / CHECK_EXAMPLES]
    files.extend(ROOT / path for path in MANAGEMENT_VECTORS)
    for directory in (*DIRECTORIES, EXAMPLES.parent, *(path.parent for path in MANAGEMENT_VECTORS)):
        relative = Path(directory)
        if any((ROOT / parent).is_symlink() for parent in (relative, *relative.parents)):
            raise ValueError('symlinked startup source directory')
    for directory in DIRECTORIES:
        files += [p for p in sorted((ROOT / directory).glob('*.go'))
                  if directory not in ('internal/policy', 'cmd/arxwallctl', 'internal/gateway',
                                    'internal/policycompiler', 'internal/adminverifier') or not p.name.endswith('_test.go')]
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid startup source input')
    return files


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


class StartupExperiment:
    def __init__(self, archive):
        self.archive = archive

    def source_hashes(self):
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in
                source_files() + [Path(__file__), ROOT / 'tools/native-bindings.py']}

    def archive_source(self):
        return source_archive()

    def prepare(self, config, report):
        VM.required(config, 'install -d -m 755 /home/arxwall-startup /home/arxwall-startup/src; install -d -m 700 /home/arxwall-startup/cache')
        VM.required(config, 'cat > /home/arxwall-startup/go.tar.gz', self.archive.read_bytes(), timeout=180)
        expected = BINDING.GO['artifacts']['openbsd_amd64']['sha256']
        actual = VM.required(config, 'sha256 -q /home/arxwall-startup/go.tar.gz').decode().strip()
        if actual != expected:
            raise ValueError('guest Go archive integrity failure')
        VM.required(config, 'tar -xzf /home/arxwall-startup/go.tar.gz -C /home/arxwall-startup', timeout=180)
        VM.required(config, 'tar -xf - -C /home/arxwall-startup/src', self.archive_source(), timeout=60)
        # The host umask is private; the reviewed source/examples must be readable
        # by nobody for native test vectors, while generated credentials stay 0700/0600.
        VM.required(config, 'find /home/arxwall-startup/src -type d -exec chmod 755 {} +; find /home/arxwall-startup/src -type f -exec chmod 644 {} +')
        report['go_archive_sha256'] = actual
        report['native_go_version'] = VM.required(config, '/home/arxwall-startup/go/bin/go version').decode().strip()
        if report['native_go_version'] != 'go version ' + BINDING.GO['version'] + ' openbsd/amd64':
            raise ValueError('unexpected guest Go toolchain')
        report['compiler_version'] = VM.required(config, 'cc --version').decode().splitlines()
        report['kind'] = 'native-development-startup-cli-composition-not-m1-acceptance'
        build = '''set -eu
cd /home/arxwall-startup/src
export PATH=/home/arxwall-startup/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-startup GOCACHE=/home/arxwall-startup/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go build -trimpath -buildvcs=false -o /home/arxwall-startup/arxwall-core ./cmd/arxwall-core
go build -trimpath -buildvcs=false -o /home/arxwall-startup/arxwallctl ./cmd/arxwallctl
go build -trimpath -buildvcs=false -o /home/arxwall-startup/probe ./tools/native-startup
go test -c -trimpath -buildvcs=false -o /home/arxwall-startup/commands.test ./internal/commands
go test -c -trimpath -buildvcs=false -o /home/arxwall-startup/management.test ./internal/management
chmod 555 /home/arxwall-startup/arxwall-core /home/arxwall-startup/arxwallctl /home/arxwall-startup/probe /home/arxwall-startup/commands.test /home/arxwall-startup/management.test
'''
        print('Compiling native CGo Core, CLI, lifecycle probe and test suites.', flush=True)
        VM.required(config, build, timeout=1800)
        files = ['/home/arxwall-startup/' + name for name in
                 ('arxwall-core', 'arxwallctl', 'probe', 'commands.test', 'management.test')]
        files += ['/bsd', '/usr/include/sys/wait.h']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid native startup input hashes')
        report['startup_native_sha256'] = dict(zip(files, hashes, strict=True))
        report['core_build_info'] = VM.required(config, '/home/arxwall-startup/go/bin/go version -m /home/arxwall-startup/arxwall-core').decode().splitlines()

    def composition_script(self):
        return "su -m nobody -c '/home/arxwall-startup/probe -native -core /home/arxwall-startup/arxwall-core -control /home/arxwall-startup/arxwallctl'"

    def probe(self, config, report):
        passed = True
        scripts = [
            ('startup-root-refusal', '/home/arxwall-startup/commands.test -test.v -test.run=^TestRootStartupRefused$ -test.timeout=30s'),
            ('startup-commands-unprivileged', "su -m nobody -c '/home/arxwall-startup/commands.test -test.v -test.timeout=90s'"),
            ('startup-management-unprivileged', "cd /home/arxwall-startup/src/internal/management; su -m nobody -c '/home/arxwall-startup/management.test -test.v -test.timeout=90s'"),
            ('startup-cli-native-composition', self.composition_script())]
        for name, script in scripts:
            rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=360)
            required = set()
            if name == 'startup-root-refusal':
                required = {'TestRootStartupRefused'}
            elif name in ('startup-commands-unprivileged', 'startup-management-unprivileged'):
                directory = 'internal/commands' if name == 'startup-commands-unprivileged' else 'internal/management'
                for path in sorted((ROOT / directory).glob('*_test.go')):
                    required.update(re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.MULTILINE))
                required -= {'TestRootStartupRefused', 'TestRootServerRefusal'}
            actual = set(re.findall(r'^--- PASS: (\w+) \(', out.decode(), re.MULTILINE))
            ok = rc == 0
            if name == 'startup-cli-native-composition':
                ok = ok and set(out.decode().splitlines()) == {'PASS ' + check for check in CLI_CHECKS}
            else:
                ok = ok and bool(required) and required <= actual and out.decode().rstrip().endswith('PASS')
            report['probes'][name] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode(), 'passed': ok, 'required_tests': sorted(required)}
            passed = passed and ok
            print(name + ': exit ' + str(rc), flush=True)
        report['startup_tests_passed'] = passed


def qualified(report):
    source_unchanged = all(VM.digest(ROOT / path) == expected for path, expected in report['source_sha256'].items())
    report['qualified_source_unchanged'] = source_unchanged
    return (source_unchanged and not report['working_tree_dirty'] and report['startup_tests_passed']
            and all(report.get(key) is True for key in ('bootstrap_key_rejected',
                    'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged')))


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the startup candidate before qualification')
        VM.run(None, StartupExperiment(BINDING.fetch_go()), REPORT, FAILURE)
        result = json.loads(REPORT.read_text())
        passed = qualified(result)
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
        if not passed:
            raise SystemExit('Native startup tests failed; private diagnostic receipt retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native startup qualification failed; no raw credentials printed.')
