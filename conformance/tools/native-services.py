#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent service fixtures, private-jail failures and public composition."""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE, CONSOLE = ROOT.parent / 'arxwall-core', ROOT.parent / 'arxwall-console'
READ = None
REPORT = ROOT / '.tools/native-services-report.json'
FAILURE = ROOT / '.tools/native-services-failure.json'
KIND = 'independent-native-service-command-failure-composition-not-full-m1-acceptance'
PROBE_KIND = 'independent-service-command-failure-composition-not-full-m1-acceptance'
CHECKS = ['services-missing-denied-api-cli',
          'services-native-counts-renamed-cross-uid-stopped-zombie-and-absence',
          'services-auth-method-body-and-literal-selector-rejection',
          'services-cli-one-original-response',
          'services-stale-timeout-retains-facts-and-pinned-generation',
          'services-stale-malformed-retains-facts-and-pinned-generation',
          'services-stale-denied-retains-facts-and-pinned-generation',
          'services-stale-stdout-limit-retains-facts-and-pinned-generation',
          'services-stale-stderr-limit-retains-facts-and-pinned-generation',
          'services-stale-failed-exit-retains-facts-and-pinned-generation',
          'services-stale-truncated-retains-facts-and-pinned-generation',
          'services-stale-record-limit-retains-facts-and-pinned-generation',
          'services-stale-line-limit-retains-facts-and-pinned-generation',
          'services-recovery-keeps-prior-generations',
          'services-retained-window-expiration-without-fallback',
          'services-restart-expires-selection',
          'services-owned-core-and-listener-shutdown']
FLAGS = ('independent_checks_passed', 'independent_components_passed',
         'independent_pf_checks_passed', 'independent_service_checks_passed',
         'service_fixture_prepared_before_baseline', 'service_fixture_restored',
         'service_failure_fixture_preflight',
         'observation_snapshot_unchanged', 'bootstrap_key_rejected',
         'vm_teardown', 'baseline_unchanged', 'source_inputs_unchanged', 'counter_oracle_refusals')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NAMES = ('dhcpd', 'dhcpleased', 'iked', 'nsd', 'ntpd', 'rad', 'relayd',
         'slaacd', 'sshd', 'syslogd', 'unbound', 'unwind')


PREFLIGHT_MODES = ('malformed', 'stdout-limit', 'stderr-limit', 'failed-exit',
                   'truncated', 'record-limit', 'line-limit')


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate receipt field')
        out[key] = value
    return out


def valid_fixture_emission(mode, rc, out, err):
    # Exact controlled bytes are never accepted as native service facts.
    if mode == 'failed-exit':
        return (rc == 71 and not err and 0 < len(out) <= 4194304 and out.endswith(b'\n') and
                all(line.lstrip()[:1] in (b'D', b'I', b'R', b'S', b'T', b'Z') for line in out.splitlines()))
    expected = {
        'malformed': (b'S relayd\n? relayd\n', b''),
        'stdout-limit': (b'x' * 4198400, b''),
        'stderr-limit': (b'', b'x' * 4198400),
        'truncated': (b'S relayd\nS relayd', b''),
        'record-limit': (b'S relayd\n' * 16385, b''),
        'line-limit': (b'S ' + b'x' * 4095 + b'\n', b''),
    }
    return mode in expected and rc == 0 and (out, err) == expected[mode]


def fixture_preflight(vm, config):
    # No raw inventories or multi-MiB streams enter the report or public logs.
    try:
        for mode in PREFLIGHT_MODES:
            vm.required(config, 'cat > /arxwall-service-jail/fixture-mode', (mode + '\n').encode())
            rc, out, err = vm.remote(config, '/usr/sbin/chroot /arxwall-service-jail /bin/ps -A -o state=,ucomm=', timeout=30)
            if not valid_fixture_emission(mode, rc, out, err):
                raise ValueError('fixed service failure emission preflight failed')
        for args in ('', '--help', '-A -o arbitrary='):
            rc, out, err = vm.remote(config, '/usr/sbin/chroot /arxwall-service-jail /bin/ps ' + args, timeout=30)
            if rc != 71 or out or err:
                raise ValueError('fixed service fixture authority refusal failed')
        return True
    finally:
        vm.required(config, 'cat > /arxwall-service-jail/fixture-mode', b'native\n')


def valid_counts(rows):
    if not isinstance(rows, list) or len(rows) != 12:
        return False
    total = 0
    for name, row in zip(NAMES, rows, strict=True):
        if not isinstance(row, dict) or set(row) != {'name', 'observed_processes', 'stopped_processes', 'zombie_processes'} or row['name'] != name:
            return False
        n, t, z = (row[key] for key in ('observed_processes', 'stopped_processes', 'zombie_processes'))
        if any(type(x) is not int or x < 0 or x > 16384 for x in (n, t, z)) or t + z > n:
            return False
        if name == 'relayd' and (n, t, z) != (4, 1, 1) or name == 'unbound' and (n, t, z) != (0, 0, 0):
            return False
        total += n
    return total <= 16384


def valid_probe(exit_code, output):
    if exit_code != 0 or len(output) > 8192:
        return False
    try:
        v = json.loads(output, object_pairs_hook=unique_object)
        return (isinstance(v, dict) and type(v.get('version')) is int and v['version'] == 1 and
                v.get('kind') == PROBE_KIND and
                v.get('profile') == 'openbsd-7.9-amd64' and v.get('passed') == CHECKS and
                valid_counts(v.get('service_counts')))
    except (ValueError, TypeError):
        return False


def qualified(report):
    probe = report.get('probes', {}).get('independent-service-composition', {})
    return (report.get('kind') == KIND and all(report.get(key) is True for key in FLAGS) and
            valid_probe(probe.get('exit'), probe.get('stdout', '').encode()) and
            report.get('service_failure_fixture_cases') == list(PREFLIGHT_MODES))


def candidate_inputs():
    selected = READ.candidate_inputs()
    files = tuple(str(p.relative_to(CORE)) for p in
                  sorted((CORE / 'tools/native-spike').rglob('*')) if p.is_file())
    selected['core'] |= READ.inputs(CORE, (), files + ('tools/native-spike.py',
        'tools/native-vm.json', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json'))
    return selected


def experiment_type():
    class ServiceExperiment(READ.ReadExperiment):
        def source_hashes(self):
            if candidate_inputs() != self.selected:
                raise ValueError('candidate source changed after selection')
            return self.selected['core']

        def prepare(self, config, report):
            super().prepare(config, report)
            vm = READ.STARTUP.VM
            for name in ('fixture.c', 'ps-fixture.c'):
                path = ROOT / 'tools/native-services' / name
                vm.required(config, 'cat > /home/arxwall-conformance/' + name, path.read_bytes())
                if vm.required(config, 'sha256 -q /home/arxwall-conformance/' + name).decode().strip() != READ.digest(path):
                    raise ValueError('fixture source integrity failure')
            path = ROOT / '.tools/build/arxwall-service-check-openbsd-amd64'
            vm.required(config, 'cat > /home/arxwall-conformance/arxwall-service-check', path.read_bytes(), timeout=180)
            expected = READ.digest(path)
            if vm.required(config, 'sha256 -q /home/arxwall-conformance/arxwall-service-check').decode().strip() != expected:
                raise ValueError('service checker executable integrity failure')
            report['conformance_binary_sha256']['arxwall-service-check'] = expected
            vm.required(config, '''set -eu
cd /home/arxwall-conformance
cc -Wall -Wextra -Werror -O2 -o service-fixture fixture.c
cc -Wall -Wextra -Werror -O2 -static -o ps-fixture ps-fixture.c
cp service-fixture relayd
cp service-fixture arxnonmatch
chmod 555 arxwall-service-check service-fixture relayd arxnonmatch ps-fixture
test ! -e /arxwall-service-jail
install -d -m 755 /arxwall-service-jail /arxwall-service-jail/bin /arxwall-service-jail/sbin /arxwall-service-jail/dev /arxwall-service-jail/usr/bin /arxwall-service-jail/usr/lib /arxwall-service-jail/usr/libexec
install -d -o 32767 -g 32767 -m 700 /arxwall-service-jail/state
cp /home/arxwall-startup/arxwall-core /arxwall-service-jail/core
cp /bin/ps /arxwall-service-jail/bin/ps.real
cp ps-fixture /arxwall-service-jail/bin/ps
cp /sbin/sysctl /sbin/ifconfig /arxwall-service-jail/sbin/
cp /usr/bin/netstat /arxwall-service-jail/usr/bin/
cp /usr/libexec/ld.so /arxwall-service-jail/usr/libexec/
cp /usr/lib/*.so.* /arxwall-service-jail/usr/lib/
chmod 555 /arxwall-service-jail/core /arxwall-service-jail/bin/* /arxwall-service-jail/sbin/* /arxwall-service-jail/usr/bin/*
printf 'native\n' > /arxwall-service-jail/fixture-mode
chmod 644 /arxwall-service-jail/fixture-mode
./service-fixture prepare
''', timeout=120)
            report['service_failure_fixture_preflight'] = fixture_preflight(vm, config)
            report['service_failure_fixture_cases'] = list(PREFLIGHT_MODES)
            report['service_fixture_prepared_before_baseline'] = True
            paths = ['/home/arxwall-conformance/' + name for name in
                     ('service-fixture', 'ps-fixture', 'relayd', 'arxnonmatch')]
            paths += ['/arxwall-service-jail/' + name for name in ('core', 'bin/ps.real', 'bin/ps')]
            paths += ['/bin/ps', '/usr/include/sys/sysctl.h', '/usr/include/sys/proc.h']
            hashes = vm.required(config, 'sha256 -q ' + ' '.join(paths)).decode().splitlines()
            if len(hashes) != len(paths) or any(not re.fullmatch('[a-f0-9]{64}', h) for h in hashes):
                raise ValueError('native service fingerprint failure')
            report['service_native_sha256'] = dict(zip(paths, hashes, strict=True))
            report['kind'] = KIND
            vm.SNAPSHOTS = dict(vm.SNAPSHOTS, services='/bin/ps -A -o ucomm= | /usr/bin/sort -u')
            if candidate_inputs() != self.selected:
                raise ValueError('candidate source changed during preparation')

        def probe(self, config, report):
            super().probe(config, report)
            vm = READ.STARTUP.VM
            invocation = '/home/arxwall-conformance/arxwall-service-check --disposable --core /home/arxwall-startup/arxwall-core --control /home/arxwall-startup/arxwallctl'
            rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c '" + invocation + "'", timeout=60)
            refused = rc == 1 and not out and err.strip() == b'explicit root disposable service candidates required'
            report['probes']['service-controller-unprivileged-refusal'] = {'exit': rc, 'refused': refused}
            rc, out, err = vm.remote(config, 'ulimit -c 0; /home/arxwall-conformance/service-fixture run', timeout=420)
            passed = valid_probe(rc, out)
            report['probes']['independent-service-composition'] = {'exit': rc, 'passed': passed, 'stdout': out.decode(), 'stderr': err.decode()}
            report['independent_service_checks_passed'] = refused and passed
            print('Independent service composition: ' + str(passed), flush=True)
            # Owned jail images, mode and state must be restored; /bin/ps was
            # never replaced. Also verify the host executable fingerprint.
            paths = list(report['service_native_sha256'])
            hashes = vm.required(config, 'sha256 -q ' + ' '.join(paths)).decode().splitlines()
            restored = dict(zip(paths, hashes, strict=True)) == report['service_native_sha256']
            rc, out, err = vm.remote(config, "test ! -e /arxwall-service-jail/state/management.token && test \"$(cat /arxwall-service-jail/fixture-mode)\" = native && test \"$(stat -f %Lp /arxwall-service-jail/bin/ps)\" = 555")
            report['service_fixture_restored'] = restored and rc == 0
    return ServiceExperiment


if __name__ == '__main__':
    os.umask(0o077)
    try:
        REPORT.unlink(missing_ok=True)
        FAILURE.unlink(missing_ok=True)
        READ = load('independent_read', ROOT / 'tools/native-read.py')
        READ.STARTUP = load('startup_fixture', CORE / 'tools/native-startup.py')
        revisions = {}
        for name, root in (('core', CORE), ('console', CONSOLE), ('conformance', ROOT)):
            if subprocess.check_output(['git', 'status', '--porcelain'], cwd=root):
                raise ValueError('commit all candidates before qualification')
            revisions[name] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        selected = candidate_inputs()
        env = READ.STARTUP.VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        for root, name in ((ROOT, 'arxwall-check'), (ROOT, 'arxwall-pf-check'),
                           (ROOT, 'arxwall-service-check'), (CONSOLE, 'arxwall-console')):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o',
                '.tools/build/' + name + '-openbsd-amd64', './cmd/' + name], cwd=root, env=env, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o',
            '.tools/build/readcheck-openbsd.test', './internal/readcheck'], cwd=ROOT, env=env, check=True, timeout=180)
        experiment = experiment_type()(READ.STARTUP.BINDING.fetch_go(), selected, revisions)
        READ.STARTUP.VM.run(None, experiment, REPORT, FAILURE)
        result = json.loads(REPORT.read_text())
        result['source_inputs_unchanged'] = (candidate_inputs() == selected and
            result.get('source_sha256') == selected['core'] and result.get('candidate_inputs') == selected and
            result.get('candidate_revisions') == revisions)
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
        if not qualified(result):
            raise SystemExit('Independent service qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Independent service qualification failed; no raw credentials or inventories printed.')
