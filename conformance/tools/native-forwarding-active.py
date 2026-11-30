#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Active fixed-worker listener death, intact reconciliation and dual-stack traffic."""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('active_forwarding_rules', ROOT / 'tools/native-forwarding-rules.py')
RULES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RULES)
CORE_DRIVER, FORWARDING = RULES.CORE_DRIVER, RULES.FORWARDING
KIND = 'native-active-fixed-worker-listener-sigkill-forwarding-not-normal-ioctl-or-full-m1'
SCOPE = ['active-fixed-stalled-worker-listener-sigkill-natural-cleanup-intact-archive-recovery']
ARCHIVE = '/home/arxwall-listener-state/dispatch-fault-1.state'
TARGET = '/home/arxwall-startup/jail/worker'
ACTIVE_BUILD = '''set -eu
cd /home/arxwall-startup/src
export PATH=/home/arxwall-startup/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-startup GOCACHE=/home/arxwall-startup/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
install -d -m 755 /home/arxwall-supervision
install -m 555 /home/arxwall-startup/jail/worker /home/arxwall-supervision/worker.original
go build -trimpath -buildvcs=false -ldflags="-X main.fixtureMode=1 -linkmode external -extldflags '-static'" -o /home/arxwall-supervision/fixture-1 ./tools/native-supervised-fixture
chmod 555 /home/arxwall-supervision/fixture-1
'''
CHECKS = dict(RULES.CHECKS)
CHECKS['killed'] = ['actual-active-supervisor-leaf-readonly-pf-closed-output',
                    'owned-listener-sigkill-same-reparented-live-workers',
                    'natural-supervisor-cleanup-no-controller-worker-signals',
                    'same-inode-marked-journal-no-survivors', 'retained-socket-no-listener',
                    'same-core-native-api-cli', 'stale-rule-facts-times-selection-retained']
CHECKS['recovered'] = ['retained-endpoint-restart-refused', 'marked-journal-restart-refused-without-socket',
                       'idle-owned-core-pause-intact-failed-inode-archive', 'original-worker-restored-new-empty-state',
                       'same-listener-entry-worker-native-rules-recovered', 'same-core-context-credential', 'stale-selection-unchanged']
CHECKS['stopped'] = list(CHECKS['stopped']) + ['intact-failed-archive-and-original-worker-preserved']
EVENTS = list(RULES.EVENTS)


def component_tests():
    return sorted({v for p in (ROOT / 'internal/readcheck').glob('*_test.go') for v in re.findall(r'^func ((?:Test|Fuzz)\w+)\(', p.read_text(), re.M)})


def valid_components(value):
    try:
        required = value['required_tests']
        actual = set(re.findall(r'^--- PASS: ((?:Test|Fuzz)\w+) ', value['stdout'], re.M))
        return (value['passed'] is True and type(value['exit']) is int and value['exit'] == 0 and
                value['stderr'] == '' and value['stdout'].rstrip().endswith('PASS') and
                isinstance(required, list) and bool(required) and required == component_tests() and
                all(isinstance(v, str) and re.fullmatch(r'(?:Test|Fuzz)\w+', v) for v in required) and
                set(required) <= actual)
    except (KeyError, TypeError, AttributeError):
        return False


def qualified(report):
    try:
        return (RULES.qualification(report, 8, KIND, SCOPE, CHECKS, EVENTS) and
                report['active_worker_static_amd64_elf'] is True and
                isinstance(report['active_worker_sha256'], str) and
                re.fullmatch(r'[0-9a-f]{64}', report['active_worker_sha256']) is not None and
                any('CGO_ENABLED=1' in v for v in report['active_worker_build_info']) and
                report['active_worker_build_recipe_sha256'] == hashlib.sha256(ACTIVE_BUILD.encode()).hexdigest() and
                report['active_dispatch_archive_preserved'] is True and report['active_worker_original_restored'] is True and
                report['active_final_hashes'] == {ARCHIVE: hashlib.sha256(b'!').hexdigest(), TARGET: report['rules_worker_sha256']} and
                report['active_controller_refusals'] == [{'exit':v, 'refused':True} for v in (1,1,2,2)] and
                all(type(v['exit']) is int and v['refused'] is True for v in report['active_controller_refusals']) and
                isinstance(report['independent_component_binary_sha256'], str) and re.fullmatch(r'[0-9a-f]{64}', report['independent_component_binary_sha256']) is not None and
                valid_components(report['independent_components']))
    except (KeyError, TypeError, ValueError):
        return False


class ActiveProfile(RULES.RulesProfile):
    checker = '/home/arxwall-startup/forwarding-active-check'
    package = 'arxwall-forwarding-active-check'
    target = 'active fixed-worker dispatch'
    checks = CHECKS

    def selected_inputs(self, base):
        selected = super().selected_inputs(base)
        for name, root, paths in (
                ('core', CORE_DRIVER.CORE, [CORE_DRIVER.CORE / 'tools/native-supervised-fixture/main.go']),
                ('conformance', ROOT, [ROOT / 'tools/native-forwarding-active.py', ROOT / 'tools/tests/test_native_forwarding_active.py',
                  ROOT / 'testdata/management-v1-examples.json', *sorted((ROOT / 'cmd/arxwall-forwarding-active-check').glob('*.go'))])):
            rows = {v['path']: v['sha256'] for v in selected[name]}
            for path in paths:
                if path.is_symlink() or not path.is_file() or any(p.is_symlink() for p in path.parents):
                    raise ValueError('unsafe active forwarding source')
                rows[str(path.relative_to(root))] = FORWARDING.digest(path)
            selected[name] = [{'path': p, 'sha256': h} for p, h in sorted(rows.items())]
        return selected

    def initialize(self, report):
        super().initialize(report)
        report.update(schema=8, kind=KIND, product_failure_scope=list(SCOPE),
                      active_dispatch_archive_preserved=False, active_worker_original_restored=False)

    def prepare(self, vm, gateway, report):
        super().prepare(vm, gateway, report)
        self.vm, self.gateway = vm, gateway
        args = ' --core /home/arxwall-startup/arxwall-core-rules --control /home/arxwall-startup/arxwallctl'
        refusals = []
        for invocation, expected, diagnostic in (
                ("su -m nobody -c '" + self.checker + ' --disposable' + args + "'", 1, b'explicit root disposable rule forwarding candidates required'),
                (self.checker + args, 1, b'explicit root disposable rule forwarding candidates required'),
                (self.checker + ' --unexpected', 2, b'invalid conformance arguments'),
                (self.checker + ' --disposable extra', 2, b'invalid conformance arguments')):
            rc, out, err = vm.remote(gateway, 'ulimit -c 0; ' + invocation, timeout=30)
            refusals.append({'exit':rc, 'refused':rc==expected and not out and err.strip()==diagnostic})
        report['active_controller_refusals'] = refusals
        if any(not v['refused'] for v in refusals):
            raise ValueError('active forwarding controller authority/argument refusal failed')
        path = CORE_DRIVER.CORE / 'tools/native-supervised-fixture/main.go'
        target = '/home/arxwall-startup/src/tools/native-supervised-fixture/main.go'
        vm.required(gateway, 'install -d -m 755 /home/arxwall-startup/src/tools/native-supervised-fixture; cat > ' + target, path.read_bytes())
        if vm.required(gateway, 'sha256 -q ' + target).decode().strip() != FORWARDING.digest(path):
            raise ValueError('staged active worker source changed')
        print('Building the fixed stalled worker with the actual supervisor; original native worker preserved.', flush=True)
        vm.required(gateway, ACTIVE_BUILD, timeout=300)
        report['active_worker_build_recipe_sha256'] = hashlib.sha256(ACTIVE_BUILD.encode()).hexdigest()
        fixture = '/home/arxwall-supervision/fixture-1'
        report['active_worker_sha256'] = vm.required(gateway, 'sha256 -q ' + fixture).decode().strip()
        if vm.required(gateway, 'sha256 -q /home/arxwall-supervision/worker.original').decode().strip() != report['rules_worker_sha256']:
            raise ValueError('original worker preservation failed')
        report['active_worker_build_info'] = vm.required(gateway, '/home/arxwall-startup/go/bin/go version -m ' + fixture).decode().splitlines()
        report['active_worker_static_amd64_elf'] = RULES.RULE_NATIVE.TRANSPORT.SUPERVISION.STARTUP.GO_WORKER.static_amd64_elf(vm.required(gateway, 'cat ' + fixture, timeout=60))
        if not report['active_worker_static_amd64_elf']:
            raise ValueError('active worker static image refused')
        env = vm.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        binary = ROOT / '.tools/build/active-forwarding-readcheck.test'
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o', str(binary), './internal/readcheck'], cwd=ROOT, env=env, check=True, timeout=180)
        vm.required(gateway, 'install -d -m 755 /home/arxwall-active-check/src/internal/readcheck /home/arxwall-active-check/src/testdata; cat > /home/arxwall-active-check/readcheck.test', binary.read_bytes(), timeout=180)
        vm.required(gateway, 'chmod 555 /home/arxwall-active-check/readcheck.test')
        vector = ROOT / 'testdata/management-v1-examples.json'
        destination = '/home/arxwall-active-check/src/testdata/management-v1-examples.json'
        vm.required(gateway, 'cat > ' + destination, vector.read_bytes())
        vm.required(gateway, 'chmod 644 ' + destination)
        if (vm.required(gateway, 'sha256 -q ' + destination).decode().strip() != FORWARDING.digest(vector) or
                vm.required(gateway, 'sha256 -q /home/arxwall-active-check/readcheck.test').decode().strip() != FORWARDING.digest(binary)):
            raise ValueError('independent component staging changed')
        report['independent_component_binary_sha256'] = FORWARDING.digest(binary)
        required = component_tests()
        rc, out, err = vm.remote(gateway, "ulimit -c 0; su -m nobody -c 'cd /home/arxwall-active-check/src/internal/readcheck; exec /home/arxwall-active-check/readcheck.test -test.v -test.timeout=90s'", timeout=120)
        component = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode(), 'required_tests': required, 'passed': rc == 0}
        report['independent_components'] = component
        if not valid_components(component):
            raise ValueError('mandatory independent native component failed')
        print('Every mandatory independent native Test/Fuzz seed group passed.', flush=True)

    def window(self, vm, configs, streams, report):
        report[self.event_key] += ['streams-ready', 'baseline']
        if any(v.done() for v in streams.values()):
            raise ValueError('established streams ended before active fault')
        self.send('kill', 'killed', report)
        print('Owned listener killed during witnessed active dispatch; same live survivors, natural cleanup and intact interlock passed.', flush=True)
        for family in (4, 6):
            if any(v.done() for v in streams.values()):
                raise ValueError('established stream ended before active-dispatch outage flow')
            report['traffic'][f'rules-outage-burst{family}'] = FORWARDING.peer(vm, configs['source'], f'burst{family}', 32, 32)
            if any(v.done() for v in streams.values()):
                raise ValueError('active-dispatch outage did not overlap both streams')
            report[self.event_key].append(f'outage-burst{family}')
        self.send('restart', 'recovered', report)
        if any(v.done() for v in streams.values()):
            raise ValueError('active-dispatch recovery did not overlap both streams')
        print('Marked startup refused without socket; intact original marker archived and actual worker/native rules recovered.', flush=True)

    def finish(self, report):
        super().finish(report)
        values = self.vm.required(self.gateway, 'sha256 -q ' + ARCHIVE + ' ' + TARGET).decode().splitlines()
        report['active_final_hashes'] = dict(zip((ARCHIVE, TARGET), values, strict=True))
        report['active_dispatch_archive_preserved'] = report['active_final_hashes'][ARCHIVE] == hashlib.sha256(b'!').hexdigest()
        report['active_worker_original_restored'] = report['active_final_hashes'][TARGET] == report['rules_worker_sha256']
        if not report['active_dispatch_archive_preserved'] or not report['active_worker_original_restored']:
            raise ValueError('final failed archive/original worker changed')

    def qualified(self, report):
        return qualified(report)


if __name__ == '__main__':
    os.umask(0o077)
    FORWARDING.REPORT = ROOT / '.tools/native-forwarding-active-report.json'
    FORWARDING.FAILURE = ROOT / '.tools/native-forwarding-active-failure.json'
    CORE_DRIVER.STARTUP = CORE_DRIVER.load('active_forwarding_startup', CORE_DRIVER.CORE / 'tools/native-startup.py')
    RULES.RULE_NATIVE = CORE_DRIVER.load('active_forwarding_static_images', CORE_DRIVER.CORE / 'tools/native-rule-listener.py')
    try:
        FORWARDING.run(ActiveProfile())
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        raise SystemExit('Native active fixed-worker forwarding qualification failed; private receipt retained.')
