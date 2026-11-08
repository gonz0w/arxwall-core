#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Idle rule-listener SIGKILL/recovery with independently verified forwarding."""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('rules_forwarding_core_infrastructure', ROOT / 'tools/native-forwarding-core.py')
CORE_DRIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CORE_DRIVER)
FORWARDING = CORE_DRIVER.FORWARDING
RULE_NATIVE = None  # Native static-image validators loaded only for the explicit profile.
CHECKER = '/home/arxwall-startup/forwarding-rules-check'
KIND = 'native-idle-rule-listener-sigkill-forwarding-not-full-management-failure-acceptance'
SCOPE = ['idle-rule-listener-sigkill-empty-marker-explicit-socket-restart']
CHECKS = {
    'ready': ['exclusive-core-bootstrap', 'fixed-pledged-listener-native-worker', 'native-rule-oracle-api-cli', 'authentication-denials'],
    'killed': ['idle-owned-listener-sigkill-reaped', 'empty-marker-no-dispatch-worker-survivors',
               'retained-socket-no-listener', 'same-core-native-api-cli', 'stale-rule-facts-times-selection-retained'],
    'recovered': ['retained-endpoint-restart-refused', 'empty-marker-no-survivors-before-socket-reconciliation',
                  'same-listener-entry-worker-native-rules-recovered', 'same-core-context-credential', 'stale-selection-unchanged'],
    'stopped': ['owned-core-listener-clean-exits', 'empty-marker-no-dispatch-worker-survivors',
                'listeners-released', 'private-socket-core-state-removed'],
}
EVENTS = ['ready', 'streams-ready', 'baseline', 'killed', 'outage-burst4', 'outage-burst6',
          'recovered', 'recovery-bursts', 'streams-complete', 'stopped']


def qualification(report, schema, kind, scope, checks, events):
    try:
        if (type(report['schema']) is not int or report['schema'] != schema or report['kind'] != kind or
                report['product_failure_tests_executed'] is not True or report['product_failure_scope'] != scope or
                report['rules_controller_stopped'] is not True or not isinstance(report['revisions'], dict) or
                set(report['revisions']) != {'core', 'conformance'} or any(not isinstance(v, str) or
                not re.fullmatch(r'[0-9a-f]{40}', v) for v in report['revisions'].values())):
            return False
        for key in ('rules_controller_sha256', 'rules_core_sha256', 'rules_worker_sha256', 'rules_listener_sha256', 'rules_entry_sha256'):
            if not isinstance(report[key], str) or not re.fullmatch(r'[0-9a-f]{64}', report[key]):
                return False
        if (report['rule_static_images_validated'] is not True or
                not any('CGO_ENABLED=1' in line for line in report['rules_core_build_info']) or
                not any('-tags=arxrulefixture' in line for line in report['rules_core_build_info']) or
                not any('CGO_ENABLED=1' in line for line in report['rules_worker_build_info'])):
            return False
        if len(report['rules_control']) != 4 or report['rules_event_order'] != events:
            return False
        for value, stage in zip(report['rules_control'], checks, strict=True):
            CORE_DRIVER.control_result(json.dumps(value).encode(), stage, checks)
        traffic = dict(report['traffic'])
        for family in (4, 6):
            FORWARDING.peer_result(0, json.dumps(traffic.pop(f'rules-outage-burst{family}')).encode(), f'burst{family}', 32, 32)
        return (all(report.get(key) is True for key in FORWARDING.FLAGS) and
                report['profile'] == 'openbsd-7.9-amd64' and set(report['guests']) == set(FORWARDING.ROLES) and
                FORWARDING.valid_pf_versions(report['pf_version_controls'], report['pf_version_window']) and
                FORWARDING.traffic_qualified(traffic, 'long') and CORE_DRIVER.common_preservation_qualified(report))
    except (KeyError, TypeError, ValueError):
        return False


def qualified(report):
    return qualification(report, 6, KIND, SCOPE, CHECKS, EVENTS)


class RulesProfile(CORE_DRIVER.CoreProfile):
    stream_prefix = 'long'
    server_mode = 'serve-long'
    control_key = 'rules_control'
    event_key = 'rules_event_order'
    stopped_key = 'rules_controller_stopped'
    hash_key = 'rules_controller_sha256'
    checker = CHECKER
    package = 'arxwall-forwarding-rules-check'
    target = 'idle rule listener'
    checks = CHECKS

    def selected_inputs(self, base):
        selected = super().selected_inputs(base)
        extra = [*sorted((CORE_DRIVER.CORE / 'native/pfrule').glob('*')),
                 *sorted((CORE_DRIVER.CORE / 'cmd/arxwall-rule-worker').glob('*.go')),
                 *[CORE_DRIVER.CORE / ('tools/' + name) for name in
                   ('native-rule-listener.py', 'native-rule-transport.py', 'native-rule-supervision.py',
                    'native-worker-startup.py', 'native-go-worker.py', 'native-worker.py', 'native-rules.py',
                    'native-helper.py')]]
        for root, name, files in (
                (CORE_DRIVER.CORE, 'core', extra),
                (ROOT, 'conformance', [ROOT / 'tools/native-forwarding-rules.py', ROOT / 'tools/tests/test_native_forwarding_rules.py',
                 *sorted((ROOT / 'cmd/arxwall-forwarding-rules-check').glob('*.go'))])):
            rows = {v['path']: v['sha256'] for v in selected[name]}
            for path in files:
                if path.is_symlink() or not path.is_file() or any(p.is_symlink() for p in path.parents):
                    raise ValueError('unsafe rule forwarding candidate input')
                rows[str(path.relative_to(root))] = FORWARDING.digest(path)
            selected[name] = [{'path': p, 'sha256': h} for p, h in sorted(rows.items())]
        return selected

    def initialize(self, report):
        report.update(schema=6, kind=KIND, product_failure_tests_executed=False,
                      product_failure_scope=list(SCOPE), rules_control=[], rules_event_order=[], rules_controller_stopped=False)

    def prepare(self, vm, gateway, report):
        super().prepare(vm, gateway, report)
        files = [*sorted((CORE_DRIVER.CORE / 'native/pfrule').glob('*')),
                 *sorted((CORE_DRIVER.CORE / 'cmd/arxwall-rule-worker').glob('*.go'))]
        for source in files:
            target = '/home/arxwall-startup/src/' + str(source.relative_to(CORE_DRIVER.CORE))
            vm.required(gateway, 'install -d -m 755 ' + str(Path(target).parent) + '; cat > ' + target, source.read_bytes())
            if vm.required(gateway, 'sha256 -q ' + target).decode().strip() != FORWARDING.digest(source):
                raise ValueError('staged rule source changed')
        build = '''set -eu
cd /home/arxwall-startup/src
export PATH=/home/arxwall-startup/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-startup GOCACHE=/home/arxwall-startup/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
install -d -m 755 /home/arxwall-listener-fixtures /home/arxwall-listener-bin /home/arxwall-startup/jail
install -d -m 700 /home/arxwall-startup/owner /home/arxwall-listener-state
install -d -m 710 /home/arxwall-listener-socket
chown 0:65534 /home/arxwall-listener-socket
: > /home/arxwall-startup/owner/owner.lock
: > /home/arxwall-listener-state/dispatch.state
chmod 600 /home/arxwall-startup/owner/owner.lock /home/arxwall-listener-state/dispatch.state
go build -tags arxrulefixture -trimpath -buildvcs=false -o /home/arxwall-startup/arxwall-core-rules ./cmd/arxwall-core
go build -trimpath -buildvcs=false -ldflags='-linkmode external -extldflags "-static"' -o /home/arxwall-startup/jail/worker ./cmd/arxwall-rule-worker
cc -Wall -Wextra -Werror -O2 -static -DARX_RULE_LISTENER_TEST -o /home/arxwall-listener-fixtures/listener native/pfrule/listener.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -static -o /home/arxwall-listener-fixtures/production-listener native/pfrule/listener.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -static -DARX_RULE_STARTUP_TEST -o /home/arxwall-listener-bin/arxwall-rule-read native/pfrule/transport-launcher.c native/pfrule/admission.c native/pfrule/launch.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -static -o /home/arxwall-listener-fixtures/production-read native/pfrule/transport-launcher.c native/pfrule/admission.c native/pfrule/launch.c native/pfrule/startup.c
chmod 555 /home/arxwall-startup/arxwall-core-rules /home/arxwall-startup/jail/worker /home/arxwall-listener-fixtures/* /home/arxwall-listener-bin/arxwall-rule-read
'''
        print('Building fixed rule Core, static Go/CGo worker, listener/entry and production-path images.', flush=True)
        vm.required(gateway, build, timeout=300)
        entries = [('rules_core_sha256', '/home/arxwall-startup/arxwall-core-rules'),
                   ('rules_worker_sha256', '/home/arxwall-startup/jail/worker'),
                   ('rules_listener_sha256', '/home/arxwall-listener-fixtures/listener'),
                   ('rules_entry_sha256', '/home/arxwall-listener-bin/arxwall-rule-read')]
        native = [path for _, path in entries] + ['/home/arxwall-listener-fixtures/production-listener',
                  '/home/arxwall-listener-fixtures/production-read', '/usr/include/elf.h', '/usr/include/sys/stat.h',
                  '/usr/include/sys/socket.h', '/usr/include/sys/wait.h', '/usr/include/fcntl.h', '/usr/bin/fstat', '/bin/ps']
        hashes = vm.required(gateway, 'sha256 -q ' + ' '.join(native)).decode().splitlines()
        if len(hashes) != len(native) or any(not re.fullmatch(r'[0-9a-f]{64}', h) for h in hashes):
            raise ValueError('invalid rule executable/header hashes')
        report['rule_native_inputs'] = [{'path': p, 'sha256': h} for p, h in zip(native, hashes, strict=True)]
        for key, path in entries:
            report[key] = hashes[native.index(path)]
        for key, path in (('rules_core_build_info', entries[0][1]), ('rules_worker_build_info', entries[1][1])):
            report[key] = vm.required(gateway, '/home/arxwall-startup/go/bin/go version -m ' + path).decode().splitlines()
        images = [entries[2][1], entries[3][1], native[4], native[5]]
        report['rule_static_images_validated'] = all(RULE_NATIVE.static_pie_amd64_elf(
            vm.required(gateway, 'cat ' + p, timeout=60)) for p in images) and \
            RULE_NATIVE.TRANSPORT.SUPERVISION.STARTUP.GO_WORKER.static_amd64_elf(
                vm.required(gateway, 'cat ' + entries[1][1], timeout=60))
        if not report['rule_static_images_validated']:
            raise ValueError('rule static ELF profiles refused')

    def start(self, vm, gateway, report):
        self.out, self.err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        command = ['ssh', '-F', str(gateway), 'spike',
                   'ulimit -c 0; exec ' + self.checker +
                   ' --disposable --core /home/arxwall-startup/arxwall-core-rules --control /home/arxwall-startup/arxwallctl']
        self.process = subprocess.Popen(command, env=vm.environment(), stdin=subprocess.PIPE,
                                        stdout=self.out, stderr=self.err, start_new_session=True)
        report[self.control_key].append(self.receive('ready', 120))
        report[self.event_key].append('ready')
        print('Actual fixed rule listener/worker and same-Core native rule API/CLI bracket passed.', flush=True)

    def send(self, command, stage, report):
        # Native collection acknowledgement includes the same 90-second cache bound.
        self.process.stdin.write((command + '\n').encode())
        self.process.stdin.flush()
        report[self.control_key].append(self.receive(stage, 120 if stage != 'stopped' else 30))
        report[self.event_key].append(stage)
        if stage == 'killed':
            report['product_failure_tests_executed'] = True

    def window(self, vm, configs, streams, report):
        report[self.event_key] += ['streams-ready', 'baseline']
        self.send('kill', 'killed', report)
        print('Idle rule listener SIGKILL reaped; empty marker/no survivors and honest stale rules passed.', flush=True)
        for family in (4, 6):
            if any(f.done() for f in streams.values()):
                raise ValueError('established stream ended before helper outage flow')
            report['traffic'][f'rules-outage-burst{family}'] = FORWARDING.peer(vm, configs['source'], f'burst{family}', 32, 32)
            if any(f.done() for f in streams.values()):
                raise ValueError('helper outage flow did not overlap both streams')
            report[self.event_key].append(f'outage-burst{family}')
        self.send('restart', 'recovered', report)
        if any(f.done() for f in streams.values()):
            raise ValueError('helper recovery did not overlap both streams')
        print('Retained endpoint refused; empty marker/owned socket reconciliation recovered native rules without Core restart.', flush=True)

    def qualified(self, report):
        return qualified(report)


if __name__ == '__main__':
    os.umask(0o077)
    FORWARDING.REPORT = ROOT / '.tools/native-forwarding-rules-report.json'
    FORWARDING.FAILURE = ROOT / '.tools/native-forwarding-rules-failure.json'
    CORE_DRIVER.STARTUP = CORE_DRIVER.load('rules_forwarding_startup', CORE_DRIVER.CORE / 'tools/native-startup.py')
    RULE_NATIVE = CORE_DRIVER.load('rule_forwarding_static_profiles', CORE_DRIVER.CORE / 'tools/native-rule-listener.py')
    try:
        FORWARDING.run(RulesProfile())
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        raise SystemExit('Native rule-listener forwarding qualification failed; private receipt retained.')
