#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Aggregate PF helper SIGKILL/recovery with independently verified forwarding."""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('pf_forwarding_core_infrastructure', ROOT / 'tools/native-forwarding-core.py')
CORE_DRIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CORE_DRIVER)
FORWARDING = CORE_DRIVER.FORWARDING
CHECKER = '/home/arxwall-startup/forwarding-pf-check'
KIND = 'native-aggregate-pf-helper-sigkill-forwarding-not-full-management-failure-acceptance'
SCOPE = ['aggregate-pf-helper-sigkill-explicit-socket-reconciliation-restart']
CHECKS = {
    'ready': ['exclusive-core-bootstrap', 'root-bind-dropped-worker', 'native-pf-oracle-api-cli', 'authentication-denials'],
    'killed': ['owned-helper-sigkill-reaped', 'retained-socket-no-listener', 'same-core-native-api-cli',
               'stale-native-error-retains-facts-and-selection'],
    'recovered': ['retained-endpoint-restart-refused', 'owned-dead-socket-reconciled', 'same-helper-native-pf-recovered',
                  'same-core-context-credential', 'stale-selection-unchanged'],
    'stopped': ['owned-core-clean-exit', 'owned-helper-sigterm-reaped', 'listeners-released', 'private-socket-state-removed'],
}
EVENTS = ['ready', 'streams-ready', 'baseline', 'killed', 'outage-burst4', 'outage-burst6',
          'recovered', 'recovery-bursts', 'streams-complete', 'stopped']


def qualified(report):
    try:
        if (type(report['schema']) is not int or report['schema'] != 5 or report['kind'] != KIND or
                report['product_failure_tests_executed'] is not True or report['product_failure_scope'] != SCOPE or
                report['pf_controller_stopped'] is not True or not isinstance(report['revisions'], dict) or
                set(report['revisions']) != {'core', 'conformance'} or any(not isinstance(v, str) or
                not re.fullmatch(r'[0-9a-f]{40}', v) for v in report['revisions'].values())):
            return False
        for key in ('pf_controller_sha256', 'pf_helper_sha256', 'pf_launcher_sha256'):
            if not isinstance(report[key], str) or not re.fullmatch(r'[0-9a-f]{64}', report[key]):
                return False
        if len(report['pf_control']) != 4 or report['pf_event_order'] != EVENTS:
            return False
        for value, stage in zip(report['pf_control'], CHECKS, strict=True):
            CORE_DRIVER.control_result(json.dumps(value).encode(), stage, CHECKS)
        traffic = dict(report['traffic'])
        for family in (4, 6):
            FORWARDING.peer_result(0, json.dumps(traffic.pop(f'pf-outage-burst{family}')).encode(), f'burst{family}', 32, 32)
        return (all(report.get(key) is True for key in FORWARDING.FLAGS) and
                report['profile'] == 'openbsd-7.9-amd64' and set(report['guests']) == set(FORWARDING.ROLES) and
                FORWARDING.valid_pf_versions(report['pf_version_controls'], report['pf_version_window']) and
                FORWARDING.traffic_qualified(traffic, 'long') and CORE_DRIVER.common_preservation_qualified(report))
    except (KeyError, TypeError, ValueError):
        return False


class PFProfile(CORE_DRIVER.CoreProfile):
    stream_prefix = 'long'
    server_mode = 'serve-long'
    control_key = 'pf_control'
    event_key = 'pf_event_order'
    stopped_key = 'pf_controller_stopped'
    hash_key = 'pf_controller_sha256'
    checker = CHECKER
    package = 'arxwall-forwarding-pf-check'
    target = 'aggregate PF helper'
    checks = CHECKS

    def selected_inputs(self, base):
        selected = super().selected_inputs(base)
        for root, name, files in (
                (CORE_DRIVER.CORE, 'core', [CORE_DRIVER.CORE / 'tools/native-helper/launcher.c']),
                (ROOT, 'conformance', [ROOT / 'tools/native-forwarding-pf.py', ROOT / 'tools/tests/test_native_forwarding_pf.py',
                 *sorted((ROOT / 'cmd/arxwall-forwarding-pf-check').glob('*.go'))])):
            rows = {v['path']: v['sha256'] for v in selected[name]}
            for path in files:
                if path.is_symlink() or not path.is_file() or any(p.is_symlink() for p in path.parents):
                    raise ValueError('unsafe PF forwarding candidate input')
                rows[str(path.relative_to(root))] = FORWARDING.digest(path)
            selected[name] = [{'path': p, 'sha256': h} for p, h in sorted(rows.items())]
        return selected

    def initialize(self, report):
        report.update(schema=5, kind=KIND, product_failure_tests_executed=False,
                      product_failure_scope=list(SCOPE), pf_control=[], pf_event_order=[], pf_controller_stopped=False)

    def prepare(self, vm, gateway, report):
        super().prepare(vm, gateway, report)
        source = CORE_DRIVER.CORE / 'tools/native-helper/launcher.c'
        vm.required(gateway, 'install -d -m 755 /home/arxwall-helper; cat > /home/arxwall-helper/launcher.c', source.read_bytes())
        if vm.required(gateway, 'sha256 -q /home/arxwall-helper/launcher.c').decode().strip() != FORWARDING.digest(source):
            raise ValueError('staged helper launcher source changed')
        build = '''set -eu
cd /home/arxwall-startup/src
export PATH=/home/arxwall-startup/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-startup GOCACHE=/home/arxwall-startup/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go test -c -trimpath -buildvcs=false -o /home/arxwall-helper/helper.test ./internal/pfhelper
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-helper/launcher /home/arxwall-helper/launcher.c
chmod 555 /home/arxwall-helper/helper.test /home/arxwall-helper/launcher
'''
        print('Building reviewed native aggregate PF helper and fixed pre-runtime launcher.', flush=True)
        vm.required(gateway, build, timeout=300)
        for key, path in (('pf_helper_sha256', '/home/arxwall-helper/helper.test'), ('pf_launcher_sha256', '/home/arxwall-helper/launcher')):
            value = vm.required(gateway, 'sha256 -q ' + path).decode().strip()
            if not re.fullmatch(r'[0-9a-f]{64}', value):
                raise ValueError('invalid helper executable hash')
            report[key] = value

    def start(self, vm, gateway, report):
        self.out, self.err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        command = ['ssh', '-F', str(gateway), 'spike',
                   'ulimit -c 0; exec ' + self.checker +
                   ' --disposable --core /home/arxwall-startup/arxwall-core --control /home/arxwall-startup/arxwallctl'
                   ' --launcher /home/arxwall-helper/launcher']
        self.process = subprocess.Popen(command, env=vm.environment(), stdin=subprocess.PIPE,
                                        stdout=self.out, stderr=self.err, start_new_session=True)
        report[self.control_key].append(self.receive('ready', 120))
        report[self.event_key].append('ready')
        print('Dropped PF worker and unprivileged Core: independent native PF/API/CLI parity passed.', flush=True)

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
        print('Owned PF helper SIGKILL reaped; same Core retains honest stale native-error facts.', flush=True)
        for family in (4, 6):
            if any(f.done() for f in streams.values()):
                raise ValueError('established stream ended before helper outage flow')
            report['traffic'][f'pf-outage-burst{family}'] = FORWARDING.peer(vm, configs['source'], f'burst{family}', 32, 32)
            if any(f.done() for f in streams.values()):
                raise ValueError('helper outage flow did not overlap both streams')
            report[self.event_key].append(f'outage-burst{family}')
        self.send('restart', 'recovered', report)
        if any(f.done() for f in streams.values()):
            raise ValueError('helper recovery did not overlap both streams')
        print('Retained endpoint refused; explicit owned reconciliation/restart recovered PF without Core restart.', flush=True)

    def qualified(self, report):
        return qualified(report)


if __name__ == '__main__':
    os.umask(0o077)
    FORWARDING.REPORT = ROOT / '.tools/native-forwarding-pf-report.json'
    FORWARDING.FAILURE = ROOT / '.tools/native-forwarding-pf-failure.json'
    CORE_DRIVER.STARTUP = CORE_DRIVER.load('pf_forwarding_startup', CORE_DRIVER.CORE / 'tools/native-startup.py')
    try:
        FORWARDING.run(PFProfile())
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        raise SystemExit('Native PF helper forwarding qualification failed; private receipt retained.')
