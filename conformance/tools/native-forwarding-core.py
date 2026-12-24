#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Actual Core failure/recovery on the independently contrasted peer fixture."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FORWARDING = load('core_forwarding_base', ROOT / 'tools/native-forwarding.py')
STARTUP = None  # Read only when the explicitly requested native profile runs.
CHECKER = '/home/arxwall-startup/forwarding-core-check'
CHECKS = {
    'ready': ['exclusive-bootstrap', 'native-api-cli-facts', 'authentication-denials'],
    'killed': ['owned-core-sigkill-reaped', 'listener-released', 'api-cli-unavailable'],
    'recovered': ['same-listener-credential', 'native-api-cli-facts', 'api-cli-generation-expired'],
    'stopped': ['owned-core-clean-exit', 'listener-released', 'private-state-removed'],
}
KIND = 'native-core-sigkill-forwarding-not-full-management-failure-acceptance'


def control_result(output, stage, checks=CHECKS):
    if len(output) > 1024 or stage not in checks:
        raise ValueError('invalid Core control receipt size/stage')
    v = json.loads(output, object_pairs_hook=FORWARDING.strict_pairs)
    if (not isinstance(v, dict) or set(v) != {'version', 'stage', 'checks'} or
            type(v['version']) is not int or v['version'] != 1 or
            v['stage'] != stage or v['checks'] != checks[stage]):
        raise ValueError('missing or invalid Core control assertions')
    return v


def qualified(report):
    try:
        if (type(report['schema']) is not int or report['schema'] != 3 or report['kind'] != KIND or
                report['product_failure_tests_executed'] is not True or
                report['product_failure_scope'] != ['core-sigkill-explicit-restart'] or
                report['core_controller_stopped'] is not True):
            return False
        receipts = report['core_control']
        if len(receipts) != 4:
            return False
        for value, stage in zip(receipts, CHECKS, strict=True):
            control_result(json.dumps(value).encode(), stage)
        events = ['ready', 'streams-ready', 'baseline', 'killed', 'outage-burst4', 'outage-burst6',
                  'recovered', 'recovery-bursts', 'streams-complete', 'stopped']
        if report['core_event_order'] != events:
            return False
        base = dict(report, schema=2,
                    kind='native-forwarding-main-ruleset-version-not-management-failure-acceptance',
                    product_failure_tests_executed=False)
        base['traffic'] = dict(report['traffic'])
        for family in (4, 6):
            value = base['traffic'].pop(f'core-outage-burst{family}')
            FORWARDING.peer_result(0, json.dumps(value).encode(), f'burst{family}', 32, 32)
        if not FORWARDING.qualified(base):
            return False
        return common_preservation_qualified(report)
    except (KeyError, TypeError, ValueError):
        return False


def common_preservation_qualified(report):
    try:
        # Do not let a success flag hide omitted or failed preservation rows.
        if not isinstance(report['snapshots'], dict) or set(report['snapshots']) != set(FORWARDING.ROLES):
            return False
        fields = set(FORWARDING.SNAPSHOT_FIELDS) - {'pf-status'} | {'pf-checksum'}
        for rows in report['snapshots'].values():
            if not isinstance(rows, dict) or set(rows) != fields:
                return False
            for field, row in rows.items():
                if (not isinstance(row, dict) or set(row) != {'before_sha256', 'after_sha256', 'unchanged'} or
                        row['unchanged'] is not True or any(not isinstance(row[k], str) or
                        not re.fullmatch(r'[0-9a-f]{64}', row[k]) for k in ('before_sha256', 'after_sha256')) or
                        field != 'routes' and row['before_sha256'] != row['after_sha256']):
                    return False
        build = report['core_native_build']
        if (build['native_go_version'] != 'go version go1.27.2 openbsd/amd64' or
                not any('CGO_ENABLED=1' in line for line in build['core_build_info'])):
            return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


class CoreProfile:
    stream_prefix = 'stream'
    server_mode = 'serve'
    control_key = 'core_control'
    event_key = 'core_event_order'
    stopped_key = 'core_controller_stopped'
    hash_key = 'core_controller_sha256'
    checker = CHECKER
    package = 'arxwall-forwarding-core-check'
    target = 'Core'
    checks = CHECKS

    def roots(self):
        return (('core', CORE), ('conformance', ROOT))

    def __init__(self):
        self.process = None
        self.out = self.err = None
        self.offset = 0

    def selected_inputs(self, base):
        result = {key: {row['path']: row['sha256'] for row in rows} for key, rows in base.items()}
        result['core'].update(STARTUP.StartupExperiment(None).source_hashes())
        for root, name, files in (
                (CORE, 'core', [CORE / 'tools/go-artifacts.json']),
                (ROOT, 'conformance', [ROOT / 'tools/native-forwarding-core.py',
                 ROOT / 'tools/tests/test_native_forwarding_core.py',
                 ROOT / 'tools/tests/test_forwarding_baseline.py', ROOT / 'go.mod', ROOT / '.go-version',
                 ROOT / 'tools/go.sh', ROOT / 'tools/go-artifacts.json',
                 *sorted((ROOT / 'cmd/arxwall-forwarding-core-check').glob('*.go')),
                 *sorted((ROOT / 'internal/readcheck').rglob('*.go')),
                 *sorted((ROOT / 'internal/readcheck/fixtures').glob('*.json'))])):
            for path in files:
                if path.is_symlink() or not path.is_file() or any(p.is_symlink() for p in path.parents):
                    raise ValueError('unsafe Core forwarding candidate source')
                result[name][str(path.relative_to(root))] = FORWARDING.digest(path)
        return {name: [{'path': path, 'sha256': value} for path, value in sorted(rows.items())]
                for name, rows in result.items()}

    def initialize(self, report):
        report.update(schema=3, kind=KIND, product_failure_tests_executed=False,
                      product_failure_scope=['core-sigkill-explicit-restart'],
                      core_control=[], core_event_order=[], core_controller_stopped=False)

    def prepare(self, vm, gateway, report):
        print('Building actual CGo Core and CLI with pinned guest Go; no product services enabled.', flush=True)
        build = {}
        report['core_native_build'] = build
        STARTUP.StartupExperiment(STARTUP.BINDING.fetch_go()).prepare(gateway, build)
        report['core_native_build'] = build
        binary = ROOT / ('.tools/build/' + self.package + '-openbsd-amd64')
        script = ('cd ' + shlex.quote(str(ROOT)) +
                  ' && exec env GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build'
                  ' -trimpath -buildvcs=false -o .tools/build/' + self.package + '-openbsd-amd64' +
                  ' ./cmd/' + self.package)
        if vm.command(['sh', '-c', script], timeout=180)[0] != 0:
            raise ValueError('selected-source ' + self.target + ' controller build failed')
        vm.required(gateway, 'cat > ' + self.checker, binary.read_bytes())
        if vm.required(gateway, 'sha256 -q ' + self.checker).decode().strip() != FORWARDING.digest(binary):
            raise ValueError('staged ' + self.target + ' controller binary changed')
        report[self.hash_key] = FORWARDING.digest(binary)
        vm.required(gateway, 'chmod 555 ' + self.checker)

    def receive(self, stage, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if os.fstat(self.out.fileno()).st_size + os.fstat(self.err.fileno()).st_size > 4096:
                raise ValueError('oversized ' + self.target + ' controller output')
            head = os.pread(self.out.fileno(), 1025, self.offset)
            end = head.find(b'\n')
            if end != -1:
                receipt = control_result(head[:end], stage, self.checks)
                self.offset += end + 1
                return receipt
            if len(head) > 1024 or self.process.poll() is not None:
                raise ValueError(self.target + ' controller ended before required acknowledgment')
            time.sleep(0.05)
        raise ValueError(self.target + ' controller acknowledgment timeout')

    def start(self, vm, gateway, report):
        self.out, self.err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        command = ['ssh', '-F', str(gateway), 'spike',
                   "ulimit -c 0; su -m nobody -c '" + self.checker +
                   " --disposable --core /home/arxwall-startup/arxwall-core --control /home/arxwall-startup/arxwallctl'"]
        self.process = subprocess.Popen(command, env=vm.environment(), stdin=subprocess.PIPE,
                                        stdout=self.out, stderr=self.err, start_new_session=True)
        report[self.control_key].append(self.receive('ready', 120))
        report[self.event_key].append('ready')
        print('Actual unprivileged Core: authenticated native API/CLI facts and auth denials passed.', flush=True)

    def send(self, command, stage, report):
        self.process.stdin.write((command + '\n').encode())
        self.process.stdin.flush()
        report[self.control_key].append(self.receive(stage))
        report[self.event_key].append(stage)
        if stage == 'killed':
            report['product_failure_tests_executed'] = True

    def window(self, vm, configs, streams, report):
        report[self.event_key] += ['streams-ready', 'baseline']
        self.send('kill', 'killed', report)
        print('Actual Core SIGKILL reaped; listener released and API/CLI unavailable.', flush=True)
        for family in (4, 6):
            if any(f.done() for f in streams.values()):
                raise ValueError('established stream ended before Core outage flow')
            report['traffic'][f'core-outage-burst{family}'] = FORWARDING.peer(
                vm, configs['source'], f'burst{family}', 32, 32)
            if any(f.done() for f in streams.values()):
                raise ValueError('Core outage fresh flows did not overlap both streams')
            report[self.event_key].append(f'outage-burst{family}')
        self.send('restart', 'recovered', report)
        if any(f.done() for f in streams.values()):
            raise ValueError('Core recovery did not overlap both established streams')
        print('Core restarted on same listener/credential; native facts recovered and old selection expired.', flush=True)

    def finish(self, report):
        report[self.event_key] += ['recovery-bursts', 'streams-complete']
        self.send('stop', 'stopped', report)
        self.process.stdin.close()
        self.process.wait(timeout=15)
        if (self.process.returncode != 0 or os.fstat(self.err.fileno()).st_size != 0 or
                os.fstat(self.out.fileno()).st_size != self.offset):
            raise ValueError(self.target + ' controller final exit/diagnostic/suffix failed')
        report[self.stopped_key] = True

    def close(self, vm):
        if self.process is not None:
            vm.stop(self.process)
        for file in (self.out, self.err):
            if file is not None:
                file.close()

    def qualified(self, report):
        return qualified(report)


if __name__ == '__main__':
    os.umask(0o077)
    FORWARDING.REPORT = ROOT / '.tools/native-forwarding-core-report.json'
    FORWARDING.FAILURE = ROOT / '.tools/native-forwarding-core-failure.json'
    STARTUP = load('core_forwarding_startup', CORE / 'tools/native-startup.py')
    try:
        FORWARDING.run(CoreProfile())
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        raise SystemExit('Native Core forwarding failure qualification failed; private receipt retained.')
