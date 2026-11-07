#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Actual Console/session failure with independent forwarding and live Core."""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = ROOT / 'tools/native-forwarding-core.py'
import importlib.util
SPEC = importlib.util.spec_from_file_location('console_forwarding_core_infrastructure', SPEC_PATH)
CORE_DRIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CORE_DRIVER)
FORWARDING = CORE_DRIVER.FORWARDING
CONSOLE = ROOT.parent / 'arxwall-console'
CHECKER = '/home/arxwall-startup/forwarding-console-check'
CONSOLE_BIN = '/home/arxwall-startup/arxwall-console'
KIND = 'native-console-sigkill-forwarding-not-full-management-failure-acceptance'
CHECKS = {
    'ready': ['distinct-exclusive-bootstrap', 'native-api-cli-selected-html', 'unauthenticated-console-denied'],
    'killed': ['owned-console-sigkill-reaped', 'listener-browser-unavailable', 'same-core-native-api-cli'],
    'recovered': ['same-console-listener-credential', 'old-session-denied-new-login',
                  'same-core-native-api-cli-selected-html'],
    'stopped': ['owned-console-core-clean-exits', 'listeners-released', 'private-state-removed'],
}
EVENTS = ['ready', 'streams-ready', 'baseline', 'killed', 'outage-burst4', 'outage-burst6',
          'recovered', 'recovery-bursts', 'streams-complete', 'stopped']


def qualified(report):
    try:
        if (type(report['schema']) is not int or report['schema'] != 4 or report['kind'] != KIND or
                report['product_failure_tests_executed'] is not True or
                report['product_failure_scope'] != ['console-sigkill-explicit-restart-session-invalidation'] or
                report['console_controller_stopped'] is not True or not isinstance(report['revisions'], dict) or set(report['revisions']) != {'core', 'console', 'conformance'} or
                any(not isinstance(v, str) or not re.fullmatch(r'[0-9a-f]{40}', v) for v in report['revisions'].values())):
            return False
        for key in ('console_controller_sha256', 'console_binary_sha256'):
            if not isinstance(report[key], str) or not re.fullmatch(r'[0-9a-f]{64}', report[key]):
                return False
        if len(report['console_control']) != 4 or report['console_event_order'] != EVENTS:
            return False
        for value, stage in zip(report['console_control'], CHECKS, strict=True):
            CORE_DRIVER.control_result(json.dumps(value).encode(), stage, CHECKS)
        base = dict(report, schema=2,
                    kind='native-forwarding-main-ruleset-version-not-management-failure-acceptance',
                    product_failure_tests_executed=False)
        base['traffic'] = dict(report['traffic'])
        for family in (4, 6):
            value = base['traffic'].pop(f'console-outage-burst{family}')
            FORWARDING.peer_result(0, json.dumps(value).encode(), f'burst{family}', 32, 32)
        # The extended profile has its own exact counts/deadlines, never a shortened receipt.
        flags = all(report.get(key) is True for key in FORWARDING.FLAGS)
        native = report.get('profile') == 'openbsd-7.9-amd64' and set(report['guests']) == set(FORWARDING.ROLES)
        versions = FORWARDING.valid_pf_versions(report['pf_version_controls'], report['pf_version_window'])
        return (flags and native and versions and FORWARDING.traffic_qualified(base['traffic'], 'long')
                and CORE_DRIVER.common_preservation_qualified(report))
    except (KeyError, TypeError, ValueError):
        return False


class ConsoleProfile(CORE_DRIVER.CoreProfile):
    stream_prefix = 'long'
    server_mode = 'serve-long'
    control_key = 'console_control'
    event_key = 'console_event_order'
    stopped_key = 'console_controller_stopped'
    hash_key = 'console_controller_sha256'
    checker = CHECKER
    package = 'arxwall-forwarding-console-check'
    target = 'Console'
    checks = CHECKS

    def roots(self):
        return (*super().roots(), ('console', CONSOLE))

    def selected_inputs(self, base):
        selected = super().selected_inputs(base)
        extra = [ROOT / 'tools/native-forwarding-console.py', ROOT / 'tools/tests/test_native_forwarding_console.py',
                 *sorted((ROOT / 'cmd/arxwall-forwarding-console-check').glob('*.go'))]
        console = [CONSOLE / name for name in ('go.mod', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json',
                   'third_party/htmx.json', 'third_party/htmx-LICENSE.txt')]
        for directory in ('cmd/arxwall-console', 'internal/backend', 'internal/privatefile', 'internal/console', 'internal/command'):
            console += [p for p in sorted((CONSOLE / directory).rglob('*')) if p.is_file()]
        for root, name, files in ((ROOT, 'conformance', extra), (CONSOLE, 'console', console)):
            rows = {item['path']: item['sha256'] for item in selected.get(name, [])}
            for path in files:
                if path.is_symlink() or not path.is_file() or any(parent.is_symlink() for parent in path.parents):
                    raise ValueError('unsafe Console forwarding candidate input')
                rows[str(path.relative_to(root))] = FORWARDING.digest(path)
            selected[name] = [{'path': path, 'sha256': value} for path, value in sorted(rows.items())]
        return selected

    def initialize(self, report):
        report.update(schema=4, kind=KIND, product_failure_tests_executed=False,
                      product_failure_scope=['console-sigkill-explicit-restart-session-invalidation'],
                      console_control=[], console_event_order=[], console_controller_stopped=False)

    def prepare(self, vm, gateway, report):
        super().prepare(vm, gateway, report)
        binary = CONSOLE / '.tools/build/arxwall-console-openbsd-amd64'
        script = ('cd ' + shlex.quote(str(CONSOLE)) +
                  ' && exec env GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build'
                  ' -trimpath -buildvcs=false -o .tools/build/arxwall-console-openbsd-amd64 ./cmd/arxwall-console')
        if vm.command(['sh', '-c', script], timeout=180)[0] != 0:
            raise ValueError('selected-source Console build failed')
        vm.required(gateway, 'cat > ' + CONSOLE_BIN, binary.read_bytes())
        expected = FORWARDING.digest(binary)
        if vm.required(gateway, 'sha256 -q ' + CONSOLE_BIN).decode().strip() != expected:
            raise ValueError('staged Console executable changed')
        vm.required(gateway, 'chmod 555 ' + CONSOLE_BIN)
        report['console_binary_sha256'] = expected

    def start(self, vm, gateway, report):
        self.out, self.err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        command = ['ssh', '-F', str(gateway), 'spike',
                   "ulimit -c 0; su -m nobody -c '" + self.checker +
                   " --disposable --core /home/arxwall-startup/arxwall-core --control /home/arxwall-startup/arxwallctl" +
                   " --console " + CONSOLE_BIN + "'"]
        self.process = subprocess.Popen(command, env=vm.environment(), stdin=subprocess.PIPE,
                                        stdout=self.out, stderr=self.err, start_new_session=True)
        report[self.control_key].append(self.receive('ready', 120))
        report[self.event_key].append('ready')
        print('Actual Console login and selected native HTML passed; Core API/CLI remain live.', flush=True)

    def window(self, vm, configs, streams, report):
        report[self.event_key] += ['streams-ready', 'baseline']
        self.send('kill', 'killed', report)
        print('Actual Console SIGKILL reaped and browser unavailable; same Core API/CLI passed.', flush=True)
        for family in (4, 6):
            if any(f.done() for f in streams.values()):
                raise ValueError('established stream ended before Console outage flow')
            report['traffic'][f'console-outage-burst{family}'] = FORWARDING.peer(
                vm, configs['source'], f'burst{family}', 32, 32)
            if any(f.done() for f in streams.values()):
                raise ValueError('Console outage fresh flow did not overlap both streams')
            report[self.event_key].append(f'outage-burst{family}')
        self.send('restart', 'recovered', report)
        if any(f.done() for f in streams.values()):
            raise ValueError('Console recovery did not overlap both streams')
        print('Console recovered; old session denied, fresh login/selected HTML passed, same Core remains live.', flush=True)

    def qualified(self, report):
        return qualified(report)


if __name__ == '__main__':
    os.umask(0o077)
    FORWARDING.REPORT = ROOT / '.tools/native-forwarding-console-report.json'
    FORWARDING.FAILURE = ROOT / '.tools/native-forwarding-console-failure.json'
    CORE_DRIVER.STARTUP = CORE_DRIVER.load('console_forwarding_startup', CORE_DRIVER.CORE / 'tools/native-startup.py')
    try:
        FORWARDING.run(ConsoleProfile())
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        raise SystemExit('Native Console forwarding failure qualification failed; private receipt retained.')
