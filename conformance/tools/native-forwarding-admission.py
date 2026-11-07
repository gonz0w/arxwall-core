#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Real held-admission interruption, retained interlock and forwarding recovery."""
import importlib.util
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('admission_forwarding_rules', ROOT / 'tools/native-forwarding-rules.py')
RULES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RULES)
CORE_DRIVER = RULES.CORE_DRIVER
FORWARDING = RULES.FORWARDING
KIND = 'native-interrupted-real-rule-admission-forwarding-not-active-worker-or-full-m1-acceptance'
SCOPE = ['listener-sigkill-held-real-admission-native-eof-explicit-known-marker-reconciliation']
CHECKS = dict(RULES.CHECKS)
CHECKS['killed'] = ['actual-held-admission-before-pf-worker', 'owned-listener-sigkill-with-observed-entry-survivor',
                    'native-admission-eof-no-facts-entry-disappeared', 'marked-journal-no-dispatch-worker-survivors',
                    'retained-socket-no-listener', 'same-core-native-api-cli', 'stale-rule-facts-times-selection-retained']
CHECKS['recovered'] = ['retained-endpoint-restart-refused', 'marked-journal-restart-refused-without-socket',
                       'exclusive-same-inode-known-marker-no-survivors-reconciliation',
                       'same-listener-entry-worker-native-rules-recovered', 'same-core-context-credential', 'stale-selection-unchanged']
EVENTS = list(RULES.EVENTS)


def qualified(report):
    return RULES.qualification(report, 7, KIND, SCOPE, CHECKS, EVENTS)


class AdmissionProfile(RULES.RulesProfile):
    checker = '/home/arxwall-startup/forwarding-admission-check'
    package = 'arxwall-forwarding-admission-check'
    target = 'interrupted real rule admission'
    checks = CHECKS

    def selected_inputs(self, base):
        selected = super().selected_inputs(base)
        paths = [ROOT / 'tools/native-forwarding-admission.py', ROOT / 'tools/tests/test_native_forwarding_admission.py',
                 *sorted((ROOT / 'cmd/arxwall-forwarding-admission-check').glob('*.go'))]
        rows = {v['path']: v['sha256'] for v in selected['conformance']}
        for p in paths:
            if p.is_symlink() or not p.is_file() or any(v.is_symlink() for v in p.parents):
                raise ValueError('unsafe admission forwarding source')
            rows[str(p.relative_to(ROOT))] = FORWARDING.digest(p)
        selected['conformance'] = [{'path': p, 'sha256': h} for p, h in sorted(rows.items())]
        return selected

    def initialize(self, report):
        super().initialize(report)
        report.update(schema=7, kind=KIND, product_failure_scope=list(SCOPE))

    def window(self, vm, configs, streams, report):
        report[self.event_key] += ['streams-ready', 'baseline']
        self.send('kill', 'killed', report)
        print('Owned listener killed during real admission; survivor observed, native EOF/no facts and marked fail-closed state passed.', flush=True)
        for family in (4, 6):
            if any(v.done() for v in streams.values()):
                raise ValueError('established stream ended before marked-admission outage flow')
            report['traffic'][f'rules-outage-burst{family}'] = FORWARDING.peer(vm, configs['source'], f'burst{family}', 32, 32)
            if any(v.done() for v in streams.values()):
                raise ValueError('marked-admission outage did not overlap both streams')
            report[self.event_key].append(f'outage-burst{family}')
        self.send('restart', 'recovered', report)
        if any(v.done() for v in streams.values()):
            raise ValueError('admission reconciliation did not overlap both streams')
        print('Marked startup refused without socket; exclusive same-inode/no-survivor fixture reconciliation recovered actual native rules.', flush=True)

    def qualified(self, report):
        return qualified(report)


if __name__ == '__main__':
    os.umask(0o077)
    FORWARDING.REPORT = ROOT / '.tools/native-forwarding-admission-report.json'
    FORWARDING.FAILURE = ROOT / '.tools/native-forwarding-admission-failure.json'
    CORE_DRIVER.STARTUP = CORE_DRIVER.load('admission_forwarding_startup', CORE_DRIVER.CORE / 'tools/native-startup.py')
    RULES.RULE_NATIVE = CORE_DRIVER.load('admission_forwarding_static_images', CORE_DRIVER.CORE / 'tools/native-rule-listener.py')
    try:
        FORWARDING.run(AdmissionProfile())
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        raise SystemExit('Native interrupted rule-admission forwarding qualification failed; private receipt retained.')
