#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify main labelled PF rule reads in the pinned disposable OpenBSD VM."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('helper', ROOT / 'tools/native-helper.py')
HELPER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPER)
VM = HELPER.VM
REPORT = ROOT / '.tools/native-rules-report.json'
FAILURE = ROOT / '.tools/native-rules-failure.json'
BINDING_TESTS = ['TestNativePeerIdentity', 'TestNativeConfinement',
                 'TestPFRulesLifecycleAndPrecision', 'TestPFRulesFailureCleanup',
                 'TestPFRulesBudgets', 'TestPFRulesOwnedDescriptorRefusals',
                 'TestPFZeroValueCannotUseStdin', 'FuzzPFRules']
HELPER_TESTS = ['TestNativePFHelper', 'TestNativePermanentPrivilegeDrop',
                'TestNativeSocketParentRefusals', 'TestNativeClientBoundary',
                'TestCallerDeniedBeforeReadOrExecution', 'TestInvalidRequestsNeverReadPF',
                'TestPassedDescriptorIsClosedAndRejected', 'TestNativeFailureHasNoFabricatedFacts',
                'TestIdleConnectionHasBoundedDeadline', 'TestWatchdogKillsStalledHelper',
                'TestDescriptorCleanupErrorsAreFatalAndStillCloseOtherRights']
RULE_ASSERTIONS = ['RULE-01 independent numbered counters and scope matched',
                   'RULE-02 repeated dropped-unveiled reads and concurrent close passed']


def named_passes(probe, names):
    passed = {line.split()[2] for line in probe.get('stdout', '').splitlines()
              if line.startswith('--- PASS: ') and len(line.split()) >= 3}
    return probe.get('exit') == 0 and all(name in passed for name in names)


def qualified(report):
    probes = report.get('probes', {})
    try:
        readonly = json.loads(probes['readonly-descriptor']['stdout'])
    except (KeyError, TypeError, ValueError):
        return False
    rules = probes.get('labelled-rules', {})
    return (named_passes(probes.get('binding-tests', {}), BINDING_TESTS) and
            named_passes(probes.get('helper-tests', {}), HELPER_TESTS) and
            named_passes(rules, ['TestNativePFRuleCounters']) and
            all(assertion in rules.get('stdout', '') for assertion in RULE_ASSERTIONS) and
            probes['readonly-descriptor'].get('exit') == 0 and
            all(readonly.get(key) is True for key in ('readonly_mutation_denied',
                'counter_clear_denied', 'enabled_unchanged', 'pf_pledge_rule_read_denied')) and
            all(report.get(key) is True for key in ('observation_snapshot_unchanged',
                'bootstrap_key_rejected', 'vm_teardown', 'baseline_unchanged', 'source_inputs_unchanged',
                'fixture_prepared_before_baseline')))


class RulesExperiment(HELPER.HelperExperiment):
    def source_hashes(self):
        result = super().source_hashes()
        # The helper driver's Path(__file__) remains its defining module's path.
        result['tools/native-rules.py'] = VM.digest(Path(__file__))
        return result

    def prepare(self, config, report):
        super().prepare(config, report)
        report['kind'] = 'native-labelled-main-pf-rule-reader-not-m1-acceptance'
        # Fixture changes are exclusively BEFORE VM.run's observation baseline.
        # No egress or host facilities: controlled traffic stays on guest loopback.
        script = '''set -eu
cat > /tmp/arxwall-rules-fixture.conf <<'RULES'
set ruleset-optimization none
pass
pass quick on lo0 inet proto icmp label "echo traffic"
block quick on lo0 inet proto udp to port 65534 label "same label"
block quick on lo0 inet proto tcp to port 65534 label "same label"
anchor "arx-test" {
    pass on lo0 proto icmp label "nested only"
}
RULES
/sbin/pfctl -nf /tmp/arxwall-rules-fixture.conf
/sbin/pfctl -f /tmp/arxwall-rules-fixture.conf
/sbin/ping -n -q -c 3 127.0.0.1 > /dev/null
'''
        VM.required(config, script, timeout=60)
        report['fixture_prepared_before_baseline'] = True

    def probe(self, config, report):
        super().probe(config, report)
        rc, out, err = VM.remote(config,
            'ulimit -c 0; /home/arxwall-helper/helper.test -test.v -test.run=^TestNativePFRuleCounters$ -rule-fixture=true -test.timeout=100s', timeout=120)
        report['probes']['labelled-rules'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        print('Labelled rule reader and independent oracle: exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the rule-reader candidate before qualification')
        experiment = RulesExperiment(HELPER.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = experiment.source_hashes() == selected
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native rule-reader qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native rule-reader qualification failed; no raw credentials printed.')
