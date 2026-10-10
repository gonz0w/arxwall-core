# SPDX-License-Identifier: BSD-3-Clause
"""Missing named outcomes and incomplete isolation cannot qualify rule reads."""
import importlib.util
import json
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('rules', Path(__file__).resolve().parents[1] / 'native-rules.py')
RULES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RULES)


class NativeRulesTests(unittest.TestCase):
    def receipt(self):
        report = dict.fromkeys(('observation_snapshot_unchanged', 'bootstrap_key_rejected',
                               'vm_teardown', 'baseline_unchanged', 'source_inputs_unchanged',
                               'fixture_prepared_before_baseline'), True)
        def passed(names):
            return {'exit': 0, 'stdout': '\n'.join('--- PASS: ' + name + ' (0.00s)' for name in names)}
        report['probes'] = {'binding-tests': passed(RULES.BINDING_TESTS),
                            'helper-tests': passed(RULES.HELPER_TESTS),
                            'labelled-rules': passed(['TestNativePFRuleCounters']),
                            'readonly-descriptor': {'exit': 0, 'stdout': json.dumps(dict.fromkeys(
                                ('readonly_mutation_denied', 'counter_clear_denied', 'enabled_unchanged',
                                 'pf_pledge_rule_read_denied'), True))}}
        report['probes']['labelled-rules']['stdout'] += '\n' + '\n'.join(RULES.RULE_ASSERTIONS)
        return report

    def test_each_named_outcome_and_isolation_gate_is_mandatory(self):
        report = self.receipt()
        self.assertTrue(RULES.qualified(report))
        for key in report.keys() - {'probes'}:
            self.assertFalse(RULES.qualified(report | {key: False}))
        for name in ('binding-tests', 'helper-tests', 'labelled-rules', 'readonly-descriptor'):
            changed = report['probes'][name] | {'exit': 1}
            self.assertFalse(RULES.qualified(report | {'probes': report['probes'] | {name: changed}}))
        for key, names in (('binding-tests', RULES.BINDING_TESTS), ('helper-tests', RULES.HELPER_TESTS)):
            for name in names:
                changed = report['probes'][key] | {'stdout': report['probes'][key]['stdout'].replace('--- PASS: ' + name + ' ', '--- SKIP: ' + name + ' ')}
                self.assertFalse(RULES.qualified(report | {'probes': report['probes'] | {key: changed}}))
        for assertion in RULES.RULE_ASSERTIONS:
            changed = report['probes']['labelled-rules'] | {'stdout': report['probes']['labelled-rules']['stdout'].replace(assertion, '')}
            self.assertFalse(RULES.qualified(report | {'probes': report['probes'] | {'labelled-rules': changed}}))

    def test_bare_pass_or_malformed_probe_is_not_evidence(self):
        for report in ({}, {'probes': {'readonly-descriptor': {'stdout': '{}'}}},
                       {'probes': {'readonly-descriptor': {'stdout': 'not-json'}}}):
            self.assertFalse(RULES.qualified(report))
        changed = self.receipt()
        changed['probes']['labelled-rules']['stdout'] = 'PASS\n'
        self.assertFalse(RULES.qualified(changed))
