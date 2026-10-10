# SPDX-License-Identifier: BSD-3-Clause
"""Worker architecture receipts must include real bounded failure outcomes."""
import importlib.util
import json
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('worker', Path(__file__).resolve().parents[1] / 'native-worker.py')
WORKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKER)
FIXTURE = importlib.util.spec_from_file_location('rule_tests', Path(__file__).with_name('test_native_rules.py'))
RULE_TESTS = importlib.util.module_from_spec(FIXTURE)
FIXTURE.loader.exec_module(RULE_TESTS)


class NativeWorkerTests(unittest.TestCase):
    def receipt(self):
        report = RULE_TESTS.NativeRulesTests().receipt()
        report['probes']['worker-boundary'] = {'exit': 0, 'stdout': json.dumps(dict.fromkeys(WORKER.ASSERTIONS, True))}
        return report

    def test_each_worker_outcome_is_required(self):
        report = self.receipt()
        self.assertTrue(WORKER.qualified(report))
        for key in WORKER.ASSERTIONS:
            for bad in (False, 1, None):
                changed = dict.fromkeys(WORKER.ASSERTIONS, True) | {key: bad}
                report['probes']['worker-boundary']['stdout'] = json.dumps(changed)
                self.assertFalse(WORKER.qualified(report))
        for bad in ('null', '[]', '{}', 'not-json'):
            report['probes']['worker-boundary']['stdout'] = bad
            self.assertFalse(WORKER.qualified(report))

    def test_prior_security_and_source_isolation_are_required(self):
        report = self.receipt()
        for key in report.keys() - {'probes'}:
            self.assertFalse(WORKER.qualified(report | {key: False}))
        report['probes']['worker-boundary']['exit'] = 71
        self.assertFalse(WORKER.qualified(report))
        report = self.receipt()
        report['probes']['helper-tests']['exit'] = 1
        self.assertFalse(WORKER.qualified(report))
