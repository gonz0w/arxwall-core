# SPDX-License-Identifier: BSD-3-Clause
"""Public rule qualification requires every outcome and explicit source closure."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('observations', Path(__file__).resolve().parents[1] / 'native-rule-observations.py')
OBS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OBS)


class NativeRuleObservationsTests(unittest.TestCase):
    def receipt(self):
        probes = {'rule-client-namespace': {'exit': 0, 'stdout':
                  '--- PASS: TestNativeFixedRuleNamespace (0.00s)\n' + OBS.NAMESPACE},
                  'rule-composition': {'exit': 0, 'stdout': '\n'.join(OBS.CHECKS) + '\n'}}
        for name, directory in OBS.SUITES.items():
            probes[name] = {'exit': 0, 'stdout': '\n'.join(
                '--- PASS: ' + test + ' (0.00s)' for test in OBS.required_tests(directory)) + '\nPASS\n'}
        return {'probes': probes}

    def test_all_outcomes_and_preceding_listener_gate_required(self):
        report = self.receipt()
        with patch.object(OBS.LISTENER, 'qualified', return_value=True):
            self.assertTrue(OBS.qualified(report))
            for name in report['probes']:
                for changed in ({'exit': 1, 'stdout': report['probes'][name]['stdout']},
                                {'exit': 0, 'stdout': 'PASS\n'}):
                    self.assertFalse(OBS.qualified(report | {'probes': report['probes'] | {name: changed}}))
            for token in OBS.CHECKS:
                altered = report['probes']['rule-composition'] | {'stdout':
                          report['probes']['rule-composition']['stdout'].replace(token, '')}
                self.assertFalse(OBS.qualified(report | {'probes': report['probes'] | {'rule-composition': altered}}))
        with patch.object(OBS.LISTENER, 'qualified', return_value=False):
            self.assertFalse(OBS.qualified(report))

    def test_missing_native_behavioral_case_is_not_success(self):
        report = self.receipt()
        with patch.object(OBS.LISTENER, 'qualified', return_value=True):
            for name, directory in OBS.SUITES.items():
                for token in OBS.required_tests(directory):
                    altered = report['probes'][name] | {'stdout': report['probes'][name]['stdout'].replace(token, '')}
                    self.assertFalse(OBS.qualified(report | {'probes': report['probes'] | {name: altered}}))

    def test_source_transfer_rejects_symlinks_missing_and_private_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in (*OBS.STARTUP.DIRECTORIES, 'docs/contracts', 'tools/native-rule-observations', '.tools'):
                (root / name).mkdir(parents=True)
            for name in OBS.STARTUP.MANAGEMENT_VECTORS:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(b'fixture')
            for name in ('go.mod', str(OBS.STARTUP.EXAMPLES), str(OBS.STARTUP.HISTORY_EXAMPLES),
                         str(OBS.STARTUP.RULE_EXAMPLES), str(OBS.STARTUP.SERVICE_EXAMPLES), str(OBS.STARTUP.CHECK_EXAMPLES), 'tools/native-rule-observations/probe.go'):
                (root / name).write_text('public fixture')
            entry = root / 'internal/pfruleworker/listener.go'
            entry.write_text('public collector dependency')
            (root / '.tools/management.token').write_text('excluded-private-value')
            with patch.object(OBS, 'ROOT', root), patch.object(OBS.STARTUP, 'ROOT', root):
                data = OBS.source_archive()
                probe = root / 'tools/native-rule-observations/probe.go'
                probe.unlink()
                with self.assertRaises(ValueError):
                    OBS.source_archive()
                probe.symlink_to(root / '.tools/management.token')
                with self.assertRaises(ValueError):
                    OBS.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertIn('internal/pfruleworker/listener.go', archive.getnames())
                self.assertIn(str(OBS.STARTUP.RULE_EXAMPLES), archive.getnames())
            self.assertNotIn(b'excluded-private-value', data)
