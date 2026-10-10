# SPDX-License-Identifier: BSD-3-Clause
"""Supervision qualification requires every native outcome and safe inputs."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('supervision', Path(__file__).resolve().parents[1] / 'native-rule-supervision.py')
SUPERVISION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUPERVISION)
FIXTURE = importlib.util.spec_from_file_location('startup_tests', Path(__file__).with_name('test_native_worker_startup.py'))
STARTUP_TESTS = importlib.util.module_from_spec(FIXTURE)
FIXTURE.loader.exec_module(STARTUP_TESTS)


class NativeRuleSupervisionTests(unittest.TestCase):
    def receipt(self):
        report = STARTUP_TESTS.NativeWorkerStartupTests().receipt()
        report['supervised_static_amd64_elf'] = True
        report['probes']['rule-supervision'] = {'exit': 0, 'stdout': '\n'.join(
            ['--- PASS: ' + name + ' (0.00s)' for name in SUPERVISION.TESTS] + list(SUPERVISION.ASSERTIONS))}
        return report

    def test_every_outcome_and_previous_qualification_required(self):
        report = self.receipt()
        self.assertTrue(SUPERVISION.qualified(report))
        probe = report['probes']['rule-supervision']
        for token in (*SUPERVISION.TESTS, *SUPERVISION.ASSERTIONS):
            changed = probe | {'stdout': probe['stdout'].replace(token, '')}
            self.assertFalse(SUPERVISION.qualified(report | {'probes': report['probes'] | {'rule-supervision': changed}}))
        for name in report['probes']:
            self.assertFalse(SUPERVISION.qualified(report | {'probes': report['probes'] | {name: {'exit': 1}}}))
        self.assertFalse(SUPERVISION.qualified(report | {'supervised_static_amd64_elf': False}))

    def test_source_transfer_refuses_missing_or_symlinked_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('native/pfrule', 'cmd/arxwall-rule-worker', 'tools/native-supervised-fixture'):
                (root / name).mkdir(parents=True)
            for name in ('launcher.c', 'launch.c', 'launch.h'):
                (root / 'native/pfrule' / name).write_text('/* public */')
            for name in ('cmd/arxwall-rule-worker', 'tools/native-supervised-fixture'):
                (root / name / 'main.go').write_text('// public')
            with patch.object(SUPERVISION, 'ROOT', root):
                data = SUPERVISION.source_archive()
                entry = root / 'cmd/arxwall-rule-worker/main.go'
                entry.unlink()
                with self.assertRaises(ValueError):
                    SUPERVISION.source_archive()
                entry.symlink_to(root / 'native/pfrule/launcher.c')
                with self.assertRaises(ValueError):
                    SUPERVISION.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(set(archive.getnames()), {'native/pfrule/launcher.c', 'native/pfrule/launch.c', 'native/pfrule/launch.h',
                    'cmd/arxwall-rule-worker/main.go', 'tools/native-supervised-fixture/main.go'})
