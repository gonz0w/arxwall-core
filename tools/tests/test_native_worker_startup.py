# SPDX-License-Identifier: BSD-3-Clause
"""Startup evidence requires every named native result and safe source transfer."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('startup', Path(__file__).resolve().parents[1] / 'native-worker-startup.py')
STARTUP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STARTUP)
FIXTURE = importlib.util.spec_from_file_location('go_worker_tests', Path(__file__).with_name('test_native_go_worker.py'))
GO_TESTS = importlib.util.module_from_spec(FIXTURE)
FIXTURE.loader.exec_module(GO_TESTS)


class NativeWorkerStartupTests(unittest.TestCase):
    def receipt(self):
        report = GO_TESTS.NativeGoWorkerTests().receipt()
        report['probes']['worker-startup'] = {'exit': 0, 'stdout': '\n'.join(
            ['--- PASS: TestNativeValidatedStartup (0.00s)', *STARTUP.ASSERTIONS])}
        return report

    def test_each_startup_outcome_and_prior_group_required(self):
        report = self.receipt()
        self.assertTrue(STARTUP.qualified(report))
        probe = report['probes']['worker-startup']
        for token in ('TestNativeValidatedStartup', *STARTUP.ASSERTIONS):
            changed = probe | {'stdout': probe['stdout'].replace(token, '')}
            self.assertFalse(STARTUP.qualified(report | {'probes': report['probes'] | {'worker-startup': changed}}))
        for changed in ({'exit': 1, 'stdout': probe['stdout']}, {'exit': 0, 'stdout': '--- SKIP: TestNativeValidatedStartup'}):
            self.assertFalse(STARTUP.qualified(report | {'probes': report['probes'] | {'worker-startup': changed}}))
        for key in report.keys() - {'probes'}:
            self.assertFalse(STARTUP.qualified(report | {key: False}))
        self.assertFalse(STARTUP.qualified(report | {'probes': report['probes'] | {'jailed-go-worker': {'exit': 1}}}))

    def test_exact_source_closure_rejects_links_and_missing_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'native/pfrule').mkdir(parents=True)
            (root / '.tools').mkdir()
            (root / '.tools/private').write_text('private-test-input')
            for name in ('startup.c', 'startup.h'):
                (root / 'native/pfrule' / name).write_text('/* public fixture */\n')
            with patch.object(STARTUP, 'ROOT', root):
                data = STARTUP.source_archive()
                (root / 'native/pfrule/startup.h').unlink()
                with self.assertRaises(ValueError):
                    STARTUP.source_archive()
                (root / 'native/pfrule/startup.h').symlink_to(root / '.tools/private')
                with self.assertRaises(ValueError):
                    STARTUP.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(set(archive.getnames()), {'native/pfrule/startup.c', 'native/pfrule/startup.h'})
            self.assertNotIn(b'private-test-input', data)
