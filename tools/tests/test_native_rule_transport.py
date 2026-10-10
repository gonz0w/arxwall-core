# SPDX-License-Identifier: BSD-3-Clause
"""Connected transport qualification needs exact outcomes and safe source inputs."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('transport', Path(__file__).resolve().parents[1] / 'native-rule-transport.py')
TRANSPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRANSPORT)
FIXTURE = importlib.util.spec_from_file_location('supervision_tests', Path(__file__).with_name('test_native_rule_supervision.py'))
TESTS = importlib.util.module_from_spec(FIXTURE)
FIXTURE.loader.exec_module(TESTS)


class NativeRuleTransportTests(unittest.TestCase):
    def test_every_new_and_previous_outcome_required(self):
        report = TESTS.NativeRuleSupervisionTests().receipt()
        probe = {'exit': 0, 'stdout': '\n'.join(['--- PASS: ' + name + ' (0.00s)'
                 for name in TRANSPORT.TESTS] + list(TRANSPORT.ASSERTIONS))}
        report['probes']['rule-transport'] = probe
        self.assertTrue(TRANSPORT.qualified(report))
        for token in (*TRANSPORT.TESTS, *TRANSPORT.ASSERTIONS):
            changed = probe | {'stdout': probe['stdout'].replace(token, '')}
            self.assertFalse(TRANSPORT.qualified(report | {'probes': report['probes'] | {'rule-transport': changed}}))
        for name in report['probes']:
            self.assertFalse(TRANSPORT.qualified(report | {'probes': report['probes'] | {name: {'exit': 1}}}))

    def test_source_closure_refuses_missing_and_symlinked_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'native/pfrule').mkdir(parents=True)
            for name in ('admission.c', 'admission.h', 'transport-launcher.c'):
                (root / 'native/pfrule' / name).write_text('/* public */')
            with patch.object(TRANSPORT, 'ROOT', root):
                data = TRANSPORT.source_archive()
                entry = root / 'native/pfrule/admission.h'
                entry.unlink()
                with self.assertRaises(ValueError):
                    TRANSPORT.source_archive()
                entry.symlink_to(root / 'native/pfrule/admission.c')
                with self.assertRaises(ValueError):
                    TRANSPORT.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(set(archive.getnames()), {'native/pfrule/admission.c',
                    'native/pfrule/admission.h', 'native/pfrule/transport-launcher.c'})
