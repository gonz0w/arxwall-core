# SPDX-License-Identifier: BSD-3-Clause
"""Missing checks, changed inputs and partial native receipts cannot qualify."""
import importlib.util
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_pf', Path(__file__).resolve().parents[1] / 'native-pf.py')
PF = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PF)


class NativePFTests(unittest.TestCase):
    def test_every_mandatory_probe_and_comparison_is_required(self):
        report = dict.fromkeys(('observation_snapshot_unchanged', 'bootstrap_key_rejected',
                               'vm_teardown', 'baseline_unchanged'), True)
        report['probes'] = {name: {'passed': True} for name in PF.PROBES}
        self.assertTrue(PF.qualified(report))
        for name in PF.PROBES:
            self.assertFalse(PF.qualified(report | {'probes': report['probes'] | {name: {'passed': False}}}))
        for name in report.keys() - {'probes'}:
            self.assertFalse(PF.qualified(report | {name: False}))

    def test_partial_composition_output_is_not_a_pass(self):
        report = {'probes': {}}
        with patch.object(PF.VM, 'remote', side_effect=[(0,b'PASS\n',b'')]*3 + [(0,b'\n'.join(name.encode() for name in PF.CHECKS[:-1]),b'')]):
            PF.PFExperiment(Path('/unused')).probe(Path('/unused/config'), report)
        self.assertFalse(report['probes']['pf-composition-native']['passed'])

    def test_unprivileged_protocol_selector_survives_both_shells(self):
        with patch.object(PF.VM, 'remote', return_value=(0, b'', b'')) as remote:
            PF.PFExperiment(Path('/unused')).probe(Path('/unused/config'), {'probes': {}})
        script = remote.call_args_list[1].args[1]
        inner = shlex.split(script)[-1]
        syntax = subprocess.run(['/bin/sh', '-n', '-c', inner], capture_output=True)
        self.assertEqual(syntax.returncode, 0)
        self.assertIn('-test.run=^Test(ResponseValidationAndPrecision|FixedExchangePeerDenialAndCancellation|ClientPathAndUnsupportedProfiles)$', shlex.split(inner))

    def test_transfer_rejects_symlinked_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / 'tools/native-pf').mkdir(parents=True)
            (root / 'tools/native-helper').mkdir()
            (root / 'tools/native-helper/launcher.c').write_text('public fixture')
            (root / 'tools/native-pf/probe.go').symlink_to(root / 'tools/native-helper/launcher.c')
            with patch.object(PF, 'ROOT', root), self.assertRaises(ValueError):
                PF.source_files()
