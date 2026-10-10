# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed research receipts and narrowly selected source transfer."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_services', Path(__file__).resolve().parents[1] / 'native-services.py')
SERVICES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SERVICES)


class NativeServiceTests(unittest.TestCase):
    def test_failure_or_unexpected_output_never_claims_success(self):
        import json
        valid = b'\n'.join(json.dumps(row).encode() for row in SERVICES.EXPECTED)
        for result in ((1, valid, b''), (0, b'private fixture', b''),
                       (0, valid, b'private fixture'), (0, valid + b'\n{}', b'')):
            report = {'probes': {}}
            with patch.object(SERVICES.VM, 'remote', return_value=result):
                SERVICES.ServiceExperiment().probe(Path('/fixture/config'), report)
            self.assertFalse(report['service_primitive_passed'])
            self.assertNotIn('private fixture', str(report))
            self.assertNotIn('service_outcomes', report)
        report = {'probes': {}}
        with patch.object(SERVICES.VM, 'remote', return_value=(0, valid, b'')):
            SERVICES.ServiceExperiment().probe(Path('/fixture/config'), report)
        self.assertTrue(report['service_primitive_passed'])

    def test_only_bounded_assertion_locations_survive_failure(self):
        report = {'probes': {}}
        diagnostic = b'service-probe assertion line 113 errno 0\nprivate fixture\n'
        with patch.object(SERVICES.VM, 'remote', return_value=(1, b'', diagnostic)):
            SERVICES.ServiceExperiment().probe(Path('/fixture/config'), report)
        self.assertEqual(report['probes']['service-primitive']['assertions'],
                         ['service-probe assertion line 113 errno 0'])
        self.assertNotIn('private fixture', str(report))

    def test_symlinked_source_or_parent_cannot_transfer_private_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'tools/native-services').mkdir(parents=True)
            for name in ('native-services.py', 'native-spike.py', 'native-services/probe.c'):
                (root / 'tools' / name).write_text('public fixture\n')
            with patch.object(SERVICES, 'ROOT', root), patch.object(SERVICES, '__file__', str(root / 'tools/native-services.py')):
                self.assertEqual(len(SERVICES.source_files()), 3)
                probe = root / 'tools/native-services/probe.c'
                probe.unlink()
                probe.symlink_to(root / 'private')
                with self.assertRaises(ValueError):
                    SERVICES.source_files()
                probe.unlink()
                probe.parent.rmdir()
                probe.parent.symlink_to(root / 'private-directory')
                with self.assertRaises(ValueError):
                    SERVICES.source_files()
