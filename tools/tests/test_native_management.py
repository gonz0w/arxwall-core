# SPDX-License-Identifier: BSD-3-Clause
"""A failed native boundary cannot be recorded as qualification."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_management', Path(__file__).resolve().parents[1] / 'native-management.py')
MANAGEMENT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MANAGEMENT)


class NativeManagementTests(unittest.TestCase):
    def test_failed_required_probe(self):
        report = {'probes': {}}
        with patch.object(MANAGEMENT.VM, 'remote', return_value=(1, b'failed fixture', b'')):
            MANAGEMENT.ManagementExperiment().probe(Path('/fixture/config'), report)
        self.assertFalse(report['management_tests_passed'])
