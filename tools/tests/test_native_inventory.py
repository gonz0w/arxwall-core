# SPDX-License-Identifier: BSD-3-Clause
"""Narrow inventory source transfer and failed native evidence handling."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_inventory', Path(__file__).resolve().parents[1] / 'native-inventory.py')
INVENTORY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INVENTORY)


class NativeInventoryTests(unittest.TestCase):
    def test_transfer_excludes_credentials_and_rejects_symlink_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in ('internal/inventory', 'internal/platform/openbsd', 'tools/native-inventory', 'tools/native-spike/testdata/openbsd-7.9', '.tools'):
                (root / path).mkdir(parents=True)
            (root / 'go.mod').write_text('module fixture\n')
            (root / 'internal/inventory/inventory.go').write_text('package fixture\n')
            (root / 'internal/platform/openbsd/types.go').write_text('package openbsd\n')
            (root / 'internal/platform/openbsd/types_test.go').write_text('package openbsd\n')
            (root / 'tools/native-inventory/counters.c').write_text('int main(void) { return 0; }\n')
            for name in ('os.txt', 'ifconfig-a.txt', 'netstat-inb.txt', 'netstat-rn.txt'):
                (root / 'tools/native-spike/testdata/openbsd-7.9' / name).write_text('public fixture\n')
            (root / '.tools/credential').write_text('private-fixture-value')
            with patch.object(INVENTORY, 'ROOT', root):
                data = INVENTORY.inventory_archive()
                (root / 'internal/inventory/escape.go').symlink_to(root / '.tools/credential')
                with self.assertRaises(ValueError):
                    INVENTORY.inventory_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(len(archive.getnames()), 8)
                self.assertIn('internal/platform/openbsd/types.go', archive.getnames())
            self.assertNotIn(b'private-fixture-value', data)

    def test_cpu_diagnostics_require_complete_fixed_batches(self):
        sample = b'BenchmarkNativeInventoryCPU/%s-4 30 1 ns/op 2 user-us/op 3 system-us/op 4 child-us/op'
        lines = [sample % name for name in b'collect os interfaces counters ipv4 ipv6 services replay'.split()]
        complete = b'\n'.join(lines)
        self.assertTrue(INVENTORY.valid_cpu_batches(complete))
        for invalid in (b'', complete.replace(b'30', b'29'), complete.replace(b'child-us/op', b''),
                        b'\n'.join(lines[:-1]), complete + b'\n' + lines[-1]):
            self.assertFalse(INVENTORY.valid_cpu_batches(invalid))

    def test_root_failure_cannot_publish_success(self):
        report = {'probes': {}}
        experiment = INVENTORY.InventoryExperiment(Path('/fixture/unused'))
        with patch.object(INVENTORY.VM, 'remote', side_effect=[(1, b'refusal failed', b''), (0, b'passed fixture', b'')]):
            experiment.probe(Path('/fixture/config'), report)
        self.assertFalse(report['inventory_tests_passed'])
