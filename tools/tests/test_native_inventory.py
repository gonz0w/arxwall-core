# SPDX-License-Identifier: BSD-3-Clause
"""Narrow inventory source transfer and failed native evidence handling."""
import importlib.util
import io
import json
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
            (root / 'tools/native-inventory/noop.c').write_text('int main(void) { return 0; }\n')
            for name in ('os.txt', 'ifconfig-a.txt', 'netstat-inb.txt', 'netstat-rn.txt'):
                (root / 'tools/native-spike/testdata/openbsd-7.9' / name).write_text('public fixture\n')
            (root / '.tools/credential').write_text('private-fixture-value')
            with patch.object(INVENTORY, 'ROOT', root):
                data = INVENTORY.inventory_archive()
                (root / 'internal/inventory/escape.go').symlink_to(root / '.tools/credential')
                with self.assertRaises(ValueError):
                    INVENTORY.inventory_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(len(archive.getnames()), 9)
                self.assertIn('tools/native-inventory/noop.c', archive.getnames())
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

    def test_host_sampler_excludes_since_boot_counters(self):
        base = b'cpu load average\nus sy id 1m 5m 15m\n4 6 90 0 0 0\n'
        with patch.object(INVENTORY.subprocess, 'run') as run:
            run.return_value.stdout = base + b'40 20 40 2 2 2\n'
            self.assertEqual(INVENTORY.host_busy(), 60)
            for line in (b'', b'1 1 1 2 2 2', b'-1 3 98 1 1 1', b'0 0 100'):
                run.return_value.stdout = base + line
                with self.assertRaises(ValueError):
                    INVENTORY.host_busy()

    def test_startup_requires_complete_paired_measurements(self):
        row = dict(Count=20, StartWallNS=20, TotalWallNS=30, StartUserNS=2, StartSystemNS=1,
                   ParentUserNS=4, ParentSystemNS=3, ChildUserNS=2, ChildSystemNS=3)
        rows = {k: dict(Control=row, Utility=row) for k in ('interfaces', 'counters', 'ipv4', 'ipv6', 'services')}
        out = b'ARX_STARTUP ' + json.dumps(rows).encode() + b'\nPASS\n'
        self.assertEqual(INVENTORY.startup_rows(out), rows)
        for invalid in (out + out, out[:-5], out.replace(b'"Count": 20', b'"Count": 19'),
                        out.replace(b'"StartWallNS": 20', b'"StartWallNS": 31'),
                        out.replace(b'"Control"', b'"Utility"'), out.replace(b'"ipv4"', b'"other"'),
                        out.replace(b'"ParentUserNS": 4', b'"ParentUserNS": 0')):
            with self.assertRaises(ValueError):
                INVENTORY.startup_rows(invalid)

    def test_measured_window_requires_both_peak_and_mean_limits(self):
        self.assertTrue(INVENTORY.load_admitted([50, 80, 50]))
        for rejected in ([], [10, 10], [10, 81, 10], [60, 61, 60]):
            self.assertFalse(INVENTORY.load_admitted(rejected))

    def test_busy_host_cannot_admit_a_batch(self):
        report = {}
        with patch.object(INVENTORY, 'host_busy', return_value=51), patch.object(INVENTORY.VM, 'remote') as remote:
            self.assertFalse(INVENTORY.startup_windows(None, report))
            remote.assert_not_called()
        self.assertEqual(len(report['startup_busy_timeout']), 600)
        self.assertEqual(report['startup_windows'], [])

    def test_rejected_windows_do_not_count_towards_three(self):
        report = {}
        with patch.object(INVENTORY, 'ThreadPoolExecutor') as pool, \
                patch.object(INVENTORY, 'startup_rows', return_value={}), \
                patch.object(INVENTORY, 'host_busy', side_effect=[70] * 60 + [42, 42, 42, 81, 50, 50] + [40] * 18):
            job = pool.return_value.__enter__.return_value.submit.return_value
            job.done.side_effect = [False, False, False, True] * 4
            job.result.return_value = (0, b'', b'')
            self.assertTrue(INVENTORY.startup_windows(None, report))
        self.assertEqual([w['accepted'] for w in report['startup_windows']], [False, True, True, True])
        self.assertEqual(len(report['startup_windows'][0]['pre_busy_pct']), 63)

    def test_root_failure_cannot_publish_success(self):
        report = {'probes': {}}
        experiment = INVENTORY.InventoryExperiment(Path('/fixture/unused'))
        with patch.object(INVENTORY.VM, 'remote', side_effect=[(1, b'refusal failed', b''), (0, b'passed fixture', b'')]):
            experiment.probe(Path('/fixture/config'), report)
        self.assertFalse(report['inventory_tests_passed'])
