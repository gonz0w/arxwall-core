# SPDX-License-Identifier: BSD-3-Clause
"""Static executable and exact worker outcomes are mandatory native evidence."""
import importlib.util
import io
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('go_worker', Path(__file__).resolve().parents[1] / 'native-go-worker.py')
GO_WORKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GO_WORKER)
FIXTURE = importlib.util.spec_from_file_location('worker_tests', Path(__file__).with_name('test_native_worker.py'))
WORKER_TESTS = importlib.util.module_from_spec(FIXTURE)
FIXTURE.loader.exec_module(WORKER_TESTS)


class NativeGoWorkerTests(unittest.TestCase):
    def receipt(self):
        report = WORKER_TESTS.NativeWorkerTests().receipt()
        report['static_amd64_elf'] = True
        report['probes']['jailed-go-worker'] = {'exit': 0, 'stdout': '\n'.join(
            ['--- PASS: ' + name + ' (0.00s)' for name in GO_WORKER.TESTS] + list(GO_WORKER.ASSERTIONS))}
        return report

    def test_missing_static_named_or_isolation_evidence_fails(self):
        report = self.receipt()
        self.assertTrue(GO_WORKER.qualified(report))
        for key in report.keys() - {'probes'}:
            self.assertFalse(GO_WORKER.qualified(report | {key: False}))
        probe = report['probes']['jailed-go-worker']
        for token in (*GO_WORKER.TESTS, *GO_WORKER.ASSERTIONS):
            changed = probe | {'stdout': probe['stdout'].replace(token, '')}
            self.assertFalse(GO_WORKER.qualified(report | {'probes': report['probes'] | {'jailed-go-worker': changed}}))
        changed = probe | {'exit': 1}
        self.assertFalse(GO_WORKER.qualified(report | {'probes': report['probes'] | {'jailed-go-worker': changed}}))

    def elf(self, kinds):
        data = bytearray(64 + 56 * len(kinds))
        data[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<H', data, 18, 62)
        struct.pack_into('<Q', data, 32, 64)
        struct.pack_into('<HH', data, 54, 56, len(kinds))
        for index, kind in enumerate(kinds):
            struct.pack_into('<I', data, 64 + 56 * index, kind)
        return data

    def test_dynamic_interpreter_and_malformed_elf_refused(self):
        self.assertTrue(GO_WORKER.static_amd64_elf(self.elf([1])))
        for data in (self.elf([1, 2]), self.elf([1, 3]), self.elf([]), self.elf([1])[:-1], b''):
            self.assertFalse(GO_WORKER.static_amd64_elf(data))
        data = self.elf([1])
        struct.pack_into('<Q', data, 32, 2**64-1)
        self.assertFalse(GO_WORKER.static_amd64_elf(data))

    def test_transfer_excludes_secrets_and_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in ('internal/pfruleworker', 'tools/native-go-worker', '.tools'):
                (root / path).mkdir(parents=True)
            (root / 'internal/pfruleworker/fixture.go').write_text('package fixture\n')
            (root / 'tools/native-go-worker/main.go').write_text('package main\n')
            (root / '.tools/private').write_text('private-test-input')
            with patch.object(GO_WORKER, 'ROOT', root):
                data = GO_WORKER.source_archive()
                (root / 'internal/pfruleworker/escape.go').symlink_to(root / '.tools/private')
                with self.assertRaises(ValueError):
                    GO_WORKER.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(set(archive.getnames()), {'internal/pfruleworker/fixture.go', 'tools/native-go-worker/main.go'})
            self.assertNotIn(b'private-test-input', data)
