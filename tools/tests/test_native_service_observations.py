# SPDX-License-Identifier: BSD-3-Clause
"""Runtime qualification rejects partial probes and unsafe source transfers."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('service_observations', Path(__file__).resolve().parents[1] / 'native-service-observations.py')
SERVICE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SERVICE)


class NativeServiceObservationTests(unittest.TestCase):
    def test_source_transfer_excludes_authority_and_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selected = ['go.mod', 'tools/native-service-observations.py',
                        'tools/native-service-observations/fixture.c', 'tools/native-startup.py',
                        'tools/native-bindings.py']
            selected += ['tools/native-spike/testdata/openbsd-7.9/' + name for name in
                         ('os.txt', 'ifconfig-a.txt', 'netstat-inb.txt', 'netstat-rn.txt')]
            for name in selected:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('synthetic\n')
            (root / '.tools').mkdir()
            (root / '.tools/management.token').write_text('private-fixture-value')
            with patch.object(SERVICE, 'ROOT', root), patch.object(SERVICE, '__file__', str(root / selected[1])), patch.object(SERVICE.STARTUP, 'source_files', return_value=[root / 'go.mod']):
                data = SERVICE.source_archive()
                target = root / selected[-1]
                target.unlink()
                target.symlink_to(root / '.tools/management.token')
                with self.assertRaises(ValueError):
                    SERVICE.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(len(archive.getnames()), len(selected))
            self.assertNotIn(b'private-fixture-value', data)

    def test_complete_assertions_are_required_not_just_zero_exit(self):
        required = {'TestServiceFixture', 'FuzzServices'}
        complete = b'--- PASS: TestServiceFixture (0.01s)\n--- PASS: FuzzServices (0.01s)\nPASS\n'
        self.assertTrue(SERVICE.suite_passed(0, complete, required))
        for rc, output, tests in [(1, complete, required), (0, b'PASS\n', required),
                                  (0, complete, set()), (0, complete, required | {'TestMissing'})]:
            self.assertFalse(SERVICE.suite_passed(rc, output, tests))

    def test_runtime_and_shared_isolation_gates_are_both_required(self):
        with patch.object(SERVICE.STARTUP, 'qualified', return_value=True):
            self.assertFalse(SERVICE.qualified({}))
            self.assertFalse(SERVICE.qualified({'service_runtime_tests_passed': False}))
            self.assertTrue(SERVICE.qualified({'service_runtime_tests_passed': True}))
        with patch.object(SERVICE.STARTUP, 'qualified', return_value=False):
            self.assertFalse(SERVICE.qualified({'service_runtime_tests_passed': True}))
