# SPDX-License-Identifier: BSD-3-Clause
"""Runtime qualification rejects partial probes and unsafe source transfers."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import struct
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
        complete = {'service_runtime_tests_passed': True, 'ps_dependency_audit': {'passed': True}}
        with patch.object(SERVICE.STARTUP, 'qualified', return_value=True):
            self.assertFalse(SERVICE.qualified({}))
            self.assertFalse(SERVICE.qualified({'service_runtime_tests_passed': False}))
            self.assertTrue(SERVICE.qualified(complete))
            self.assertFalse(SERVICE.qualified(complete | {'ps_dependency_audit': {'passed': False}}))
        with patch.object(SERVICE.STARTUP, 'qualified', return_value=False):
            self.assertFalse(SERVICE.qualified(complete))

    def test_ps_audit_rejects_interpreters_dependencies_and_malformed_headers(self):
        data = bytearray(208)
        data[:7] = b'\x7fELF\x02\x01\x01'
        struct.pack_into('<H', data, 18, 62)
        struct.pack_into('<Q', data, 32, 64)
        struct.pack_into('<HH', data, 54, 56, 2)
        struct.pack_into('<I', data, 64, 1)
        struct.pack_into('<IIQQQQQQ', data, 120, 2, 0, 176, 0, 0, 32, 32, 8)
        self.assertTrue(SERVICE.ps_without_external_dependencies(data))
        for kind in (1, 3):
            altered = bytearray(data)
            if kind == 1:
                struct.pack_into('<qQ', altered, 176, 1, 0)
            else:
                struct.pack_into('<I', altered, 120, 3)
            self.assertFalse(SERVICE.ps_without_external_dependencies(altered))
        for offset, fmt, value in ((32, '<Q', 2**64-1), (54, '<H', 0), (56, '<H', 129), (152, '<Q', 2**64-1)):
            altered = bytearray(data)
            struct.pack_into(fmt, altered, offset, value)
            self.assertFalse(SERVICE.ps_without_external_dependencies(altered))
        altered = bytearray(data)
        struct.pack_into('<qQ', altered, 176, 2, 0)
        struct.pack_into('<qQ', altered, 192, 2, 0)
        self.assertFalse(SERVICE.ps_without_external_dependencies(altered))
        self.assertFalse(SERVICE.ps_without_external_dependencies(data[:30]))

    def test_unprivileged_cache_suite_can_read_its_fuzz_seed_directory(self):
        def remote(_config, script, timeout):
            if 'observation.test' in script:
                if 'cd /home/arxwall-startup/src/internal/observation;' not in script:
                    return 1, b'--- FAIL: FuzzFixture (0.00s)\n', b''
                tests = {'TestFixture', 'FuzzFixture'}
            elif 'inventory.test -test.v -test.run=^TestNativeRoot' in script:
                tests = {'TestNativeRootCollectionIsRefused'}
            elif 'fixture inventory' in script:
                tests = {'TestNativeServiceFixture'}
            else:
                tests = {'TestFixture', 'FuzzFixture'}
            output = ''.join(f'--- PASS: {name} (0.00s)\n' for name in sorted(tests)) + 'PASS\n'
            return 0, output.encode(), b''

        report = {'probes': {}}
        with patch.object(SERVICE.STARTUP.StartupExperiment, 'probe'), patch.object(SERVICE, 'suite_tests', return_value={'TestFixture', 'FuzzFixture'}), patch.object(SERVICE.VM, 'remote', side_effect=remote):
            SERVICE.ServiceObservationExperiment(Path('/unused')).probe(Path('/unused'), report)
        self.assertTrue(report['service_runtime_tests_passed'])
