# SPDX-License-Identifier: BSD-3-Clause
"""Narrow source transfer and failed native helper evidence handling."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_helper', Path(__file__).resolve().parents[1] / 'native-helper.py')
HELPER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPER)


class NativeHelperTests(unittest.TestCase):
    def test_transfer_excludes_unrelated_source_and_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in ('internal/pfhelper', 'tools/native-helper', '.tools'):
                (root / path).mkdir(parents=True)
            (root / 'internal/pfhelper/helper.go').write_text('package fixture\n')
            (root / 'tools/native-helper/launcher.c').write_text('int main(void) { return 0; }\n')
            (root / '.tools/credential').write_text('private-fixture-value')
            (root / 'internal/unrelated.go').write_text('package unrelated\n')
            with patch.object(HELPER, 'ROOT', root):
                data = HELPER.helper_archive()
                (root / 'internal/pfhelper/escape.go').symlink_to(root / '.tools/credential')
                with self.assertRaises(ValueError):
                    HELPER.helper_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(set(archive.getnames()), {'internal/pfhelper/helper.go', 'tools/native-helper/launcher.c'})
            self.assertNotIn(b'private-fixture-value', data)

    def test_failed_component_cannot_publish_success(self):
        def binding_probe(instance, config, report):
            report['binding_tests_passed'] = True
        report = {'probes': {}}
        experiment = HELPER.HelperExperiment(Path('/fixture/unused'))
        with patch.object(HELPER.BINDING.BindingExperiment, 'probe', binding_probe), patch.object(HELPER.VM, 'remote', side_effect=[(0, b'{}', b''), (1, b'failed-fixture', b'')]):
            experiment.probe(Path('/fixture/config'), report)
        self.assertFalse(report['helper_tests_passed'])
        self.assertEqual(report['probes']['helper-tests']['exit'], 1)

    def test_zero_exit_cannot_replace_confinement_evidence(self):
        def passed(names):
            return {'exit': 0, 'stderr': '', 'stdout': ''.join(
                '--- PASS: ' + name + ' (0.01s)\n' for name in names)}

        report = dict.fromkeys(HELPER.REQUIRED_FLAGS, True)
        report['kind'] = HELPER.KIND
        report['working_tree_dirty'] = False
        probes = report['probes'] = {
            'binding-tests': passed(HELPER.BINDING_TESTS),
            'helper-tests': passed(HELPER.HELPER_TESTS + HELPER.WATCHDOG_CASES),
            'readonly-descriptor': {'exit': 0, 'stderr': '', 'stdout': HELPER.READONLY_RESULT}}
        self.assertTrue(HELPER.qualified(report))
        self.assertFalse(HELPER.qualified(report | {'kind': 'other'}))
        self.assertFalse(HELPER.qualified(report | {'probes': probes | {'extra': {}}}))
        for key in HELPER.REQUIRED_FLAGS:
            self.assertFalse(HELPER.qualified(report | {key: 1}))
        self.assertFalse(HELPER.qualified(report | {'working_tree_dirty': True}))
        for key, probe in probes.items():
            for change in ({'stdout': probe['stdout'] * 2}, {'stderr': 'error'}, {'exit': False}, {'exit': 1}, {'stdout': ''}, {'stdout': None}):
                self.assertFalse(HELPER.qualified(report | {'probes': probes | {key: probe | change}}))
        for key, names in [('binding-tests', HELPER.BINDING_TESTS), ('helper-tests', HELPER.HELPER_TESTS + HELPER.WATCHDOG_CASES)]:
            for name in names:
                skip = probes[key]['stdout'].replace('PASS: ' + name + ' ', 'SKIP: ' + name + ' ')
                self.assertFalse(HELPER.qualified(report | {'probes': probes | {
                    key: probes[key] | {'stdout': skip}}}))
        for bad in ('{}', HELPER.READONLY_RESULT.replace('true', 'false', 1),
                    HELPER.READONLY_RESULT + HELPER.READONLY_RESULT):
            self.assertFalse(HELPER.qualified(report | {'probes': probes | {
                'readonly-descriptor': probes['readonly-descriptor'] | {'stdout': bad}}}))

    def test_interruption_requires_paired_pf_returns(self):
        call = '12 pfintr CALL ioctl(3,456,789)\n'
        ok = call + '12 pfintr RET ioctl 0\n'
        intr = call + '12 pfintr RET ioctl -1 errno 4\n'
        pipe = '12 pfintr CALL read(4,999,1)\n12 pfintr RET read -1 errno 4\n'
        header = '12 3 456 2 1 4\n'
        trace = header + ok + intr + ok * 1024 + pipe
        self.assertEqual(HELPER.interruption_counts(trace),
                         {'pipe_eintr': True, 'signals': 2, 'eintr': 1, 'completed': 1023})
        sample = HELPER.interruption_counts('12 3 456 2 0 4\n' + ok * 1026 + pipe)
        self.assertEqual(sample['eintr'], 0)
        result = dict(sample, exit=0, stderr_bytes=0)
        self.assertTrue(HELPER.signal_control_passed(result))
        for change in (dict(pipe_eintr=False), dict(signals=0), dict(eintr=1),
                       dict(completed=1023), dict(exit=1), dict(stderr_bytes=1)):
            self.assertFalse(HELPER.signal_control_passed(result | change))
        for bad in (trace[:-len(pipe)], trace + ok, header + ok * 1026 + pipe,
                    header + intr + ok * 1025 + pipe, header + ok * 1025 + intr + pipe,
                    trace.replace('errno 4', 'errno 5', 1), trace.replace('2 1 4', '0 1 4'),
                    trace.replace('12 pfintr', '13 pfintr', 1),
                    trace.replace('read(4', 'read(3'), trace.replace('read -1 errno 4', 'read 0'),
                    trace.replace('3,456', '4,456', 1), trace.replace('456,', '457,', 1)):
            with self.assertRaises(ValueError):
                HELPER.interruption_counts(bad)
