# SPDX-License-Identifier: BSD-3-Clause
"""Native component reports cannot turn a failed mandatory probe into success."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_console', Path(__file__).resolve().parents[1] / 'native-console.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


class NativeConsoleTests(unittest.TestCase):
    def test_boot_work_must_finish_before_two_matching_complete_censuses(self):
        with patch.object(NATIVE, 'VM') as vm, patch.object(NATIVE.time, 'sleep') as sleep:
            vm.required.side_effect = [b'make\n', b'make\n', b'ctfconv\n', b'ps\n', b'ps\nsshd\n', b'sshd\nps\n']
            self.assertEqual(NATIVE.wait_for_boot_build('/config'), 6)
            self.assertEqual(sleep.call_count, 5)
            vm.required.side_effect = None
            vm.required.return_value = b'make\n'
            with self.assertRaisesRegex(ValueError, 'settle'):
                NATIVE.wait_for_boot_build('/config')
            vm.required.return_value = b''
            with self.assertRaises(ValueError):
                NATIVE.wait_for_boot_build('/config')

    def test_preparation_transport_is_scoped_and_never_retries(self):
        experiment = NATIVE.ConsoleExperiment()
        with patch.object(NATIVE, 'VM') as vm:
            original = vm.remote

            def prepare(config, report):
                vm.remote(config, 'true')

            with patch.object(experiment, '_prepare', side_effect=prepare) as run:
                report = {}
                experiment.prepare(Path('/unused/config'), report)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(vm.command.call_count, 1)
                self.assertEqual(vm.command.call_args.args[0],
                                 ['ssh', '-oConnectTimeout=15', '-F', '/unused/config', 'spike', 'true'])
                self.assertEqual(report['console_preparation_ssh_connect_seconds'], 15)
                self.assertIs(vm.remote, original)
            vm.command.reset_mock()
            with patch.object(experiment, '_prepare', side_effect=ValueError('preparation failure')) as run:
                with self.assertRaisesRegex(ValueError, '^preparation failure$'):
                    experiment.prepare(Path('/unused/config'), {})
                self.assertEqual(run.call_count, 1)
                vm.command.assert_not_called()
                self.assertIs(vm.remote, original)

    def test_cleanup_baseline_and_all_probe_exits_are_required(self):
        report = dict.fromkeys(('console_tests_passed', 'observation_snapshot_unchanged',
                               'bootstrap_key_rejected', 'vm_teardown', 'baseline_unchanged'), True)
        report['service_snapshot_kind'] = 'passive-accounting-name-set'
        report['probes'] = {name: {'exit': 0, 'required_checks_passed': True} for name in NATIVE.PROBES}
        self.assertTrue(NATIVE.qualified(report))
        for name in report.keys() - {'probes'}:
            self.assertFalse(NATIVE.qualified(report | {name: False}))
        for name in NATIVE.PROBES:
            self.assertFalse(NATIVE.qualified(report | {'probes': report['probes'] | {name: {'exit': 1}}}))
            self.assertFalse(NATIVE.qualified(report | {'probes': {key: value for key, value in report['probes'].items() if key != name}}))

    def test_pf_vectors_are_selected_and_symlinks_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            files = ('go.mod', 'tools/native-console.py', 'testdata/services-v1-examples.json', 'testdata/services-provenance.json', 'testdata/service-checks-v1-examples.json', 'testdata/service-checks-provenance.json', 'testdata/management-v1-examples.json',
                     'testdata/provenance.json', 'testdata/pf-v1-examples.json',
                     'testdata/pf-provenance.json', 'testdata/pf-rules-v1-examples.json',
                     'testdata/pf-rules-provenance.json', 'testdata/history-v1-examples.json',
                     'testdata/history-provenance.json', 'docs/ui/theme-provenance.json',
                     'internal/console/assets/console.css', 'internal/console/templates/console.html',
                     'internal/console/assets/console.js', 'internal/console/assets/htmx.min.js',
                     'internal/console/assets/traffic.js', 'internal/console/assets/uPlot.iife.min.js',
                     'internal/console/assets/uPlot.min.css', 'third_party/uplot.json', 'third_party/uplot-LICENSE.txt',
                     'third_party/htmx.json', 'third_party/htmx-LICENSE.txt')
            for name in files:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('public fixture')
            with patch.object(NATIVE, 'ROOT', root), patch.object(NATIVE, '__file__', str(root / 'tools/native-console.py')), patch.object(NATIVE, 'VM') as vm:
                vm.digest.return_value = 'public fixture digest'
                self.assertIn('testdata/services-v1-examples.json', NATIVE.source_hashes())
                self.assertIn('testdata/services-provenance.json', NATIVE.source_hashes())
                self.assertIn('testdata/service-checks-v1-examples.json', NATIVE.source_hashes())
                self.assertIn('testdata/service-checks-provenance.json', NATIVE.source_hashes())
                self.assertIn('testdata/pf-v1-examples.json', NATIVE.source_hashes())
                self.assertIn('testdata/pf-rules-v1-examples.json', NATIVE.source_hashes())
                self.assertIn('testdata/pf-rules-provenance.json', NATIVE.source_hashes())
                selected = NATIVE.source_hashes()
                for path in files:
                    self.assertIn(path, selected)
                target = root / 'testdata/pf-rules-v1-examples.json'
                target.unlink()
                target.symlink_to(root / 'testdata/management-v1-examples.json')
                with self.assertRaises(ValueError):
                    NATIVE.source_hashes()


    def test_native_chart_assertions_are_required_but_interactive_servers_are_separate(self):
        checks = NATIVE.required_checks('console-unprivileged')
        self.assertTrue({'TestTrafficPreviewSession', 'TestTrafficPlotSelectedHistoryOnly',
                         'TestPlotClippedSourcesAndUnavailableRates'} <= checks)
        self.assertTrue({'TestAuthenticatedTrafficBrowser', 'TestTrafficQualification'}.isdisjoint(checks))

    def test_every_probe_is_required(self):
        for failed in range(8):
            report = {'probes': {}}
            results = [(int(index == failed), b'assertion names only', b'') for index in range(8)]
            with patch.object(NATIVE, 'VM') as vm:
                vm.remote.side_effect = results
                NATIVE.ConsoleExperiment().probe(Path('/unused/config'), report)
            self.assertFalse(report['console_tests_passed'])

    def test_exit_zero_without_assertions_is_not_qualification(self):
        report = {'probes': {}}
        with patch.object(NATIVE, 'VM') as vm:
            vm.remote.return_value = (0, b'PASS\n', b'')
            NATIVE.ConsoleExperiment().probe(Path('/unused/config'), report)
        self.assertFalse(report['console_tests_passed'])

    def test_isolation_and_assertions_are_mandatory(self):
        report = {'service_snapshot_kind': 'passive-accounting-name-set', 'console_tests_passed': True, 'probes': {name: {'exit': 0, 'required_checks_passed': True} for name in NATIVE.PROBES}}
        flags = ('observation_snapshot_unchanged', 'bootstrap_key_rejected', 'vm_teardown', 'baseline_unchanged')
        report.update(dict.fromkeys(flags, True))
        self.assertTrue(NATIVE.qualified(report))
        for flag in flags:
            report[flag] = False
            self.assertFalse(NATIVE.qualified(report))
            report[flag] = True
        report['probes'][NATIVE.PROBES[0]]['required_checks_passed'] = False
        self.assertFalse(NATIVE.qualified(report))

    def test_passive_snapshot_preserves_every_other_guard_and_detects_name_changes(self):
        with patch.object(NATIVE, 'VM') as vm:
            snapshots = {'services': 'old startup evaluation', 'config-files': 'fixed files',
                         'pf-rules': 'fixed rules', 'forwarding': 'fixed flags', 'routes': 'fixed routes'}
            vm.SNAPSHOTS = snapshots.copy()
            values = {name: b'unchanged' for name in snapshots}
            values['services'] = b'ntpd\nsshd\nntpd\n'
            original = vm.snapshot
            original.return_value = values
            NATIVE.configure_snapshots()
            self.assertEqual(vm.SNAPSHOTS, snapshots | {'services': '/bin/ps -A -o ucomm='})
            result = vm.snapshot(Path('/unused/config'))
            original.assert_called_once_with(Path('/unused/config'))
            self.assertEqual(result, values | {'services': b'ntpd\nsshd\n'})
            self.assertEqual(values['services'], b'ntpd\nsshd\nntpd\n')
            self.assertEqual(NATIVE.process_names(b'sshd\nntpd\n'), result['services'])
            self.assertNotEqual(NATIVE.process_names(b'sshd\n'), result['services'])
        for value in (b'', b'ntpd', b'\n', b'ntpd\n\x01\n', b'\xff\n', b'a' * 4097 + b'\n', b'a\n' * 16385):
            with self.assertRaises((ValueError, UnicodeDecodeError)):
                NATIVE.process_names(value)
