# SPDX-License-Identifier: BSD-3-Clause
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('native_named_checks', ROOT / 'tools/native-named-checks.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def public_receipt():
    return json.dumps(dict(version=1, kind=M.KIND, profile='openbsd-7.9-amd64', passed=M.CHECKS)).encode()


def receipt():
    v = dict.fromkeys(('independent_components_passed', 'source_inputs_unchanged', 'bootstrap_key_rejected',
                       'boot_relink_ready', 'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged'), True)
    v['service_snapshot_kind'] = 'passive-accounting-name-set'
    v['probes'] = {'independent-component-tests': {'exit': 0, 'passed': True},
                   'named-controller-root-refusal': {'exit': 1, 'refused': True},
                   'independent-named-consumers': {'exit': 0, 'stdout': public_receipt(), 'stderr': ''}}
    return v


class NamedConsumerTests(unittest.TestCase):
    def test_every_outcome_and_all_preservation_authority_cleanup_gates_required(self):
        self.assertTrue(M.qualified(receipt()))
        for key in receipt().keys() - {'probes'}:
            v = receipt(); v[key] = False
            self.assertFalse(M.qualified(v), key)
        for name in M.PROBES:
            v = receipt(); del v['probes'][name]
            self.assertFalse(M.qualified(v), name)
        for check in M.CHECKS:
            v = json.loads(public_receipt()); v['passed'].remove(check)
            self.assertFalse(M.valid_probe(0, json.dumps(v)))
        for value in (True, 1, '0', None):
            self.assertFalse(M.valid_probe(value, public_receipt()))
        v = json.loads(public_receipt()); v['passed'] = v['passed'][::-1]
        self.assertFalse(M.valid_probe(0, json.dumps(v)))
        self.assertFalse(M.valid_probe(0, public_receipt().decode().replace('"version": 1', '"version": 1, "version": 1')))
        v['profile'] = 'portable-consumers'
        self.assertFalse(M.valid_probe(0, json.dumps(v)))

    def test_source_symlinks_and_process_census_ambiguity_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / 'go.mod').write_text('module fixture\n')
            (root / 'src').mkdir()
            (root / 'src/public.go').write_text('package fixture\n')
            self.assertIn('src/public.go', M.inputs(root, ('src',), ('go.mod',)))
            (root / 'src/public.go').unlink()
            (root / 'src/public.go').symlink_to(root / 'go.mod')
            with self.assertRaises(ValueError): M.inputs(root, ('src',), ('go.mod',))
            # The shared VM selects C/Go/bootstrap text too, beyond the product
            # Go directories. Omitting these must not become a qualified run.
            names = ('tools/native-spike/boundary.c', 'tools/native-spike/go/main.go',
                     'tools/native-spike/testdata/README.md', 'tools/native-spike/testdata/native.txt')
            for name in names:
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('public fixture\n')
            self.assertEqual(set(M.infrastructure(root)), set(names))
            self.assertEqual(set(M.inputs(root, (), M.infrastructure(root))), set(names))
        self.assertEqual(M.process_names(b'sshd\nntpd\nsshd\n'), b'ntpd\nsshd\n')
        self.assertNotEqual(M.process_names(b'sshd\n'), M.process_names(b'ntpd\nsshd\n'))
        for data in (b'', b'ntpd', b'\n', b'\xff\n', b'bad\x01\n', b'x' * 4097 + b'\n', b'a\n' * 16385):
            with self.assertRaises(ValueError): M.process_names(data)

    def test_preparation_allowance_restores_original_transport_without_retry(self):
        experiment = M.ConsumerExperiment({}, {})
        with patch.object(M, 'VM') as vm:
            original = vm.remote
            def prepared(config, report): vm.remote(config, 'true')
            def ready(config, deadline):
                self.assertIs(vm.remote, original)
                return {'fixture': 'ready'}
            with patch.object(experiment, '_prepare', side_effect=prepared) as run, patch.object(M, 'wait_boot_ready', side_effect=ready):
                report = {}
                experiment.prepare(Path('/unused'), report)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(vm.command.call_count, 1)
                self.assertIn('-oConnectTimeout=15', vm.command.call_args.args[0])
                self.assertIs(vm.remote, original)
                self.assertIs(report['boot_relink_ready'], True)
            vm.command.reset_mock()
            with patch.object(experiment, '_prepare', side_effect=ValueError('preparation failure')) as run:
                with self.assertRaises(ValueError): experiment.prepare(Path('/unused'), {})
                self.assertEqual(run.call_count, 1)
                vm.command.assert_not_called()
                self.assertIs(vm.remote, original)

    def test_relink_witness_requires_this_boot_complete_footer_and_current_kernel(self):
        kernel = 'a' * 64
        prefix = f'100\n101\n102\n{kernel}\nSHA256 (/bsd) = {kernel}\n'
        footer = f'\nKernel has been relinked and is active on next reboot.\n\nSHA256 (/bsd) = {kernel}\n'
        complete = (prefix + footer).encode()
        self.assertEqual(M.boot_witness(complete)['installed_kernel_sha256'], kernel)
        self.assertIsNone(M.boot_witness((prefix + 'make newbsd\n').encode()))
        for invalid in (complete.replace(b'101\n', b'99\n', 1),
                        complete.replace(b'101\n', b'100\n', 1),
                        complete.replace(b'101\n', b'103\n', 1),
                        complete.replace(('SHA256 (/bsd) = ' + kernel).encode(), ('SHA256 (/bsd) = ' + 'b'*64).encode(), 1),
                        complete[:-1], b'\xff\n'):
            with self.assertRaises(ValueError): M.boot_witness(invalid)

    def test_readiness_uses_remaining_original_boot_budget_and_no_fallback(self):
        source = ('\n'.join(M.BOOT_SOURCE_HASHES) + '\n').encode()
        complete = ('100\n101\n102\n' + 'a'*64 + '\nSHA256 (/bsd) = ' + 'a'*64 +
                    '\n\nKernel has been relinked and is active on next reboot.\n\nSHA256 (/bsd) = ' + 'a'*64 + '\n').encode()
        now = [0.0]
        def sleep(seconds): now[0] += seconds
        with patch.object(M, 'VM') as vm, patch.object(M.time, 'monotonic', side_effect=lambda: now[0]), patch.object(M.time, 'sleep', side_effect=sleep):
            vm.remote.side_effect = [(0, source, b''), (3, b'', b''), (0, complete, b'')]
            self.assertEqual(M.wait_boot_ready(Path('/fixture'), 3)['boot_time_s'], 100)
            self.assertEqual(vm.remote.call_count, 3)
            self.assertTrue(all(0 < call.kwargs['timeout'] <= 3 for call in vm.remote.call_args_list))
        for result in ((1, b'', b''), (0, source, b'unavailable')):
            with patch.object(M, 'VM') as vm:
                vm.remote.return_value = result
                with self.assertRaises(ValueError): M.wait_boot_ready(Path('/fixture'), M.time.monotonic()+3)
                self.assertEqual(vm.remote.call_count, 1)
        with patch.object(M, 'VM') as vm:
            vm.remote.side_effect = M.subprocess.TimeoutExpired('ssh', 3)
            with self.assertRaises(M.subprocess.TimeoutExpired): M.wait_boot_ready(Path('/fixture'), M.time.monotonic()+3)
        with patch.object(M, 'VM') as vm:
            vm.remote.side_effect = [(0, source, b''), (2, b'', b'')]
            with self.assertRaisesRegex(ValueError, 'observation unavailable'):
                M.wait_boot_ready(Path('/fixture'), M.time.monotonic()+3)
            self.assertEqual(vm.remote.call_count, 2)
        with patch.object(M, 'VM') as vm, patch.object(M.time, 'monotonic', side_effect=[0, 3]):
            with self.assertRaises(ValueError): M.wait_boot_ready(Path('/fixture'), 3)
            vm.remote.assert_not_called()

    def test_missing_completion_signal_times_out_without_qualifying_or_extending_budget(self):
        now = [0.0]
        def sleep(seconds): now[0] += seconds
        source = ('\n'.join(M.BOOT_SOURCE_HASHES) + '\n').encode()
        with patch.object(M, 'VM') as vm, patch.object(M.time, 'monotonic', side_effect=lambda: now[0]), patch.object(M.time, 'sleep', side_effect=sleep):
            vm.remote.side_effect = lambda *args, **kwargs: (0, source, b'') if vm.remote.call_count == 1 else (3, b'', b'')
            with self.assertRaisesRegex(ValueError, 'original boot deadline expired'):
                M.wait_boot_ready(Path('/fixture'), 3)
            self.assertEqual(now[0], 3)
            self.assertEqual(vm.remote.call_count, 4)
            value = receipt(); value['boot_relink_ready'] = False
            self.assertFalse(M.qualified(value))
            vm.remote.reset_mock()
            with self.assertRaises(ValueError): M.wait_boot_ready(Path('/fixture'), None)
            vm.remote.assert_not_called()

    def test_key_rotation_wait_does_not_reset_original_boot_deadline(self):
        with patch.object(M, 'VM') as vm, patch.object(M, 'BOOT_DEADLINE', None), patch.object(M.time, 'monotonic', return_value=100):
            original = vm.wait_for_boot
            M.configure_boot_deadline()
            vm.wait_for_boot('process', 'first')
            vm.wait_for_boot('process', 'rotated', budget=30)
            self.assertEqual(M.BOOT_DEADLINE, 1000)
            self.assertEqual([call.kwargs['budget'] for call in original.call_args_list], [900, 30])

    def test_private_census_retains_exact_drift_and_never_filters_boot_names(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(M, 'VM') as vm:
            paths = tuple(Path(directory)/name for name in ('before.json', 'after.json'))
            original = vm.snapshot
            original.side_effect = [{'services': b'ps\nctfconv\nmake\nsh\n', 'other': b'not part of this diagnostic'},
                                    {'services': b'ps\n', 'other': b'not part of this diagnostic'}]
            with patch.object(M, 'CENSUS_PRIVATE', paths):
                M.configure_snapshots()
                before, after = vm.snapshot('fixture'), vm.snapshot('fixture')
                self.assertNotEqual(before['services'], after['services'])
                self.assertEqual(original.call_count, 2)
                self.assertEqual(before['services'], b'ctfconv\nmake\nps\nsh\n')
                for path in paths:
                    value = json.loads(path.read_text())
                    self.assertEqual(set(value), {'raw', 'canonical', 'canonical_sha256'})
                    self.assertNotIn('not part of this diagnostic', path.read_text())
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                value = receipt(); value['observation_snapshot_unchanged'] = before == after
                self.assertFalse(M.qualified(value))

    def test_native_checklist_matches_independent_executable(self):
        source = (ROOT / 'internal/readcheck/named_checks.go').read_text()
        for name in M.CHECKS: self.assertIn('"' + name + '"', source)
        provenance = json.loads((ROOT / 'internal/readcheck/fixtures/provenance.json').read_text())['service_checks']
        self.assertEqual(provenance['source_revision'], '211d224c74da5a59ee69a24d17b23df0f2eda845')
        self.assertEqual(provenance['license'], 'BSD-3-Clause')
        path = ROOT / 'internal/readcheck/fixtures/service-checks-v1-examples.json'
        self.assertEqual(M.digest(path), provenance['sha256'])
        self.assertEqual(len(json.loads(path.read_text())['fixtures']), 18)
