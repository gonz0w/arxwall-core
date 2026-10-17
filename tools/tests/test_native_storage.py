# SPDX-License-Identifier: BSD-3-Clause
"""Native scratch research requires exact results, source and isolation gates."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_storage', Path(__file__).resolve().parents[1] / 'native-storage.py')
STORAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STORAGE)
SOURCES = {'tools/native-storage/probe.c': 'b'*64, 'tools/native-storage.py': 'c'*64}


def vector():
    value = {'version': 1, 'identity': 65534, 'supplementary_groups': 0, 'filesystem': 'ffs',
             'block_size': 16384, 'mount_flags': 0, 'reader_refusals': 10,
             'remaining_entries': 1, 'power_loss_qualified': False, 'checkpoints': []}
    value.update({key: True for key in STORAGE.TRUE_FIELDS})
    for index, stage in enumerate(STORAGE.STAGES):
        record = (b'ARXWALL-STORAGE-EXPERIMENT-V1\nold\n' if index < 2
                  else b'ARXWALL-STORAGE-EXPERIMENT-V1\ncandidate\n').hex()
        value['checkpoints'].append({'stage': stage, 'before_kill_hex': record,
                                    'after_kill_hex': record, 'stopped_sigstop': True,
                                    'killed_sigkill': True, 'reaped': True})
    return value


def encoded(value):
    return json.dumps(value).encode() + b'\n'


def receipt():
    result = {'kind': STORAGE.KIND, 'source_revision': 'a'*40, 'working_tree_dirty': False,
              'source_sha256': dict(SOURCES), 'storage_observation': vector(),
              'storage_native_sha256': {p: 'a'*64 for p in STORAGE.NATIVE_FILES},
              'storage_entry_refusals': 2, 'storage_power_loss_qualified': False,
              'vm': {'os': 'OpenBSD', 'release': '7.9', 'arch': 'amd64',
                     'baseline_sha256': STORAGE.VM.PIN['qcow2_sha256'], 'acceleration': 'TCG',
                     'qemu': 'QEMU emulator version ' + STORAGE.VM.PIN['qemu_version'],
                     'cpu': STORAGE.VM.PIN['cpu'], 'memory_mib': STORAGE.VM.PIN['memory_mib'],
                     'network': 'isolated-user-network-loopback-ssh', 'host_mounts': False},
              'snapshots': {k: {'before_sha256': 'd'*64, 'after_sha256': 'd'*64, 'unchanged': True}
                            for k in STORAGE.VM.SNAPSHOTS}}
    result['snapshots']['routes']['topology_unchanged'] = True
    result['storage_native_sha256']['/home/arxwall-storage/probe.c'] = 'b'*64
    result.update({k: True for k in ('storage_profile_verified', 'storage_research_passed',
                                   'storage_final_record_independent', 'storage_scratch_removed',
                                   'bootstrap_key_rejected', 'observation_snapshot_unchanged',
                                   'vm_teardown', 'baseline_unchanged')})
    return result


class NativeStorageTests(unittest.TestCase):
    def test_exact_synthetic_frame_is_not_power_loss_or_guardian_evidence(self):
        self.assertEqual(vector(), STORAGE.observation(encoded(vector())))
        self.assertFalse(STORAGE.observation(encoded(vector()))['power_loss_qualified'])

    def test_partial_reordered_unreaped_or_wrong_record_checkpoints_fail(self):
        for index in range(4):
            for key, bad in (('stage', 'wrong'), ('before_kill_hex', '00'),
                             ('after_kill_hex', '00'), ('stopped_sigstop', False),
                             ('killed_sigkill', 1), ('reaped', False)):
                value = vector(); value['checkpoints'][index][key] = bad
                with self.subTest(index=index, key=key), self.assertRaises(ValueError):
                    STORAGE.observation(encoded(value))
        for rows in ([], vector()['checkpoints'][:-1], list(reversed(vector()['checkpoints']))):
            value = vector(); value['checkpoints'] = rows
            with self.assertRaises(ValueError):
                STORAGE.observation(encoded(value))

    def test_bad_framing_duplicates_types_and_unknown_fields_fail(self):
        for data in (b'', encoded(vector())[:-1], b'x'*8193, b'\xff\n', b'[]\n',
                     b'{"version":1,"version":1}\n', b'['*2000+b'0'+b']'*2000+b'\n'):
            with self.subTest(data=data[:30]), self.assertRaises(ValueError):
                STORAGE.observation(data)
        changes = {'version': True, 'identity': 0, 'supplementary_groups': False,
                   'filesystem': 'tmpfs', 'block_size': 513, 'mount_flags': -1,
                   'reader_refusals': 9, 'remaining_entries': True, 'power_loss_qualified': 0,
                   'invented': True}
        changes.update({k: False for k in STORAGE.TRUE_FIELDS})
        for key, bad in changes.items():
            value = vector(); value[key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError):
                STORAGE.observation(encoded(value))

    def test_receipt_needs_every_source_isolation_cleanup_and_preservation_gate(self):
        good = receipt()
        with patch.object(STORAGE, 'current_source_hashes', return_value=dict(SOURCES)):
            self.assertTrue(STORAGE.qualified(good))
            for key in tuple(good):
                value = copy.deepcopy(good); value.pop(key)
                with self.subTest(missing=key):
                    self.assertFalse(STORAGE.qualified(value))
            for key in ('storage_research_passed', 'storage_scratch_removed', 'vm_teardown',
                        'baseline_unchanged', 'storage_final_record_independent', 'bootstrap_key_rejected'):
                value = copy.deepcopy(good); value[key] = 1
                self.assertFalse(STORAGE.qualified(value))
            for key, bad in (('host_mounts', True), ('acceleration', 'HVF'), ('release', '7.8')):
                value = copy.deepcopy(good); value['vm'][key] = bad
                self.assertFalse(STORAGE.qualified(value))
            for name in STORAGE.VM.SNAPSHOTS:
                value = copy.deepcopy(good)
                value['snapshots'][name]['topology_unchanged' if name == 'routes' else 'unchanged'] = False
                self.assertFalse(STORAGE.qualified(value))
            value = copy.deepcopy(good); value['source_sha256']['tools/native-storage/probe.c'] = 'e'*64
            self.assertFalse(STORAGE.qualified(value))
            value = copy.deepcopy(good); value['storage_native_sha256']['/home/arxwall-storage/probe.c'] = 'e'*64
            self.assertFalse(STORAGE.qualified(value))

    def test_source_closure_and_symlink_refusal(self):
        hashes = STORAGE.current_source_hashes()
        for key in ('tools/native-storage.py', 'tools/native-storage/probe.c',
                    'tools/native-spike.py', 'tools/native-vm.json', 'tools/native-spike/go/main.go'):
            self.assertIn(key, hashes)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'tools/native-storage').mkdir(parents=True)
            (root/'tools/native-storage.py').write_text('synthetic')
            (root/'tools/native-storage/probe.c').symlink_to(root/'tools/native-storage.py')
            with patch.object(STORAGE, 'ROOT', root), self.assertRaises(ValueError):
                STORAGE.source_files()

    def test_nonzero_native_exit_never_publishes_success(self):
        with tempfile.TemporaryDirectory() as directory:
            report = {}
            with patch.object(STORAGE, 'PRIVATE', Path(directory)/'private.json'), \
                    patch.object(STORAGE.VM, 'remote', return_value=(1, encoded(vector()), b'')), \
                    self.assertRaises(ValueError):
                STORAGE.StorageExperiment().probe(Path('/fixture'), report)
            self.assertNotIn('storage_research_passed', report)

    def test_snapshot_failure_identifies_exact_step_without_skipping_preservation(self):
        calls = []

        def required(config, script, timeout):
            calls.append((script, timeout))
            if len(calls) == 3:
                raise ValueError('synthetic preservation failure')
            return b'synthetic snapshot'

        with tempfile.TemporaryDirectory() as directory:
            progress = Path(directory)/'progress.json'
            with patch.object(STORAGE, 'SNAPSHOT_PROGRESS', progress), \
                    patch.object(STORAGE.VM, 'required', side_effect=required), \
                    self.assertRaises(ValueError):
                STORAGE.storage_snapshot(Path('/fixture'))
            expected = list(STORAGE.VM.SNAPSHOTS)
            self.assertEqual({'active_step': expected[2], 'completed_steps': expected[:2]},
                             json.loads(progress.read_text()))
            self.assertEqual([(v, 60) for v in list(STORAGE.VM.SNAPSHOTS.values())[:3]], calls)
