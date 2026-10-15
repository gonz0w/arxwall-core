# SPDX-License-Identifier: BSD-3-Clause
"""Authority evidence cannot be promoted from partial, ambiguous or raw frames."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_ntpd', Path(__file__).resolve().parents[1] / 'native-ntpd.py')
NTP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NTP)


def vector(uid=0):
    return {'version': 1, 'identity': uid, 'supplementary_groups': 0,
            'socket': {'present': True, 'safe_ancestry': True, 'uid': 0, 'gid': 0,
                       'mode': 0o660, 'device': 1, 'inode': 17},
            'connection': {'outcome': 'connected' if uid == 0 else 'denied',
                           'errno': 0 if uid == 0 else 13, 'peer_observed': uid == 0,
                           'peer_uid': 0 if uid == 0 else -1, 'peer_gid': 0 if uid == 0 else -1},
            'command': {'status': 'completed', 'exit': 0 if uid == 0 else 1, 'signal': 0,
                        'stdout_hex': b'private native reply\n'.hex(), 'stderr_hex': '', 'owned_cleanup': True}}


def encoded(value):
    return json.dumps(value).encode() + b'\n'


def receipt():
    result = {'kind': NTP.KIND, 'source_revision': 'a'*40, 'working_tree_dirty': False, 'ntpd_authority_research_passed': True,
            'ntpd_native_profile_verified': True,
            'ntpd_same_endpoint': True, 'ntpd_functional_health_qualified': False, 'ntpd_refusals': 4,
            'ntpd_capture_selftest': dict(NTP.SELFTEST), 'observation_snapshot_unchanged': True,
            'bootstrap_key_rejected': True, 'vm_teardown': True, 'baseline_unchanged': True,
            'ntpd_authority': {'root': NTP.public_observation(vector()),
                               'collector': NTP.public_observation(vector(65534))},
            'snapshots': {key: {'unchanged': True, 'before_sha256': 'a'*64, 'after_sha256': 'a'*64} for key in
                          ('config-files', 'pf-rules', 'forwarding', 'routes', 'services', 'ntpd-files')}}
    result['snapshots']['routes']['topology_unchanged'] = True
    return result


class NTPResearchTests(unittest.TestCase):
    def test_native_census_is_canonicalized_without_filtering_names(self):
        self.assertEqual(NTP.canonical_names(b'ps\nntpd\nntpd\nsort\n'), b'ntpd\nps\nsort\n')
        self.assertEqual(NTP.canonical_names(b' ntpd\nntpd\n'), b' ntpd\nntpd\n')
        for value in (b'', b'ps', b'ps\n\n', b'bad\x00name\n', b'bad\xff\n', b'x'*4097+b'\n', b'x\n'*16385):
            with self.assertRaises(ValueError):
                NTP.canonical_names(value)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'snapshots.json'
            raw = {'services': b'ps\nntpd\nntpd\n', 'other': b'private snapshot\n'}
            with patch.object(NTP, 'SNAPSHOT_PRIVATE', path), patch.object(NTP.VM, 'snapshot', return_value=raw.copy()):
                self.assertEqual(NTP.private_snapshot(Path('/fixture'))['services'], b'ntpd\nps\n')
                self.assertIn('private snapshot', path.read_text())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_native_identity_peer_and_command_are_independent(self):
        for uid in (0, 65534):
            v = vector(uid)
            self.assertEqual(NTP.observation(encoded(v), uid), v)
            public = NTP.public_observation(v)
            self.assertNotIn('private native', str(public))
            self.assertNotIn('stdout_hex', public)
            self.assertNotIn('peer_uid', public)
            self.assertNotIn('inode', public)
            self.assertNotIn('health', public)
        absent = vector(65534)
        absent['socket'].update(present=False, uid=-1, gid=-1, mode=0, device=0, inode=0)
        absent['connection'].update(outcome='absent', errno=2)
        self.assertEqual(NTP.observation(encoded(absent), 65534), absent)
        # Successful utility exit is not reclassified as synchronization/health.
        denied = vector(65534)
        denied['command']['exit'] = 0
        self.assertEqual(NTP.observation(encoded(denied), 65534)['connection']['outcome'], 'denied')

    def test_partial_forged_and_oversized_observations_fail(self):
        changes = [lambda v: v.update(version=True), lambda v: v.update(identity=True),
                   lambda v: v.update(supplementary_groups=False), lambda v: v.update(extra='private'),
                   lambda v: v['socket'].update(safe_ancestry=False),
                   lambda v: v['socket'].update(uid=65534), lambda v: v['socket'].update(inode=True),
                   lambda v: v['connection'].update(peer_observed=False),
                   lambda v: v['connection'].update(errno=13),
                   lambda v: v['command'].update(signal=9),
                   lambda v: v['command'].update(owned_cleanup=1),
                   lambda v: v['command'].update(stdout_hex='gg'),
                   lambda v: v['command'].update(stdout_hex='0'),
                   lambda v: v['command'].update(stdout_hex='00'*65536, stderr_hex='00')]
        for change in changes:
            value = vector()
            change(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                NTP.observation(encoded(value), 0)
        for data in (encoded(vector()).rstrip(), b'{"version":1,"version":1}\n',
                     b'{}\n{}\n', b'x'*270001+b'\n'):
            with self.assertRaises(ValueError):
                NTP.observation(data, 0)

    def test_receipt_needs_all_native_preservation_and_cleanup_gates(self):
        valid = receipt()
        self.assertTrue(NTP.qualified(valid))
        for key in valid:
            changed = copy.deepcopy(valid)
            del changed[key]
            self.assertFalse(NTP.qualified(changed), key)
        for key in ('ntpd_authority_research_passed', 'ntpd_same_endpoint', 'bootstrap_key_rejected',
                    'vm_teardown', 'baseline_unchanged', 'observation_snapshot_unchanged', 'ntpd_native_profile_verified'):
            changed = copy.deepcopy(valid)
            changed[key] = 1
            self.assertFalse(NTP.qualified(changed), key)
        for key, value in (('version', True), ('owned_cleanup', 1), ('fixed_cases', 8), ('native_owned_group_absence', False)):
            changed = copy.deepcopy(valid)
            changed['ntpd_capture_selftest'][key] = value
            self.assertFalse(NTP.qualified(changed))
        changes = [lambda r: r.update(ntpd_functional_health_qualified=True),
                   lambda r: r['ntpd_authority']['collector'].update(identity='root'),
                   lambda r: r['ntpd_authority']['collector'].update(owned_command_group_cleanup=False),
                   lambda r: r['ntpd_authority']['collector'].update(peer_credentials_observed=True),
                   lambda r: r['ntpd_authority']['root'].update(stdout_captured_bytes=65537),
                   lambda r: r['snapshots']['ntpd-files'].update(unchanged=False, topology_unchanged=True),
                   lambda r: r['snapshots']['pf-rules'].update(after_sha256='b'*64),
                   lambda r: r['snapshots']['routes'].update(topology_unchanged=False),
                   lambda r: r['ntpd_authority']['root'].update(endpoint_present=False)]
        for change in changes:
            changed = copy.deepcopy(valid)
            change(changed)
            self.assertFalse(NTP.qualified(changed))

    def test_probe_publishes_only_complete_sanitized_results(self):
        answers = [(0, encoded(vector()), b''), (0, encoded(vector(65534)), b''),
                   (0, encoded(NTP.SELFTEST), b''), *[(1, b'', b'')]*4]
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory) / 'private.json'
            experiment = NTP.NTPExperiment()
            initial = {'source_sha256': {'selected': 'a'*64},
                       'ntpd_native_sha256': {'/usr/sbin/ntpctl': 'b'*64}}
            for fault in (None, 'stderr', 'refusal', 'source'):
                results = list(answers)
                if fault == 'stderr':
                    results[0] = (0, encoded(vector()), b'private diagnostic')
                if fault == 'refusal':
                    results[-1] = (0, b'', b'')
                report = copy.deepcopy(initial)
                sources = {'selected': ('c' if fault == 'source' else 'a')*64}
                with patch.object(NTP, 'PRIVATE', private), patch.object(experiment, 'source_hashes', return_value=sources), \
                        patch.object(NTP.VM, 'remote', side_effect=results), \
                        patch.object(NTP.VM, 'required', return_value=('b'*64+'\n').encode()):
                    if fault:
                        with self.assertRaises(ValueError):
                            experiment.probe(Path('/fixture'), report)
                        self.assertIs(report['ntpd_authority_research_passed'], False)
                    else:
                        experiment.probe(Path('/fixture'), report)
                        self.assertIs(report['ntpd_authority_research_passed'], True)
                        self.assertEqual(report['ntpd_refusals'], 4)
                    self.assertNotIn('private diagnostic', str(report))
                    self.assertNotIn('private native reply', str(report))
                    self.assertEqual(private.stat().st_mode & 0o777, 0o600)

    def test_symlinked_source_or_parent_cannot_stage_private_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in ('tools/native-ntpd.py', 'tools/native-ntpd/probe.c',
                         'tools/native-spike.py', 'tools/tests/test_native_ntpd.py'):
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text('synthetic source\n')
            with patch.object(NTP, 'ROOT', root):
                self.assertEqual(len(NTP.source_files()), 4)
                probe = root / 'tools/native-ntpd/probe.c'
                probe.unlink()
                probe.symlink_to(root / 'private')
                with self.assertRaises(ValueError):
                    NTP.source_files()
                probe.unlink()
                probe.parent.rmdir()
                probe.parent.symlink_to(root / 'private-directory')
                with self.assertRaises(ValueError):
                    NTP.source_files()
