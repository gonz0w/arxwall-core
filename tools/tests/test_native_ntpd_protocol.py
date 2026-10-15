# SPDX-License-Identifier: BSD-3-Clause
"""Independent status grammar, bracket, release-input and receipt regressions."""
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('ntpd_protocol', Path(__file__).resolve().parents[1] / 'native-ntpd-protocol.py')
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)


def native(**changes):
    status = {'synced': False, 'stratum': 0, 'peers': 3, 'valid_peers': 0, 'sensors': 0,
              'valid_sensors': 0, 'constraints': True, 'median_set': False,
              'constraint_errors': 0, 'clock_offset_ms': 0.0}
    status.update(changes)
    return {'version': 1, 'identity': 65534, 'groups': 0, 'peer_root_pair': True,
            'locked_unveil_stdio': True, 'status': status}


TEXT = b'0/3 peers valid, constraints configured but none available, clock unsynced\n'


class ProtocolTests(unittest.TestCase):
    def test_complete_release_text_variants_and_bounds(self):
        cases = [TEXT, b'no peers and no sensors configured\nclock unsynced\n',
                 b'2/3 peers valid, 1/1 sensors valid, clock synced, stratum 15\n',
                 b'1/2 sensors valid, constraint offset -1s (2 errors), clock unsynced, clock offset is -0.001ms\n',
                 b'1/1 peers valid, constraint offset 0s, clock synced, stratum 1\n',
                 b'constraints configured but none available, no peers and no sensors configured\nclock unsynced\n']
        for value in cases:
            with self.subTest(value=value):
                P.parse_text(value)
        for value in (TEXT.rstrip(), TEXT+b'private extra\n', TEXT.replace(b'0/3', b'4/3'),
                      TEXT.replace(b'0/3', b'00/3'), TEXT.replace(b'0/3', b'0/0'),
                      TEXT.replace(b'0/3', b'0/2147483648'), b'clock unsynced\n',
                      cases[1].replace(b'clock unsynced', b'clock synced, stratum 0'),
                      cases[2].replace(b'stratum 15', b'stratum 16'),
                      cases[3].replace(b'2 errors', b'0 errors'),
                      cases[3].replace(b'-0.001', b'NaN'),
                      cases[3].replace(b'-1s', b'9223372036854775808s'),
                      b'x'*4097+b'\n', b'x\n'*65, TEXT.replace(b'peers', b'pe\x00ers')):
            with self.subTest(value=value[:80]), self.assertRaises(ValueError):
                P.parse_text(value)

    def test_native_identity_and_typed_status_cannot_be_forged(self):
        v = native()
        self.assertEqual(P.native_frame(json.dumps(v).encode()+b'\n'), v)
        changes = [lambda v: v.update(identity=True), lambda v: v.update(groups=False),
                   lambda v: v.update(peer_root_pair=1), lambda v: v.update(locked_unveil_stdio=False),
                   lambda v: v['status'].update(synced=1), lambda v: v['status'].update(valid_peers=4),
                   lambda v: v['status'].update(peers=True), lambda v: v['status'].update(clock_offset_ms=float('nan')),
                   lambda v: v['status'].update(clock_offset_ms=True),
                   lambda v: v['status'].update(stratum=16), lambda v: v['status'].update(synced=True, stratum=0)]
        for change in changes:
            v = native()
            change(v)
            with self.assertRaises(ValueError):
                P.native_frame(json.dumps(v).encode()+b'\n')

    def test_independent_brackets_require_selected_facts_and_honest_rounding(self):
        before, after = native(), native()
        text = P.parse_text(TEXT)
        self.assertTrue(P.agrees(before, text, after))
        for key, value in (('synced', True), ('peers', 4), ('valid_peers', 1), ('sensors', 1),
                           ('constraints', False), ('median_set', True)):
            changed = native(**{key: value})
            self.assertFalse(P.agrees(before, text, changed), key)
        a, b = native(clock_offset_ms=-0.0012), native(clock_offset_ms=-0.0008)
        rounded = dict(text, clock_offset_ms=-0.001)
        self.assertTrue(P.agrees(a, rounded, b))
        self.assertFalse(P.agrees(a, dict(text, clock_offset_ms=0.001), b))
        synced = native(synced=True, stratum=2)
        sync_text = P.parse_text(TEXT.replace(b'clock unsynced', b'clock synced, stratum 2'))
        self.assertTrue(P.agrees(synced, sync_text, synced))
        self.assertFalse(P.agrees(synced, dict(sync_text, stratum=3), synced))

    def test_receipt_needs_every_gate_and_preservation_hash(self):
        r = {'kind': P.KIND, 'working_tree_dirty': False, 'source_revision': 'a'*40,
             'release_source_pins': P.SOURCE.PIN, 'ntpd_status_observed': 'unsynchronized',
             'ntpd_protocol_refusals': 4, 'ntpd_protocol_fixed_utility_exit': 0,
             'ntpd_protocol_selftest': dict(P.SELFTEST),
             'snapshots': {k: {'unchanged': True, 'before_sha256': 'a'*64, 'after_sha256': 'a'*64}
                           for k in ('config-files', 'pf-rules', 'forwarding', 'routes', 'services', 'ntpd-files')}}
        r['snapshots']['routes']['topology_unchanged'] = True
        r['source_sha256'] = dict.fromkeys(P.SOURCE_KEYS, 'a'*64)
        r['ntpd_protocol_native_sha256'] = dict.fromkeys(P.NATIVE_KEYS, 'a'*64)
        for name in ('ntpd.h', 'ntp.h', 'log.h'):
            r['ntpd_protocol_native_sha256']['/home/arxwall-ntpd-protocol/' + name] = P.SOURCE.PIN['files']['usr.sbin/ntpd/' + name]
        r['ntpd_protocol_native_sha256']['/usr/include/imsg.h'] = P.SOURCE.PIN['files']['lib/libutil/imsg.h']
        r['ntpd_protocol_native_sha256']['/etc/signify/openbsd-79-base.pub'] = P.SOURCE.PIN['public_key_sha256']
        gates = ('ntpd_native_profile_verified', 'release_manifest_native_signature_verified',
                 'release_installed_imsg_and_manual_match', 'ntpd_protocol_passed', 'ntpd_native_bracket_agreement',
                 'ntpd_root_connect_permanent_drop_stdio_reply', 'ntpd_protocol_native_inputs_unchanged', 'observation_snapshot_unchanged',
                 'bootstrap_key_rejected', 'vm_teardown', 'baseline_unchanged')
        for key in gates:
            r[key] = True
        self.assertTrue(P.qualified(r))
        for key in r:
            bad = copy.deepcopy(r)
            del bad[key]
            self.assertFalse(P.qualified(bad), key)
        for key in gates:
            bad = copy.deepcopy(r)
            bad[key] = 1
            self.assertFalse(P.qualified(bad), key)
        changes = [lambda r: r['snapshots']['services'].update(after_sha256='b'*64),
                   lambda r: r['snapshots']['ntpd-files'].update(unchanged=False, topology_unchanged=True),
                   lambda r: r['ntpd_protocol_selftest'].update(actual_right_send=1),
                   lambda r: r['ntpd_protocol_selftest'].update(transport_cases=18),
                   lambda r: r['release_source_pins'].update(release='current'),
                   lambda r: r.update(ntpd_protocol_fixed_utility_exit=False),
                   lambda r: r['source_sha256'].pop('tools/ntpd-source.json'),
                   lambda r: r['ntpd_protocol_native_sha256'].update({'/usr/include/imsg.h': 'b'*64})]
        for change in changes:
            bad = copy.deepcopy(r)
            change(bad)
            self.assertFalse(P.qualified(bad))

    def test_only_complete_regular_release_members_are_read(self):
        name = 'usr.sbin/ntpd/ntpd.h'
        data = b'public synthetic header\n'
        for fault in (None, 'duplicate', 'link', 'hash', 'missing'):
            with tempfile.TemporaryDirectory() as directory:
                archive = Path(directory)/'src.tar.gz'
                with tarfile.open(archive, 'w:gz') as out:
                    other = tarfile.TarInfo('../../private')
                    other.type = tarfile.SYMTYPE
                    other.linkname = '/private'
                    out.addfile(other)
                    if fault != 'missing':
                        member = tarfile.TarInfo(name)
                        member.size = len(data)
                        if fault == 'link':
                            member.type = tarfile.SYMTYPE
                            member.linkname = '/private'
                            out.addfile(member)
                        else:
                            out.addfile(member, io.BytesIO(data))
                            if fault == 'duplicate':
                                out.addfile(member, io.BytesIO(data))
                pin = {'archive_sha256': P.SOURCE.digest(archive),
                       'files': {name: ('f'*64 if fault == 'hash' else hashlib.sha256(data).hexdigest())}}
                with patch.object(P.SOURCE, 'PIN', pin):
                    if fault:
                        with self.assertRaises(ValueError):
                            P.SOURCE.selected(archive)
                    else:
                        self.assertEqual(P.SOURCE.selected(archive), {name: data})
                    with self.assertRaises(ValueError):
                        P.SOURCE.verify(archive, '0'*64)
                self.assertFalse((Path(directory)/'private').exists())

    def test_source_symlinks_and_corrupt_cache_refuse_before_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            all_names = ('tools/native-ntpd.py', 'tools/native-ntpd/probe.c', 'tools/native-spike.py',
                         'tools/tests/test_native_ntpd.py', 'tools/native-ntpd-protocol.py',
                         'tools/native-ntpd-protocol/probe.c', 'tools/ntpd-source.py', 'tools/ntpd-source.json',
                         'tools/tests/test_native_ntpd_protocol.py')
            for name in all_names:
                p = root/name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('synthetic\n')
            with patch.object(P, 'ROOT', root), patch.object(P.NTP, 'ROOT', root):
                self.assertEqual(len(P.source_files()), 9)
                file = root/'tools/native-ntpd-protocol/probe.c'
                file.unlink()
                file.symlink_to(root/'private')
                with self.assertRaises(ValueError):
                    P.source_files()
            cache = root/'cache'
            cache.mkdir()
            (cache/'src.tar.gz').write_bytes(b'corrupt')
            with patch.object(P.SOURCE, 'CACHE', cache), patch.object(P.SOURCE.urllib.request, 'urlopen') as fetch:
                with self.assertRaises(ValueError):
                    P.SOURCE.fetch()
                fetch.assert_not_called()
