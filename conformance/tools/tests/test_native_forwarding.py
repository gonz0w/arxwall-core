# SPDX-License-Identifier: BSD-3-Clause
"""Refuse false forwarding receipts, alternate paths and missing preservation."""
import importlib.util
import copy
import json
from pathlib import Path
import tempfile
import subprocess
import os
import sys
import threading
import concurrent.futures
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_forwarding', Path(__file__).resolve().parents[1] / 'native-forwarding.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


def result(mode='new4', count=1, connections=1, allowed=True):
    return {'version': 1, 'family': int(mode[-1]), 'mode': mode,
            'connections': connections if allowed else 0, 'exchanges': count if allowed else 0,
            'elapsed_ms': 60000 if mode.startswith('stream') else 1600,
            'max_echo_ms': 2 if allowed else 0, 'reason': 'none' if allowed else 'connect', 'passed': allowed}


def version(generation=7):
    return {'version': 1, 'scope': 'main-ruleset', 'generation': generation, 'queue_count': 0,
            'uid': 65534, 'gid': 65534, 'groups': 0, 'read_only': True,
            'close_on_exec': True, 'descriptor_closed': True}


class NativeForwardingTests(unittest.TestCase):
    def test_snapshot_batch_does_not_hide_an_early_read_failure(self):
        class VM:
            SNAPSHOTS = dict.fromkeys(NATIVE.SNAPSHOT_FIELDS[:5], 'printf fixture')
            SNAPSHOTS['config-files'] = 'printf first; false; printf false-pass'

            def required(self, config, script, timeout):
                completed = subprocess.run(['/bin/sh'], input=script.encode(), capture_output=True, timeout=timeout)
                if completed.returncode == 0 or b'false-pass' in completed.stdout:
                    raise AssertionError('shell swallowed an early snapshot read failure')
                raise ValueError('read failed')

        with self.assertRaises(ValueError):
            NATIVE.snapshot(VM(), None)

    def test_snapshot_batch_keeps_bytes_and_requires_all_ordered_bounded_fields(self):
        values = {field: (field + '\n').encode() for field in NATIVE.SNAPSHOT_FIELDS}
        values['services'] = b''
        values['pf-rules'] = 'label "synthetic café"\n\npf-status 1\nx\n'.encode()
        values['pf-status'] = b'Status: Enabled\nChecksum: 0x1234\n'

        def frame(fields):
            return b'ARXWALL-FWD-SNAPSHOT 1\n' + b''.join(
                key.encode() + b' ' + str(len(value)).encode() + b'\n' + value for key, value in fields)

        good = frame(values.items())
        self.assertEqual(NATIVE.snapshot_result(good), values)
        for bad in (good[:-1], good + b'junk', frame(list(values.items())[:-1]),
                    frame(reversed(list(values.items()))), frame([('services', b'')] + list(values.items())),
                    good.replace(b'config-files 13\n', b'config-files 013\n', 1),
                    good.replace(b'config-files 13\n', b'config-files 65537\n', 1), b'x' * 524289):
            with self.assertRaises(ValueError):
                NATIVE.snapshot_result(bad)
        calls = []

        class VM:
            SNAPSHOTS = dict.fromkeys(NATIVE.SNAPSHOT_FIELDS[:5], 'printf fixture')

            def required(self, config, script, timeout):
                calls.append(script)
                return good

        actual = NATIVE.snapshot(VM(), None)
        expected = dict(values); expected.pop('pf-status'); expected['pf-checksum'] = b'0x1234'
        self.assertEqual(actual, expected)
        self.assertEqual(len(calls), 1)

    def test_stream_launch_waits_for_echo_readiness_and_never_retries_failure(self):
        ready = []
        launches = []

        class Pool:
            def submit(self, operation, vm, config, family, event):
                if family == 6 and ready != [4]:
                    raise AssertionError('second handshake preceded first echo')
                launches.append(family)
                event.set()
                return object()

        class Event:
            def set(self):
                self.family = launches[-1]

            def wait(self, timeout):
                ready.append(self.family)
                return True

        with patch.object(NATIVE.threading, 'Event', Event):
            self.assertEqual(set(NATIVE.start_streams(None, None, Pool())), {4, 6})
        self.assertEqual(ready, [4, 6])
        self.assertEqual(launches, [4, 6])
        launches.clear(); ready.clear()
        with patch.object(NATIVE.threading.Event, 'wait', return_value=False):
            with self.assertRaises(ValueError):
                NATIVE.start_streams(None, None, Pool())
        self.assertEqual(launches, [4])

    def test_stream_readiness_requires_exact_first_echo_not_process_start_or_exit(self):
        good = {'version': 1, 'family': 4, 'ready': True, 'connections': 1, 'exchanges': 1}
        NATIVE.stream_ready(json.dumps(good).encode(), 4)
        for key, value in [('family', 6), ('version', True), ('ready', 1), ('connections', 0),
                           ('exchanges', 0), ('connections', True)]:
            with self.assertRaises(ValueError):
                NATIVE.stream_ready(json.dumps(good | {key: value}).encode(), 4)
        for output in (b'{}', b'[]', b'{"ready":true,"ready":true}', b'x' * 1025):
            with self.assertRaises(ValueError):
                NATIVE.stream_ready(output, 4)

    def test_stream_channel_announces_readiness_before_complete_valid_final_receipt(self):
        class VM:
            def environment(self):
                return dict(os.environ)

            def stop(self, process):
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)

        first = json.dumps({'version': 1, 'family': 4, 'ready': True, 'connections': 1, 'exchanges': 1})
        final = json.dumps(result('stream4', 600))
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'private-log'
            ready = threading.Event()
            program = 'import time; print(' + repr(first) + ',flush=True); time.sleep(.3); print(' + repr(final) + ')'
            with patch.object(NATIVE, 'peer_command', return_value=([sys.executable, '-c', program], log)):
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(NATIVE.stream_peer, VM(), Path(directory), 4, ready)
                    self.assertTrue(ready.wait(2))
                    self.assertFalse(future.done())
                    self.assertEqual(future.result(timeout=3), result('stream4', 600))
            ready.clear()
            program = 'print(' + repr(final) + ')'
            with patch.object(NATIVE, 'peer_command', return_value=([sys.executable, '-c', program], log)):
                with self.assertRaises(ValueError):
                    NATIVE.stream_peer(VM(), Path(directory), 4, ready)
            self.assertFalse(ready.is_set())

    def test_pf_version_zero_is_present_but_bad_scope_credentials_or_types_fail(self):
        for generation in (0, 7, 0xffffffff):
            self.assertEqual(NATIVE.pf_version_result(0, json.dumps(version(generation)).encode()), version(generation))
        for key, value in [('generation', None), ('generation', True), ('generation', -1),
                           ('generation', 0x100000000), ('scope', 'all-anchors'), ('queue_count', 1),
                           ('queue_count', False), ('uid', 0), ('gid', 32767), ('groups', 1),
                           ('read_only', 1), ('close_on_exec', False), ('descriptor_closed', False), ('version', True)]:
            with self.assertRaises(ValueError):
                NATIVE.pf_version_result(0, json.dumps(version() | {key: value}).encode())
        for output in [b'[]', b'{}', b'{"generation":1,"generation":1}', b'{}' * 1024]:
            with self.assertRaises(ValueError):
                NATIVE.pf_version_result(0, output)
        with self.assertRaises(ValueError):
            NATIVE.pf_version_result(1, json.dumps(version()).encode())

    def test_pf_read_ticket_and_checksum_cannot_fake_reload_or_window_continuity(self):
        report = self.report()
        self.assertTrue(NATIVE.qualified(report))
        # A fresh allocated reader ticket on every read cannot qualify as a version.
        controls = copy.deepcopy(report['pf_version_controls'])
        for i, key in enumerate(('before', 'repeat', 'after_reads', 'after_reload', 'reload_repeat')):
            controls[key] = version(i)
        self.assertFalse(NATIVE.qualified(report | {'pf_version_controls': controls}))
        # Equal text/checksums do not turn a failed reload contrast into success.
        controls = copy.deepcopy(report['pf_version_controls'])
        controls['after_reload'] = controls['reload_repeat'] = version()
        self.assertFalse(NATIVE.qualified(report | {'pf_version_controls': controls}))
        window = {'before': version(8), 'after': version(9)}
        self.assertFalse(NATIVE.qualified(report | {'pf_version_window': window}))
        self.assertFalse(NATIVE.qualified(report | {'pf_version_window': {'before': version(9), 'after': version(9)}}))
        for key in report['pf_version_controls']:
            controls = copy.deepcopy(report['pf_version_controls']); controls.pop(key)
            self.assertFalse(NATIVE.qualified(report | {'pf_version_controls': controls}))
        for phase in ('reads', 'reload'):
            for field in ('pf-rules', 'pf-checksum'):
                controls = copy.deepcopy(report['pf_version_controls'])
                controls['snapshots'][phase][field]['after_sha256'] = 'b' * 64
                self.assertFalse(NATIVE.qualified(report | {'pf_version_controls': controls}))
        for key in ('pf_version_controls', 'pf_version_window'):
            incomplete = copy.deepcopy(report); incomplete.pop(key)
            self.assertFalse(NATIVE.qualified(incomplete))
        # Historical peer-only schema 1 receipts never establish this new gate.
        self.assertFalse(NATIVE.qualified(report | {'schema': 1,
                        'kind': 'native-forwarding-peer-fixture-not-management-failure-acceptance'}))

    def test_exact_echo_and_connection_counts_not_exit_zero_qualify(self):
        for mode, count, connections in [('new4', 1, 1), ('stream6', 600, 1), ('burst4', 32, 32)]:
            v = result(mode, count, connections)
            self.assertEqual(NATIVE.peer_result(0, json.dumps(v).encode(), mode, count, connections), v)
            for key, value in [('exchanges', count - 1), ('connections', connections + 1), ('passed', 1),
                               ('reason', 'connect'), ('family', 3), ('elapsed_ms', True), ('version', True),
                               ('max_echo_ms', 3001)]:
                with self.assertRaises(ValueError):
                    NATIVE.peer_result(0, json.dumps(v | {key: value}).encode(), mode, count, connections)
            with self.assertRaises(ValueError):
                NATIVE.peer_result(1, json.dumps(v).encode(), mode, count, connections)
        with self.assertRaises(ValueError):
            NATIVE.peer_result(0, json.dumps(result('stream4', 600) | {'elapsed_ms': 20}).encode(), 'stream4', 600)
        for output in [b'[]', b'{}', b'{"version":1,"version":2}', b'{}' * 2048]:
            with self.assertRaises(ValueError):
                NATIVE.peer_result(0, output, 'new4')

    def test_denial_needs_connection_failure_not_echo_failure_or_empty_output(self):
        v = result('deny6', allowed=False)
        self.assertEqual(NATIVE.peer_result(1, json.dumps(v).encode(), 'deny6', allowed=False), v)
        for key, value in [('reason', 'echo'), ('connections', 1), ('exchanges', 1), ('passed', True)]:
            with self.assertRaises(ValueError):
                NATIVE.peer_result(1, json.dumps(v | {key: value}).encode(), 'deny6', allowed=False)

    def test_permanent_neighbours_cover_ula_and_scoped_link_local_and_refuse_drift(self):
        class VM:
            def __init__(self, corrupt=None):
                self.corrupt = corrupt
                self.rows = []

            def required(self, config, script, timeout=None):
                if script == '/usr/sbin/ndp -an':
                    rows = list(self.rows)
                    if self.corrupt == 'temporary':
                        rows[0] = rows[0].replace('permanent', '10s')
                    elif self.corrupt == 'missing':
                        rows.pop()
                    elif self.corrupt == 'duplicate':
                        rows.append(rows[0])
                    elif self.corrupt == 'mac':
                        rows[0] = rows[0].replace('52:54:', '00:00:')
                    return ('\n'.join(rows) + '\n').encode()
                self.rows = []
                for line in script.splitlines():
                    if line.startswith('/usr/sbin/ndp -s '):
                        _, _, address, mac = line.split()
                        interface = address.split('%')[1] if '%' in address else (
                            'vio2' if config == 'gateway' and ':2::' in address else 'vio1')
                        self.rows.append(f'{address} {mac} {interface} permanent R')
                return b''

        for role, count in [('gateway', 4), ('source', 2), ('destination', 2)]:
            vm = VM()
            NATIVE.prepare_neighbours(vm, role, role)
            self.assertEqual(len(vm.rows), count)
            self.assertEqual(sum('%vio' in row for row in vm.rows), count // 2)
            with patch.object(vm, 'required', wraps=vm.required) as read:
                NATIVE.verify_neighbours(vm, role, role)
                self.assertEqual([call.args[1] for call in read.call_args_list], ['/usr/sbin/ndp -an'])
            for bad in ('temporary', 'missing', 'duplicate', 'mac'):
                with self.assertRaises(ValueError):
                    NATIVE.prepare_neighbours(VM(bad), role, role)
        with self.assertRaises(ValueError):
            NATIVE.prepare_neighbours(VM(), None, 'unowned')

    def test_routes_are_added_only_after_permanent_neighbours_are_verified(self):
        class VM:
            def __init__(self): self.calls = []
            def required(self, config, script, *args, **kwargs):
                self.calls.append(script)
                return b'Status: Enabled\n'
        for role in NATIVE.ROLES:
            vm = VM()
            def verify(vm, config, role): vm.calls.append('verified-permanent-neighbours')
            with patch.object(NATIVE, 'prepare_neighbours', verify):
                NATIVE.prepare_network(vm, None, role)
            route_calls = [i for i, command in enumerate(vm.calls) if '/sbin/route add' in command]
            if role == 'gateway': self.assertEqual(route_calls, [])
            else:
                self.assertEqual(len(route_calls), 1)
                self.assertGreater(route_calls[0], vm.calls.index('verified-permanent-neighbours'))
                self.assertIn('route add -inet6', vm.calls[route_calls[0]])
            vm.calls.clear()
            with patch.object(NATIVE, 'prepare_neighbours', side_effect=ValueError('not permanent')):
                with self.assertRaises(ValueError): NATIVE.prepare_network(vm, None, role)
            self.assertFalse(any('/sbin/route add' in command for command in vm.calls))

    def test_only_owned_point_to_point_links_no_host_network_backend(self):
        with tempfile.TemporaryDirectory(prefix='fwd-') as directory:
            root = Path(directory)
            gateway = NATIVE.network_args('gateway', root)
            source = NATIVE.network_args('source', root)
            destination = NATIVE.network_args('destination', root)
            self.assertEqual(gateway.count('-netdev'), 2)
            self.assertEqual(source.count('-netdev'), 1)
            self.assertEqual(destination.count('-netdev'), 1)
            self.assertIn('source.sock', ' '.join(source))
            self.assertNotIn('destination.sock', ' '.join(source))
            self.assertIn('destination.sock', ' '.join(destination))
            self.assertNotIn('source.sock', ' '.join(destination))
            for args in [gateway, source, destination]:
                for net in [args[i + 1] for i, x in enumerate(args) if x == '-netdev']:
                    self.assertTrue(net.startswith('stream,'))
                    self.assertIn('addr.type=unix', net)
                    self.assertNotIn('hostfwd', net)
                    self.assertNotIn('addr.host', net)
            with self.assertRaises(ValueError):
                NATIVE.network_args('source,tap', root)
            with self.assertRaises(ValueError):
                NATIVE.network_args('gateway', root / ('x' * 100))

    def report(self):
        report = dict.fromkeys(NATIVE.FLAGS, True)
        report.update(schema=2, profile='openbsd-7.9-amd64',
                      kind='native-forwarding-main-ruleset-version-not-management-failure-acceptance',
                      product_failure_tests_executed=False, guests=dict.fromkeys(NATIVE.ROLES, {}), traffic={})
        report['pf_version_controls'] = {key: version() for key in ('before', 'repeat', 'after_reads')}
        report['pf_version_controls'].update(after_reload=version(8), reload_repeat=version(8))
        same = {'before_sha256': 'a' * 64, 'after_sha256': 'a' * 64, 'unchanged': True}
        report['pf_version_controls']['snapshots'] = {
            phase: {field: dict(same) for field in ('pf-rules', 'pf-checksum')} for phase in ('reads', 'reload')}
        report['pf_version_window'] = {'before': version(8), 'after': version(8)}
        for family in (4, 6):
            for prefix, count, connections, allowed in [('localdeny', 1, 1, True), ('new', 1, 1, True),
                                                       ('deny', 1, 1, False), ('forwarding-off', 1, 1, False),
                                                       ('recovered', 1, 1, True), ('stream', 600, 1, True), ('burst', 32, 32, True)]:
                mode = ('new' if prefix in ('forwarding-off', 'recovered') else prefix) + str(family)
                report['traffic'][prefix + str(family)] = result(mode, count, connections, allowed)
        return report

    def test_all_families_controls_streams_and_preservation_flags_are_mandatory(self):
        self.assertTrue(NATIVE.qualified(self.report()))
        for flag in NATIVE.FLAGS:
            report = self.report(); report.pop(flag)
            self.assertFalse(NATIVE.qualified(report))
            self.assertFalse(NATIVE.qualified(self.report() | {flag: 1}))
        for key in self.report()['traffic']:
            report = self.report(); report['traffic'].pop(key)
            self.assertFalse(NATIVE.qualified(report))
        report = self.report(); report['traffic']['stream4']['connections'] = 2
        self.assertFalse(NATIVE.qualified(report))
        self.assertFalse(NATIVE.qualified(self.report() | {'product_failure_tests_executed': True}))
