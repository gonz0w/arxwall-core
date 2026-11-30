# SPDX-License-Identifier: BSD-3-Clause
"""Refuse scope substitution, skipped session checks and incomplete outage flows."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import test_native_forwarding as PEER
import test_native_forwarding_core as CORE_FIXTURE

SPEC = importlib.util.spec_from_file_location('native_forwarding_console', Path(__file__).resolve().parents[1] / 'native-forwarding-console.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


def receipt(stage):
    return {'version': 1, 'stage': stage, 'checks': NATIVE.CHECKS[stage]}


class ConsoleForwardingTests(unittest.TestCase):
    def report(self):
        value = CORE_FIXTURE.CoreForwardingTests().report()
        for key in ('core_control', 'core_event_order', 'core_controller_stopped'):
            value.pop(key)
        value.update(schema=4, kind=NATIVE.KIND,
                     product_failure_scope=['console-sigkill-explicit-restart-session-invalidation'],
                     revisions={'core': 'a'*40, 'console': 'b'*40, 'conformance': 'c'*40},
                     console_controller_stopped=True, console_control=[receipt(stage) for stage in NATIVE.CHECKS],
                     console_event_order=list(NATIVE.EVENTS), console_binary_sha256='a'*64,
                     console_controller_sha256='b'*64)
        for family in (4, 6):
            value['traffic'][f'console-outage-burst{family}'] = value['traffic'].pop(f'core-outage-burst{family}')
        for family in (4, 6):
            value['traffic'][f'stream{family}'] = PEER.result(f'long{family}', 1800, 1) | {'elapsed_ms': 198000}
        return value

    def test_only_console_session_failure_scope_with_complete_native_receipt_qualifies(self):
        self.assertTrue(NATIVE.qualified(self.report()))
        for key in ('console_control', 'console_event_order', 'console_controller_stopped', 'console_binary_sha256',
                    'console_controller_sha256', 'revisions', 'core_native_build', 'snapshots'):
            value = self.report(); value.pop(key)
            self.assertFalse(NATIVE.qualified(value))
        for key, change in [('schema', True), ('console_controller_stopped', 1),
                            ('product_failure_tests_executed', False), ('revisions', ['core', 'console', 'conformance']),
                            ('snapshots', list(NATIVE.FORWARDING.ROLES)),
                            ('product_failure_scope', ['core-sigkill-explicit-restart']),
                            ('console_control', [receipt('ready')]*4), ('console_event_order', []),
                            ('console_binary_sha256', 'not-a-hash')]:
            self.assertFalse(NATIVE.qualified(self.report() | {key: change}))
        for key in self.report()['traffic']:
            value = self.report(); value['traffic'].pop(key)
            self.assertFalse(NATIVE.qualified(value))
        value = self.report(); value['console_control'][2]['checks'] = ['same-console-listener-credential']
        self.assertFalse(NATIVE.qualified(value))
        value = self.report(); value['revisions'].pop('console')
        self.assertFalse(NATIVE.qualified(value))
        value = self.report(); value['core_native_build']['core_build_info'] = ['build CGO_ENABLED=0']
        self.assertFalse(NATIVE.qualified(value))
        self.assertFalse(NATIVE.qualified(CORE_FIXTURE.CoreForwardingTests().report()))
        value = self.report(); value['traffic']['stream4'] = PEER.result('stream4', 600, 1)
        self.assertFalse(NATIVE.qualified(value))
        value = self.report(); value['traffic']['stream4']['exchanges'] = 1799
        self.assertFalse(NATIVE.qualified(value))
        value = self.report(); value['traffic']['stream4']['elapsed_ms'] = 60000
        self.assertFalse(NATIVE.qualified(value))
        for field in self.report()['snapshots']['gateway']:
            value = self.report(); value['snapshots']['gateway'].pop(field)
            self.assertFalse(NATIVE.qualified(value))

    def test_console_ack_cannot_substitute_core_receipt_or_skip_session_denial(self):
        for stage in NATIVE.CHECKS:
            good = receipt(stage)
            self.assertEqual(NATIVE.CORE_DRIVER.control_result(json.dumps(good).encode(), stage, NATIVE.CHECKS), good)
            core = {'version': 1, 'stage': stage, 'checks': NATIVE.CORE_DRIVER.CHECKS[stage]}
            with self.assertRaises(ValueError):
                NATIVE.CORE_DRIVER.control_result(json.dumps(core).encode(), stage, NATIVE.CHECKS)
            for change in ({'version': True}, {'checks': []}, {'stage': 'unknown'}, {'session_cookie': 'private'}):
                with self.assertRaises(ValueError):
                    NATIVE.CORE_DRIVER.control_result(json.dumps(good | change).encode(), stage, NATIVE.CHECKS)

    def test_outage_flows_precede_console_restart_and_need_both_streams_active(self):
        log = []
        class Future:
            ended = False
            def done(self): return self.ended
        futures = {4: Future(), 6: Future()}
        value = {'console_event_order': [], 'traffic': {}}
        profile = NATIVE.ConsoleProfile()
        def send(command, stage, report):
            log.append(command); report['console_event_order'].append(stage)
        profile.send = send
        def peer(vm, config, mode, count, connections):
            log.append(mode); return PEER.result(mode, count, connections)
        with patch.object(NATIVE.FORWARDING, 'peer', peer):
            profile.window(None, {'source': None}, futures, value)
        self.assertEqual(log, ['kill', 'burst4', 'burst6', 'restart'])
        log.clear(); futures[6].ended = True
        with patch.object(NATIVE.FORWARDING, 'peer', peer):
            with self.assertRaises(ValueError):
                profile.window(None, {'source': None}, futures, value)
        self.assertEqual(log, ['kill'])

    def test_failure_execution_marker_follows_valid_kill_ack_only(self):
        profile = NATIVE.ConsoleProfile(); value = {}; profile.initialize(value)
        self.assertIs(value['product_failure_tests_executed'], False)
        class Pipe:
            def write(self, data): pass
            def flush(self): pass
        class Process:
            stdin = Pipe()
        profile.process = Process()
        with patch.object(profile, 'receive', side_effect=ValueError('missing kill acknowledgement')):
            with self.assertRaises(ValueError): profile.send('kill', 'killed', value)
        self.assertIs(value['product_failure_tests_executed'], False)
        with patch.object(profile, 'receive', return_value=receipt('killed')):
            profile.send('kill', 'killed', value)
        self.assertIs(value['product_failure_tests_executed'], True)

    def test_extended_window_requires_1800_real_echoes_and_retains_short_profile(self):
        good = PEER.result('long4', 1800, 1) | {'elapsed_ms': 198000}
        self.assertEqual(NATIVE.FORWARDING.peer_result(0, json.dumps(good).encode(), 'long4', 1800, 1), good)
        for change in ({'exchanges': 1799}, {'connections': 2}, {'elapsed_ms': 179999},
                       {'elapsed_ms': 240001}, {'max_echo_ms': 3001}, {'elapsed_ms': True}):
            with self.assertRaises(ValueError):
                NATIVE.FORWARDING.peer_result(0, json.dumps(good | change).encode(), 'long4', 1800, 1)
        with self.assertRaises(ValueError):
            NATIVE.FORWARDING.peer_result(0, json.dumps(good).encode(), 'long4', 600, 1)
        legacy = PEER.NativeForwardingTests().report()
        self.assertTrue(NATIVE.FORWARDING.qualified(legacy))
        legacy['traffic']['stream4'] = good
        self.assertFalse(NATIVE.FORWARDING.qualified(legacy))
