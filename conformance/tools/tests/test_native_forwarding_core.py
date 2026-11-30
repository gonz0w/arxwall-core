# SPDX-License-Identifier: BSD-3-Clause
"""Reject skipped actual failures, incomplete traffic and dishonest preservation."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import test_native_forwarding as FIXTURE

SPEC = importlib.util.spec_from_file_location('native_forwarding_core', Path(__file__).resolve().parents[1] / 'native-forwarding-core.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


def receipt(stage):
    return {'version': 1, 'stage': stage, 'checks': NATIVE.CHECKS[stage]}


class CoreForwardingTests(unittest.TestCase):
    def report(self):
        value = FIXTURE.NativeForwardingTests().report()
        value.update(schema=3, kind=NATIVE.KIND, product_failure_tests_executed=True,
                     product_failure_scope=['core-sigkill-explicit-restart'], core_controller_stopped=True,
                     core_control=[receipt(stage) for stage in NATIVE.CHECKS],
                     core_event_order=['ready', 'streams-ready', 'baseline', 'killed', 'outage-burst4',
                                       'outage-burst6', 'recovered', 'recovery-bursts', 'streams-complete', 'stopped'],
                     core_native_build={'native_go_version': 'go version go1.27.2 openbsd/amd64',
                                        'core_build_info': ['build CGO_ENABLED=1']})
        for family in (4, 6):
            value['traffic'][f'core-outage-burst{family}'] = FIXTURE.result(f'burst{family}', 32, 32)
        fields = set(NATIVE.FORWARDING.SNAPSHOT_FIELDS) - {'pf-status'} | {'pf-checksum'}
        value['snapshots'] = {role: {field: {'before_sha256': 'a'*64, 'after_sha256': 'a'*64,
                                           'unchanged': True} for field in fields} for role in NATIVE.FORWARDING.ROLES}
        return value

    def test_only_complete_core_scope_with_all_traffic_and_preservation_qualifies(self):
        self.assertTrue(NATIVE.qualified(self.report()))
        for key in ['core_control', 'core_event_order', 'core_native_build', 'snapshots', 'product_failure_scope']:
            value = self.report(); value.pop(key)
            self.assertFalse(NATIVE.qualified(value))
        for key in self.report()['traffic']:
            value = self.report(); value['traffic'].pop(key)
            self.assertFalse(NATIVE.qualified(value))
        for key, change in [('schema', True), ('product_failure_tests_executed', 1),
                            ('core_controller_stopped', 1), ('product_failure_scope', ['console']),
                            ('core_control', [receipt('ready')]*4), ('core_event_order', [])]:
            self.assertFalse(NATIVE.qualified(self.report() | {key: change}))
        for version in ('go version go1.27.1 openbsd/amd64', '',
                        'go version go1.27.2 darwin/arm64'):
            value = self.report()
            value['core_native_build']['native_go_version'] = version
            self.assertFalse(NATIVE.qualified(value))
        value = self.report(); value['core_native_build']['core_build_info'] = ['build CGO_ENABLED=0']
        self.assertFalse(NATIVE.qualified(value))
        for field in self.report()['snapshots']['gateway']:
            value = self.report(); value['snapshots']['gateway'].pop(field)
            self.assertFalse(NATIVE.qualified(value))
            value = self.report(); value['snapshots']['gateway'][field]['unchanged'] = 1
            self.assertFalse(NATIVE.qualified(value))
        value = self.report(); value['snapshots']['gateway']['pf-checksum']['after_sha256'] = 'b'*64
        self.assertFalse(NATIVE.qualified(value))

    def test_control_ack_requires_every_assertion_in_expected_stage(self):
        for stage in NATIVE.CHECKS:
            self.assertEqual(NATIVE.control_result(json.dumps(receipt(stage)).encode(), stage), receipt(stage))
            for bad in [{'version': True}, {'checks': []}, {'stage': 'unknown'}, {'private_token': 'secret'}]:
                with self.assertRaises(ValueError):
                    NATIVE.control_result(json.dumps(receipt(stage) | bad).encode(), stage)
        for value in [b'{}', b'[]', b'{"stage":"ready","stage":"killed"}', b'x'*1025]:
            with self.assertRaises(ValueError):
                NATIVE.control_result(value, 'killed')

    def test_both_outage_bursts_precede_restart_and_expired_streams_refuse_recovery(self):
        log = []
        class Future:
            ended = False
            def done(self): return self.ended
        futures = {4: Future(), 6: Future()}
        value = {'core_event_order': [], 'traffic': {}}
        profile = NATIVE.CoreProfile()
        def send(command, stage, report):
            log.append(command); report['core_event_order'].append(stage)
        profile.send = send
        def peer(vm, config, mode, count, connections):
            log.append(mode)
            return FIXTURE.result(mode, count, connections)
        with patch.object(NATIVE.FORWARDING, 'peer', peer):
            profile.window(None, {'source': None}, futures, value)
        self.assertEqual(log, ['kill', 'burst4', 'burst6', 'restart'])
        log.clear(); futures[4].ended = True
        with patch.object(NATIVE.FORWARDING, 'peer', peer):
            with self.assertRaises(ValueError):
                profile.window(None, {'source': None}, futures, value)
        self.assertEqual(log, ['kill'])
        log.clear(); futures[4].ended = False
        def ended_peer(*args):
            futures[6].ended = True
            return peer(*args)
        with patch.object(NATIVE.FORWARDING, 'peer', ended_peer):
            with self.assertRaises(ValueError):
                profile.window(None, {'source': None}, futures, value)
        self.assertEqual(log, ['kill', 'burst4'])
