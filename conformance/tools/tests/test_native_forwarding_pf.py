# SPDX-License-Identifier: BSD-3-Clause
"""Reject substituted helpers, skipped outage/recovery and dishonest preservation."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import test_native_forwarding as PEER
import test_native_forwarding_core as CORE_FIXTURE

SPEC = importlib.util.spec_from_file_location('native_forwarding_pf', Path(__file__).resolve().parents[1] / 'native-forwarding-pf.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


def receipt(stage):
    return {'version': 1, 'stage': stage, 'checks': list(NATIVE.CHECKS[stage])}


class PFForwardingTests(unittest.TestCase):
    def report(self):
        value = CORE_FIXTURE.CoreForwardingTests().report()
        for key in ('core_control', 'core_event_order', 'core_controller_stopped'):
            value.pop(key)
        value.update(schema=5, kind=NATIVE.KIND, product_failure_scope=list(NATIVE.SCOPE),
                     revisions={'core': 'a'*40, 'conformance': 'b'*40}, pf_controller_stopped=True,
                     pf_control=[receipt(stage) for stage in NATIVE.CHECKS], pf_event_order=list(NATIVE.EVENTS),
                     pf_controller_sha256='a'*64, pf_helper_sha256='b'*64, pf_launcher_sha256='c'*64)
        for family in (4, 6):
            value['traffic'][f'pf-outage-burst{family}'] = value['traffic'].pop(f'core-outage-burst{family}')
            value['traffic'][f'stream{family}'] = PEER.result(f'long{family}', 1800, 1) | {'elapsed_ms': 198000}
        return value

    def test_only_complete_aggregate_helper_scope_qualifies(self):
        self.assertTrue(NATIVE.qualified(self.report()))
        for key in ('pf_control', 'pf_event_order', 'pf_controller_stopped', 'pf_controller_sha256',
                    'pf_helper_sha256', 'pf_launcher_sha256', 'revisions', 'snapshots', 'core_native_build'):
            v = self.report(); v.pop(key); self.assertFalse(NATIVE.qualified(v))
        for key, value in [('schema', True), ('pf_controller_stopped', 1), ('product_failure_tests_executed', 1),
                           ('product_failure_scope', ['rule-worker-sigkill']), ('pf_control', [receipt('ready')]*4),
                           ('pf_event_order', list(reversed(NATIVE.EVENTS))), ('pf_helper_sha256', 'invalid'),
                           ('revisions', {'core': 'a'*40, 'console': 'b'*40, 'conformance': 'c'*40})]:
            self.assertFalse(NATIVE.qualified(self.report() | {key: value}))
        for key in self.report()['traffic']:
            v = self.report(); v['traffic'].pop(key); self.assertFalse(NATIVE.qualified(v))
        for role, rows in self.report()['snapshots'].items():
            for field in rows:
                v = self.report(); v['snapshots'][role].pop(field); self.assertFalse(NATIVE.qualified(v))
                v = self.report(); v['snapshots'][role][field]['unchanged'] = False; self.assertFalse(NATIVE.qualified(v))
        v = self.report(); v['traffic']['stream4'] = PEER.result('stream4', 600, 1)
        self.assertFalse(NATIVE.qualified(v))
        self.assertFalse(NATIVE.qualified(CORE_FIXTURE.CoreForwardingTests().report()))

    def test_all_helper_stage_assertions_are_required_and_receipts_remain_private(self):
        for stage in NATIVE.CHECKS:
            good = receipt(stage)
            self.assertEqual(NATIVE.CORE_DRIVER.control_result(json.dumps(good).encode(), stage, NATIVE.CHECKS), good)
            for key in NATIVE.CHECKS[stage]:
                v = self.report(); v['pf_control'][list(NATIVE.CHECKS).index(stage)]['checks'].remove(key)
                self.assertFalse(NATIVE.qualified(v))
            for change in ({'version': True}, {'socket_path': '/private'}, {'checks': []}, {'stage': 'unknown'}):
                with self.assertRaises(ValueError):
                    NATIVE.CORE_DRIVER.control_result(json.dumps(good | change).encode(), stage, NATIVE.CHECKS)
        with self.assertRaises(ValueError):
            NATIVE.CORE_DRIVER.control_result(b'{"stage":"ready","stage":"killed"}', 'killed', NATIVE.CHECKS)

    def test_both_outage_families_must_precede_restart_and_overlap_both_streams(self):
        log = []
        class Future:
            ended = False
            def done(self): return self.ended
        streams = {4: Future(), 6: Future()}
        profile = NATIVE.PFProfile()
        def send(command, stage, report):
            log.append(command); report['pf_event_order'].append(stage)
        profile.send = send
        def peer(vm, config, mode, count, connections):
            log.append(mode); return PEER.result(mode, count, connections)
        with patch.object(NATIVE.FORWARDING, 'peer', peer):
            profile.window(None, {'source': None}, streams, {'pf_event_order': [], 'traffic': {}})
        self.assertEqual(log, ['kill', 'burst4', 'burst6', 'restart'])
        for ended in ('before', 'during'):
            log.clear(); streams[4].ended = ended == 'before'; streams[6].ended = False
            def premature(*args):
                streams[6].ended = True; return peer(*args)
            with patch.object(NATIVE.FORWARDING, 'peer', premature):
                with self.assertRaises(ValueError):
                    profile.window(None, {'source': None}, streams, {'pf_event_order': [], 'traffic': {}})
            self.assertNotIn('restart', log)

    def test_fault_marker_requires_completed_kill_acknowledgement(self):
        profile = NATIVE.PFProfile(); value = {}; profile.initialize(value)
        class Pipe:
            def write(self, data): pass
            def flush(self): pass
        class Process:
            stdin = Pipe()
        profile.process = Process()
        with patch.object(profile, 'receive', side_effect=ValueError('no acknowledgement')):
            with self.assertRaises(ValueError): profile.send('kill', 'killed', value)
        self.assertIs(value['product_failure_tests_executed'], False)
        with patch.object(profile, 'receive', return_value=receipt('killed')):
            profile.send('kill', 'killed', value)
        self.assertIs(value['product_failure_tests_executed'], True)
