# SPDX-License-Identifier: BSD-3-Clause
"""Reject substituted helpers, skipped outage/recovery and dishonest preservation."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import test_native_forwarding as PEER
import test_native_forwarding_core as CORE_FIXTURE
import test_native_forwarding_rules as RULES_FIXTURE

SPEC = importlib.util.spec_from_file_location('native_forwarding_active', Path(__file__).resolve().parents[1] / 'native-forwarding-active.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


def receipt(stage):
    return {'version': 1, 'stage': stage, 'checks': list(NATIVE.CHECKS[stage])}


class ActiveForwardingTests(unittest.TestCase):
    def report(self):
        value = CORE_FIXTURE.CoreForwardingTests().report()
        for key in ('core_control', 'core_event_order', 'core_controller_stopped'):
            value.pop(key)
        value.update(schema=8, kind=NATIVE.KIND, product_failure_scope=list(NATIVE.SCOPE),
                     revisions={'core': 'a'*40, 'conformance': 'b'*40}, rules_controller_stopped=True,
                     rules_control=[receipt(stage) for stage in NATIVE.CHECKS], rules_event_order=list(NATIVE.EVENTS),
                     rules_controller_sha256='a'*64, rules_core_sha256='b'*64, rules_worker_sha256='c'*64, rules_listener_sha256='d'*64, rules_entry_sha256='e'*64,
                     rule_static_images_validated=True, rules_core_build_info=['build CGO_ENABLED=1', 'build -tags=arxrulefixture'],
                     rules_worker_build_info=['build CGO_ENABLED=1'])
        for family in (4, 6):
            value['traffic'][f'rules-outage-burst{family}'] = value['traffic'].pop(f'core-outage-burst{family}')
            value['traffic'][f'stream{family}'] = PEER.result(f'long{family}', 1800, 1) | {'elapsed_ms': 198000}
        required = NATIVE.component_tests()
        value.update(active_worker_static_amd64_elf=True, active_worker_sha256='f'*64,
                     active_controller_refusals=[{'exit':v, 'refused':True} for v in (1,1,2,2)],
                     active_worker_build_info=['build CGO_ENABLED=1', 'build -trimpath=true'],
                     active_worker_build_recipe_sha256=hashlib.sha256(NATIVE.ACTIVE_BUILD.encode()).hexdigest(),
                     active_dispatch_archive_preserved=True, active_worker_original_restored=True,
                     active_final_hashes={NATIVE.ARCHIVE: hashlib.sha256(b'!').hexdigest(), NATIVE.TARGET: value['rules_worker_sha256']},
                     independent_component_binary_sha256='9'*64,
                     independent_components={'exit':0, 'stderr':'', 'stdout':''.join('--- PASS: '+v+' (0.00s)\n' for v in required)+'PASS\n', 'required_tests':required, 'passed':True})
        return value

    def test_only_complete_active_fixed_worker_scope_qualifies(self):
        self.assertTrue(NATIVE.qualified(self.report()))
        for key in ('active_worker_static_amd64_elf', 'active_worker_sha256', 'active_worker_build_info', 'active_worker_build_recipe_sha256', 'active_dispatch_archive_preserved', 'active_worker_original_restored', 'active_final_hashes', 'independent_components', 'independent_component_binary_sha256', 'active_controller_refusals'):
            v = self.report(); v.pop(key); self.assertFalse(NATIVE.qualified(v))
        for key in ('active_worker_static_amd64_elf', 'active_dispatch_archive_preserved', 'active_worker_original_restored'):
            for bad in (False, 1, None, 'true'):
                self.assertFalse(NATIVE.qualified(self.report() | {key:bad}))
        for key, bad in (('active_worker_sha256','bad'), ('active_worker_build_info',['CGO_ENABLED=0']), ('active_worker_build_recipe_sha256',hashlib.sha256(b'wrong recipe').hexdigest()), ('active_final_hashes',{}), ('independent_component_binary_sha256','bad')):
            self.assertFalse(NATIVE.qualified(self.report() | {key:bad}))
        for path in (NATIVE.ARCHIVE, NATIVE.TARGET):
            v = self.report(); v['active_final_hashes'][path] = hashlib.sha256(b'').hexdigest(); self.assertFalse(NATIVE.qualified(v))
        for change in ({'exit':True}, {'refused':1}, {'refused':False}, {'exit':0}):
            v = self.report(); v['active_controller_refusals'][0] |= change; self.assertFalse(NATIVE.qualified(v))
        for change in ({'required_tests':[]}, {'stdout':'PASS\n'}, {'passed':1}, {'exit':1}, {'stderr':'error'}, {'required_tests':NATIVE.component_tests()[1:]}):
            v = self.report(); v['independent_components'] |= change; self.assertFalse(NATIVE.qualified(v))
        for key in ('rules_control', 'rules_event_order', 'rules_controller_stopped', 'rules_controller_sha256',
                    'rules_core_sha256', 'rules_worker_sha256', 'rules_listener_sha256', 'rules_entry_sha256',
                    'rule_static_images_validated', 'rules_core_build_info', 'rules_worker_build_info', 'revisions', 'snapshots', 'core_native_build'):
            v = self.report(); v.pop(key); self.assertFalse(NATIVE.qualified(v))
        for key, value in [('schema', True), ('rules_controller_stopped', 1), ('product_failure_tests_executed', 1),
                           ('product_failure_scope', ['rule-worker-sigkill']), ('rules_control', [receipt('ready')]*4),
                           ('rules_event_order', list(reversed(NATIVE.EVENTS))), ('rules_worker_sha256', 'invalid'), ('rule_static_images_validated', 1),
                           ('rules_core_build_info', ['CGO_ENABLED=0']), ('rules_core_build_info', ['CGO_ENABLED=1']), ('rules_worker_build_info', ['CGO_ENABLED=0']),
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
        self.assertFalse(NATIVE.qualified(RULES_FIXTURE.RulesForwardingTests().report()))
        self.assertFalse(NATIVE.RULES.qualified(self.report()))

    def test_all_helper_stage_assertions_are_required_and_receipts_remain_private(self):
        for stage in NATIVE.CHECKS:
            good = receipt(stage)
            self.assertEqual(NATIVE.CORE_DRIVER.control_result(json.dumps(good).encode(), stage, NATIVE.CHECKS), good)
            for key in NATIVE.CHECKS[stage]:
                v = self.report(); v['rules_control'][list(NATIVE.CHECKS).index(stage)]['checks'].remove(key)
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
        profile = NATIVE.ActiveProfile()
        def send(command, stage, report):
            log.append(command); report['rules_event_order'].append(stage)
        profile.send = send
        def peer(vm, config, mode, count, connections):
            log.append(mode); return PEER.result(mode, count, connections)
        with patch.object(NATIVE.FORWARDING, 'peer', peer):
            profile.window(None, {'source': None}, streams, {'rules_event_order': [], 'traffic': {}})
        self.assertEqual(log, ['kill', 'burst4', 'burst6', 'restart'])
        for ended in ('before', 'during'):
            log.clear(); streams[4].ended = ended == 'before'; streams[6].ended = False
            def premature(*args):
                streams[6].ended = True; return peer(*args)
            with patch.object(NATIVE.FORWARDING, 'peer', premature):
                with self.assertRaises(ValueError):
                    profile.window(None, {'source': None}, streams, {'rules_event_order': [], 'traffic': {}})
            self.assertNotIn('restart', log)

    def test_fault_marker_requires_completed_kill_acknowledgement(self):
        profile = NATIVE.ActiveProfile(); value = {}; profile.initialize(value)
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
