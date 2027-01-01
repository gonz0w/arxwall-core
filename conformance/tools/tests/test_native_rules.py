# SPDX-License-Identifier: BSD-3-Clause
"""Partial, portable or failed rule experiments cannot qualify."""
import importlib.util
import hashlib
import json
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('native_rules', Path(__file__).resolve().parents[1] / 'native-rules.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


class NativeRuleTests(unittest.TestCase):
    def test_80_worker_and_rule_evidence_cannot_mix_releases(self):
        for validate, packet in (
            (NATIVE.valid_worker_probe, {'kind': 'independent-worker-failure-matrix-not-full-m1-acceptance',
                                         'passed': NATIVE.WORKER_CHECKS}),
            (NATIVE.valid_probe, {'kind': NATIVE.RULE_KIND, 'passed': NATIVE.CHECKS,
                                  'rule_admission_failures': self.admissions(),
                                  'rule_peer_denials': self.peers(), 'rule_active_request_cohort': self.pressure()})):
            for release in ('7.9', '8.0', '8.0-current'):
                raw = json.dumps(packet | {'version': 1, 'profile': f'openbsd-{release}-amd64'}).encode()
                self.assertEqual(validate(0, raw), release == '7.9')
                self.assertEqual(validate(0, raw, pressure80=True), release == '8.0')

    def pressure(self):
        return {'refresh_requests':24,'coalesced':5,'throttled':19,'pinned_reads':8,'page_count':3,'bounded':True}

    def test_pressure_receipt_requires_every_request_and_both_exact_outcomes(self):
        value=self.pressure()
        self.assertTrue(NATIVE.valid_pressure_evidence(value))
        for key in value:
            self.assertFalse(NATIVE.valid_pressure_evidence({k:v for k,v in value.items() if k!=key}))
            for bad in (None, 'true', 1.0):
                self.assertFalse(NATIVE.valid_pressure_evidence(value|{key:bad}))
        for patch in ({'coalesced':0,'throttled':24},{'coalesced':24,'throttled':0},
                      {'coalesced':6},{'pinned_reads':7},{'page_count':2},{'pid':1},{'bounded':False}):
            self.assertFalse(NATIVE.valid_pressure_evidence(value|patch))
        packet={'version':1,'kind':NATIVE.RULE_KIND,'profile':'openbsd-7.9-amd64','passed':NATIVE.CHECKS,
                'rule_admission_failures':self.admissions(),'rule_peer_denials':self.peers(),'rule_active_request_cohort':value}
        self.assertTrue(NATIVE.valid_probe(0,json.dumps(packet).encode()))
        for bad in (None,{},value|{'coalesced':0}):
            self.assertFalse(NATIVE.valid_probe(0,json.dumps(packet|{'rule_active_request_cohort':bad}).encode()))

    def peers(self):
        return [{'phase':p,'mode':m,'denials':32} for p in ('serial','mixed') for m in (1,2,3)]

    def admissions(self):
        return [{'mode':i,'sent_bytes':[0, 36, 48, 37, 129, 36, 36, 36][i-1],'sent_rights':{6:1,7:125}.get(i,0),'closure':'eof'} for i in range(1,9)]

    def test_worker_matrix_is_complete_and_distinct_from_public_rule_checks(self):
        value = {'version': 1, 'kind': 'independent-worker-failure-matrix-not-full-m1-acceptance',
                 'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.WORKER_CHECKS}
        self.assertTrue(NATIVE.valid_worker_probe(0, json.dumps(value).encode()))
        self.assertFalse(NATIVE.valid_worker_probe(1, json.dumps(value).encode()))
        for index in range(len(NATIVE.WORKER_CHECKS)):
            partial = value | {'passed': NATIVE.WORKER_CHECKS[:index] + NATIVE.WORKER_CHECKS[index+1:]}
            self.assertFalse(NATIVE.valid_worker_probe(0, json.dumps(partial).encode()))
        for patch in ({'version': True}, {'version': 2}, {'profile': 'portable'},
                      {'kind': 'independent-rule-composition-not-full-m1-acceptance'},
                      {'passed': NATIVE.CHECKS}, {'passed': NATIVE.WORKER_CHECKS * 2},
                      {'passed': list(reversed(NATIVE.WORKER_CHECKS))}):
            self.assertFalse(NATIVE.valid_worker_probe(0, json.dumps(value | patch).encode()))
        for raw in (b'[]', b'null', b'{}\n{}', b'x' * 8193):
            self.assertFalse(NATIVE.valid_worker_probe(0, raw))
        duplicate = json.dumps(value).replace('"version": 1', '"version": 2, "version": 1')
        self.assertFalse(NATIVE.valid_worker_probe(0, duplicate.encode()))

    def test_exact_native_checks_required(self):
        value = {'version': 1, 'kind': NATIVE.RULE_KIND,
                 'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.CHECKS, 'rule_admission_failures': self.admissions(), 'rule_active_request_cohort': self.pressure(), 'rule_peer_denials': self.peers()}
        self.assertTrue(NATIVE.valid_probe(0, json.dumps(value).encode()))
        self.assertFalse(NATIVE.valid_probe(1, json.dumps(value).encode()))
        for index in range(len(NATIVE.CHECKS)):
            partial = value | {'passed': NATIVE.CHECKS[:index] + NATIVE.CHECKS[index+1:]}
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(partial).encode()))
        for patch in ({'profile': 'portable'}, {'kind': 'fixture'}, {'version': 2},
                      {'version': True}, {'kind': 'independent-rule-composition-not-full-m1-acceptance'},
                      {'passed': list(reversed(NATIVE.CHECKS))}, {'passed': NATIVE.CHECKS * 2}):
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(value | patch).encode()))
        for raw in (b'[]', b'{}' * 8192, b'null', b'{}\n{}'):
            self.assertFalse(NATIVE.valid_probe(0, raw))

    def test_failures_or_missing_denials_and_baseline_checks_block_pass(self):
        probe = {'exit': 0, 'passed': True, 'stderr': '', 'stdout': json.dumps({
            'version': 1, 'kind': 'independent-worker-failure-matrix-not-full-m1-acceptance',
            'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.WORKER_CHECKS})}
        value = dict.fromkeys(NATIVE.FLAGS, True) | {
            'active_dispatch_archive_sha256':{'/home/arxwall-listener-state/dispatch-fault-1.state':hashlib.sha256(b'!').hexdigest()}, 'kind': NATIVE.KIND, 'probes': {'independent-worker-failure-matrix': probe,
                'independent-rule-composition': {'exit': 0, 'passed': True, 'stderr': '',
                  'stdout': json.dumps({'version': 1, 'kind': NATIVE.RULE_KIND,
                                       'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.CHECKS, 'rule_admission_failures': self.admissions(), 'rule_active_request_cohort': self.pressure(), 'rule_peer_denials': self.peers()})}}}
        normal = 'a' * 64
        archives = {'/home/arxwall-listener-state/worker-fault-' + str(n) + '.state':
                    hashlib.sha256(b'!').hexdigest() for n in range(1, 6)}
        archives['/home/arxwall-startup/jail/worker'] = normal
        value |= {'admission_archive_sha256': {'/home/arxwall-listener-state/admission-fault-'+str(n)+'.state':hashlib.sha256(b'!').hexdigest() for n in range(1,9)}, 'public_worker_archive_sha256': archives,
                  'supervision_native_sha256': {'/home/arxwall-supervision/worker.original': normal}}
        self.assertTrue(NATIVE.qualified(value))
        for bad in ({},None,{'/home/arxwall-listener-state/dispatch-fault-1.state':hashlib.sha256(b'').hexdigest()}):
            self.assertFalse(NATIVE.qualified(value|{'active_dispatch_archive_sha256':bad}))
        for key in NATIVE.FLAGS:
            for bad in (False, None, 1, 'true'):
                self.assertFalse(NATIVE.qualified(value | {key: bad}))
            self.assertFalse(NATIVE.qualified({k: v for k, v in value.items() if k != key}))
        self.assertFalse(NATIVE.qualified(value | {'kind': 'independent-native-rule-composition-not-full-m1-acceptance'}))
        for patch in ({'exit': True}, {'exit': 1}, {'passed': False}, {'stderr': 'unexpected'}, {'stdout': '{}'}):
            self.assertFalse(NATIVE.qualified(value | {'probes': {'independent-worker-failure-matrix': probe | patch}}))

    def test_archive_hashes_reject_lost_cleared_or_replaced_markers(self):
        normal = 'a' * 64
        value = {'/home/arxwall-listener-state/worker-fault-' + str(n) + '.state':
                 hashlib.sha256(b'!').hexdigest() for n in range(1, 6)}
        value['/home/arxwall-startup/jail/worker'] = normal
        self.assertTrue(NATIVE.valid_archive_hashes(value, normal))
        for key in value:
            self.assertFalse(NATIVE.valid_archive_hashes({k:v for k,v in value.items() if k != key}, normal))
            self.assertFalse(NATIVE.valid_archive_hashes(value | {key: hashlib.sha256(b'').hexdigest()}, normal))
        self.assertFalse(NATIVE.valid_archive_hashes(value | {'unexpected': normal}, normal))
        self.assertFalse(NATIVE.valid_archive_hashes(value, None))

    def test_complete_typed_ordered_peer_cohorts_required(self):
        value=self.peers()
        self.assertTrue(NATIVE.valid_peer_evidence(value))
        for bad in (None, [], value[:-1], list(reversed(value)), value*2,
                    [value[0]|{'mode':True}, *value[1:]],
                    [value[0]|{'denials':31}, *value[1:]],
                    [value[0]|{'denials':32.0}, *value[1:]],
                    [value[0]|{'pid':1}, *value[1:]]):
            self.assertFalse(NATIVE.valid_peer_evidence(bad))
        packet={'version':1,'kind':NATIVE.RULE_KIND,'profile':'openbsd-7.9-amd64','passed':NATIVE.CHECKS,'rule_admission_failures':self.admissions(),'rule_active_request_cohort':self.pressure(),'rule_peer_denials':value}
        for patch in ({'rule_peer_denials':None}, {'rule_admission_failures':self.admissions(),'rule_peer_denials':value[:-1]},
                      {'kind':'independent-public-worker-failure-rule-composition-not-full-m1-acceptance'}):
            self.assertFalse(NATIVE.valid_probe(0,json.dumps(packet|patch).encode()))

    def test_admission_archives_require_all_eight_intact_markers(self):
        value={'/home/arxwall-listener-state/admission-fault-'+str(n)+'.state':hashlib.sha256(b'!').hexdigest() for n in range(1,9)}
        self.assertTrue(NATIVE.valid_admission_archives(value))
        for key in value:
            self.assertFalse(NATIVE.valid_admission_archives({k:v for k,v in value.items() if k!=key}))
            self.assertFalse(NATIVE.valid_admission_archives(value|{key:hashlib.sha256(b'').hexdigest()}))
        for bad in (None,{},[],value|{'unexpected':'a'*64}):
            self.assertFalse(NATIVE.valid_admission_archives(bad))

    def test_admission_evidence_requires_actual_sends_and_distinct_closure(self):
        value=self.admissions()
        self.assertTrue(NATIVE.valid_admission_evidence(value))
        reset=[row|({'closure':'reset'} if row['mode']==7 else {}) for row in value]
        self.assertTrue(NATIVE.valid_admission_evidence(reset))
        for bad in (None,[],value[:-1],list(reversed(value)),value*2):
            self.assertFalse(NATIVE.valid_admission_evidence(bad))
        for i,row in enumerate(value):
            for patch in ({'mode':True},{'sent_bytes':34.0},{'sent_rights':128},{'closure':'timeout'},{'pid':1}):
                changed=value.copy();changed[i]=row|patch
                self.assertFalse(NATIVE.valid_admission_evidence(changed))
        value[0]['closure']='reset'
        self.assertFalse(NATIVE.valid_admission_evidence(value))
