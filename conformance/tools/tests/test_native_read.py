# SPDX-License-Identifier: BSD-3-Clause
"""Neither a partial check list nor changed native configuration is a pass."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('native_read', Path(__file__).resolve().parents[1] / 'native-read.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


class NativeReadTests(unittest.TestCase):
    def test_pressure_requires_exact_profile_and_bounded_rounds(self):
        result = {'version': 1, 'profile': 'openbsd-8.0-amd64', 'passed': NATIVE.PF_CHECKS,
                  'kind': 'independent-pf-resource-meter-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}
        mixed = {'rounds': 30, 'elapsed_ns': 60_000_000_000, 'max_join_ns': 1_999_999_999}

        def accepted(packet, selected=True):
            return NATIVE.valid_pf_probe(0, json.dumps(packet).encode(), pressure80=selected)

        packet = result | {'pf_mixed': mixed}
        self.assertTrue(accepted(packet))
        self.assertFalse(accepted(packet, False))
        self.assertFalse(accepted(packet | {'profile': 'openbsd-7.9-amd64'}))
        self.assertFalse(accepted(result))
        for change in ({'rounds': 29}, {'rounds': 30.0}, {'elapsed_ns': 59_999_999_999},
                       {'elapsed_ns': 90_000_000_001}, {'max_join_ns': 2_000_000_000},
                       {'max_join_ns': True}, {'max_join_ns': 0}, {'extra': 0}):
            self.assertFalse(accepted(result | {'pf_mixed': mixed | change}))

    def test_mandatory_checks_cannot_be_skipped(self):
        result = {'version': 1, 'kind': 'independent-read-composition-not-full-m1-acceptance',
                  'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.CHECKS,
                  'route_counts': [{'family': 4, 'rows': 3}, {'family': 6, 'rows': 5}], 'counter_rows': 4}
        self.assertTrue(NATIVE.valid_probe(0, json.dumps(result).encode()))
        self.assertFalse(NATIVE.valid_probe(1, json.dumps(result).encode()))
        for index in range(len(NATIVE.CHECKS)):
            partial = result | {'passed': NATIVE.CHECKS[:index] + NATIVE.CHECKS[index+1:]}
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(partial).encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(result | {'profile': 'portable'}).encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(result | {'version': True}).encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(result | {'inventory': 'private'}).encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(result).replace('"version": 1', '"version": 1, "version": 1').encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(result).replace('"family": 6', '"family": 6, "family": 6').encode()))
        self.assertFalse(NATIVE.valid_probe(0, b'[]'))
        self.assertFalse(NATIVE.valid_probe(0, b'{}' * 8192))

    def test_counter_count_receipt_is_bounded_and_exact(self):
        good = {'version': 1, 'kind': 'independent-read-composition-not-full-m1-acceptance',
                'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.CHECKS,
                'route_counts': [{'family': 4, 'rows': 3}, {'family': 6, 'rows': 5}], 'counter_rows': 4}
        for bad in (None, 0, True, '4', 4097, [], -1):
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(good | {'counter_rows': bad}).encode()))
        del good['counter_rows']
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(good).encode()))

    def test_both_native_route_families_and_exact_count_shape_are_required(self):
        good = [{'family': 4, 'rows': 3}, {'family': 6, 'rows': 5}]
        self.assertTrue(NATIVE.valid_route_counts(good))
        for value in (None, [], good[:1], list(reversed(good)),
                      [good[0], {'family': 6, 'rows': 0}],
                      [good[0], {'family': 6, 'rows': True}],
                      [good[0], {'family': 6, 'rows': 4097}],
                      [good[0], {'family': '6', 'rows': 5}],
                      [good[0] | {'inventory': 'private'}, good[1]]):
            self.assertFalse(NATIVE.valid_route_counts(value))

    def test_pf_checks_cannot_be_skipped_or_portable(self):
        result = {'version': 1, 'kind': 'independent-pf-resource-meter-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance',
                  'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.PF_CHECKS}
        self.assertTrue(NATIVE.valid_pf_probe(0, json.dumps(result).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(1, json.dumps(result).encode()))
        for index in range(len(NATIVE.PF_CHECKS)):
            partial = result | {'passed': NATIVE.PF_CHECKS[:index] + NATIVE.PF_CHECKS[index+1:]}
            self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(partial).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | {'profile': 'portable'}).encode()))
        for change in ({'version': True}, {'inventory': 'private'}, {'kind': 'independent-pf-composition-not-full-m1-acceptance'}, {'kind': 'independent-pf-peer-denial-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}, {'kind': 'independent-pf-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}, {'passed': NATIVE.PF_CHECKS[:3] + NATIVE.PF_CHECKS[5:]}):
            self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | change).encode()))
        self.assertEqual(len(NATIVE.PF_CHECKS), 19)
        previous = [x for x in NATIVE.PF_CHECKS if 'sustained-mixed' not in x]
        self.assertEqual(len(previous), 18)
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | {'passed': previous}).encode()))
        prior_fault = [x for x in previous if 'resource-meter' not in x]
        self.assertEqual(len(prior_fault),17)
        self.assertFalse(NATIVE.valid_pf_probe(0,json.dumps(result | {'passed': prior_fault}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0,json.dumps(result | {'kind': 'independent-pf-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}).encode()))
        prior_slow = [x for x in prior_fault if 'accepted-idle-sigkill' not in x]
        self.assertEqual(len(prior_slow),16)
        self.assertFalse(NATIVE.valid_pf_probe(0,json.dumps(result | {'passed': prior_slow}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0,json.dumps(result | {'kind': 'independent-pf-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}).encode()))
        prior_sandbox = [x for x in prior_slow if 'slow-idle' not in x]
        self.assertEqual(len(prior_sandbox),15)
        self.assertFalse(NATIVE.valid_pf_probe(0,json.dumps(result | {'passed': prior_sandbox}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0,json.dumps(result | {'kind': 'independent-pf-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}).encode()))
        prior_concurrency = [x for x in prior_sandbox if 'kernel-sandbox' not in x]
        self.assertEqual(len(prior_concurrency),14)
        self.assertFalse(NATIVE.valid_pf_probe(0,json.dumps(result | {'passed': prior_concurrency}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0,json.dumps(result | {'kind': 'independent-pf-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}).encode()))
        original = [x for x in prior_concurrency if 'concurrent-mixed' not in x]
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | {'passed': original}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | {'kind': 'independent-pf-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}).encode()))
        historical = [x for x in original if 'wrong-' not in x and 'malformed-request' not in x and 'ages-stale' not in x]
        self.assertEqual(len(historical), 9)
        previous = [x for x in original if 'malformed-request' not in x and 'ages-stale' not in x]
        self.assertEqual(len(previous), 11)
        prior = [x for x in original if 'ages-stale' not in x]
        self.assertEqual(len(prior), 12)
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | {'passed': prior}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | {'kind': 'independent-pf-malformed-peer-denial-descriptor-pressure-and-idle-composition-not-full-m1-acceptance'}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | {'passed': previous}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result | {'passed': historical}).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(False, json.dumps(result).encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0, json.dumps(result).replace('"version": 1', '"version": 1, "version": 1').encode()))
        self.assertFalse(NATIVE.valid_pf_probe(0, b'[]'))
        self.assertFalse(NATIVE.valid_pf_probe(0, b'{}' * 8192))

    def test_kernel_preflight_requires_actual_root_typed_sandbox_frame(self):
        good = dict(version=1, kind='independent-pf-kernel-profile', ids=[0]*6,
                    group_count=1, pledged=True, promises=['stdio','ps'], unknown_promises=False,
                    unveil_active=False, unveil_locked=True, live=True)
        encode = lambda x: (json.dumps(x)+'\n').encode()
        self.assertTrue(NATIVE.valid_kernel_preflight(0,encode(good),b''))
        for change in ({'version':True},{'ids':[False]*6},{'ids':[0]*5},
                       {'ids':[0,0,0,0,0,1]},{'group_count':True},{'group_count':17},
                       {'promises':['stdio','stdio']},{'promises':['stdio','ps','exec']},
                       {'pledged':1},{'unknown_promises':True},{'unveil_active':True},
                       {'unveil_locked':False},{'live':False},{'private':'row'}):
            self.assertFalse(NATIVE.valid_kernel_preflight(0,encode(good | change),b''))
        for rc in (False,1):
            self.assertFalse(NATIVE.valid_kernel_preflight(rc,encode(good),b''))
        self.assertFalse(NATIVE.valid_kernel_preflight(0,encode(good),b'diagnostic'))
        self.assertFalse(NATIVE.valid_kernel_preflight(0,encode(good).rstrip(),b''))
        self.assertFalse(NATIVE.valid_kernel_preflight(0,encode(good).replace(b'"version": 1',b'"version": 1, "version": 1'),b''))

    def test_all_native_comparisons_are_required(self):
        result = dict.fromkeys(('independent_checks_passed', 'independent_components_passed', 'independent_pf_checks_passed', 'observation_snapshot_unchanged',
                               'vm_teardown', 'baseline_unchanged', 'bootstrap_key_rejected', 'source_inputs_unchanged', 'counter_oracle_refusals', 'pf_kernel_oracle_preflight', 'pf_kernel_oracle_refusals', 'resource_meter_selftest', 'resource_meter_owned_check', 'resource_meter_refusals'), True)
        counts = [{'family': 4, 'rows': 3}, {'family': 6, 'rows': 5}]
        output = {'version': 1, 'kind': 'independent-read-composition-not-full-m1-acceptance',
                  'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.CHECKS, 'route_counts': counts, 'counter_rows': 4}
        result.update(route_counts=counts, counter_rows=4, probes={'independent-read-composition': {
            'exit': 0, 'stdout': json.dumps(output), 'stderr': ''}})
        pf = {'version': 1, 'kind': 'independent-pf-resource-meter-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance', 'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.PF_CHECKS}
        result['probes']['independent-pf-composition'] = {'exit': 0, 'stdout': json.dumps(pf), 'stderr': ''}
        result['probes']['pf-controller-unprivileged-refusal'] = {'exit': 1, 'refused': True}
        self.assertTrue(NATIVE.qualified(result))
        upgraded = result['probes'].copy()
        for key, packet in [('independent-read-composition', output),
                            ('independent-pf-composition', pf | {'pf_mixed': {
                                'rounds': 30, 'elapsed_ns': 90_000_000_000, 'max_join_ns': 100_000_000}})]:
            upgraded[key] = upgraded[key] | {'stdout': json.dumps(packet | {'profile': 'openbsd-8.0-amd64'})}
        self.assertTrue(NATIVE.qualified(result | {'probes': upgraded}, pressure80=True))
        self.assertFalse(NATIVE.qualified(result | {'probes': upgraded}))
        for key in ('independent-read-composition', 'independent-pf-composition'):
            mixed = upgraded | {key: result['probes'][key]}
            self.assertFalse(NATIVE.qualified(result | {'probes': mixed}, pressure80=True))
        for change in ({'exit': 1}, {'stderr': 'diagnostics'}, {'stdout': '{}'}, {'stdout': json.dumps(pf | {'passed': NATIVE.PF_CHECKS[:3] + NATIVE.PF_CHECKS[5:]})}):
            probes = result['probes'] | {'independent-pf-composition': result['probes']['independent-pf-composition'] | change}
            self.assertFalse(NATIVE.qualified(result | {'probes': probes}))
        for change in ({'exit': False}, {'exit': 0}, {'refused': 1}, {'refused': False}):
            probes = result['probes'] | {'pf-controller-unprivileged-refusal': result['probes']['pf-controller-unprivileged-refusal'] | change}
            self.assertFalse(NATIVE.qualified(result | {'probes': probes}))
        for key in result:
            self.assertFalse(NATIVE.qualified(result | {key: False}))
        for change in ({'exit': 1}, {'stderr': 'unexpected diagnostics'}, {'stdout': '{}'},
                       {'stdout': json.dumps(output | {'passed': NATIVE.CHECKS[:-1]})}):
            probe = result['probes']['independent-read-composition'] | change
            self.assertFalse(NATIVE.qualified(result | {'probes': {'independent-read-composition': probe}}))
        self.assertFalse(NATIVE.qualified(result | {'route_counts': list(reversed(counts))}))
        for bad in (True, 0, 3, 4097):
            self.assertFalse(NATIVE.qualified(result | {'counter_rows': bad}))

    def test_source_selection_excludes_authority_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / 'cmd/test').mkdir(parents=True)
            (root / '.tools').mkdir()
            (root / 'go.mod').write_text('module fixture\n')
            (root / 'cmd/test/main.go').write_text('package main\n')
            (root / '.tools/private-value').write_text('unrelated fixture')
            selected = NATIVE.inputs(root, ('cmd/test',), ('go.mod',))
            self.assertEqual(set(selected), {'go.mod', 'cmd/test/main.go'})
            (root / 'cmd/test/escape.go').symlink_to(root / '.tools/private-value')
            with self.assertRaises(ValueError):
                NATIVE.inputs(root, ('cmd/test',), ('go.mod',))

    def test_resource_frames_require_native_units_exact_fields_and_complete_cpu(self):
        good=dict(version=1,kind='independent-native-process-resources',identity=[1700000000,1],ids=[0]*6,
                  rss_pages=2048,page_bytes=4096,rss_bytes=8*1024*1024,user_cpu_us=100000,system_cpu_us=2000,cpu_us=102000,live=True)
        self.assertTrue(NATIVE.valid_resource_frame(good))
        for change in ({'version':True},{'ids':[False]*6},{'identity':[0,0]},{'identity':[1,1000000]},
                       {'rss_pages':0},{'rss_pages':2**31},{'page_bytes':8192},{'rss_bytes':8192},
                       {'user_cpu_us':None},{'system_cpu_us':-1},{'cpu_us':100000},{'cpu_us':False},
                       {'live':1},{'live':False},{'pid':42}):
            self.assertFalse(NATIVE.valid_resource_frame(good | change))
        self.assertFalse(NATIVE.valid_resource_frame({k:v for k,v in good.items() if k!='user_cpu_us'}))
        with self.assertRaises(ValueError):
            NATIVE.resource_json(b'{"version":1,"version":1}\n')
        with self.assertRaises(ValueError):
            NATIVE.resource_json(json.dumps(good).encode())

    def test_resource_selftest_requires_real_allocation_thread_cpu_and_rusage_bracket(self):
        sample=dict(version=1,kind='independent-native-process-resources',identity=[1700000000,1],ids=[0]*6,
                    rss_pages=3072,page_bytes=4096,rss_bytes=12*1024*1024,user_cpu_us=110000,system_cpu_us=2000,cpu_us=112000,live=True)
        good=dict(version=1,kind='independent-native-resource-meter-selftest',checks=NATIVE.RESOURCE_CHECKS,
                  page_bytes=4096,touched_bytes=8*1024*1024,rss_growth_bytes=8*1024*1024,worker_cpu_us=100000,
                  live_process_cpu_growth_us=109000,process_cpu_growth_us=110000,cpu_bracket=[111000,112000,113000],sample=sample)
        encode=lambda x:(json.dumps(x)+'\n').encode()
        self.assertTrue(NATIVE.valid_resource_selftest(0,encode(good),b''))
        for change in ({'version':True},{'checks':NATIVE.RESOURCE_CHECKS[:-1]},{'page_bytes':8192},
                       {'touched_bytes':4*1024*1024},{'rss_growth_bytes':1},{'worker_cpu_us':1},
                       {'live_process_cpu_growth_us':1},{'process_cpu_growth_us':1},{'process_cpu_growth_us':200000},{'cpu_bracket':[113000,112000,111000]},
                       {'cpu_bracket':[111000,111500,113000]},{'sample':sample | {'ids':[1]*6}},
                       {'sample':sample | {'live':False}},{'pid':42}):
            self.assertFalse(NATIVE.valid_resource_selftest(0,encode(good | change),b''))
        self.assertFalse(NATIVE.valid_resource_selftest(False,encode(good),b''))
        self.assertFalse(NATIVE.valid_resource_selftest(0,encode(good),b'diagnostics'))
        self.assertFalse(NATIVE.valid_resource_selftest(0,encode(good).replace(b'"version": 1',b'"version": 1, "version": 1',1),b''))

    def test_owned_resource_meter_requires_ps_units_exact_reaping_and_reaped_pid_refusal(self):
        sample=dict(version=1,kind='independent-native-process-resources',identity=[1700000000,1],ids=[0]*6,
                    rss_pages=256,page_bytes=4096,rss_bytes=1024*1024,user_cpu_us=0,system_cpu_us=0,cpu_us=0,live=True)
        data=b'  1024\n'+(json.dumps(sample)+'\n').encode()+b' 1024\nowned-resource-child-reaped\nreaped-resource-pid-refused\n'
        self.assertTrue(NATIVE.valid_resource_owned(0,data,b''))
        self.assertTrue(NATIVE.valid_resource_owned(0,data.replace(b'  1024',b'  1023').replace(b' 1024\nowned',b' 1025\nowned'),b''))
        for bad in (data.replace(b'1024\n',b'1023\n'),data.replace(b'1024\n',b'2048\n'),
                    data.replace(b'owned-resource-child-reaped',b'child-started'),data.replace(b'reaped-resource-pid-refused',b'reaped-resource-pid-ready'),
                    data.rstrip(b'\n'),data+b'extra\n'):
            self.assertFalse(NATIVE.valid_resource_owned(0,bad,b''))
        self.assertFalse(NATIVE.valid_resource_owned(1,data,b''))
        self.assertFalse(NATIVE.valid_resource_owned(0,data,b'diagnostics'))
