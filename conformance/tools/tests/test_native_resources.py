# SPDX-License-Identifier: BSD-3-Clause
"""Partial, relabelled or arithmetically incorrect measurements cannot qualify."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import importlib.util
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('native_resources', ROOT / 'tools/native-resources.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)
NATIVE.READ = NATIVE.load('resource_read_test', ROOT / 'tools/native-read.py')


def measurements():
    pages = []
    for kind in ('full', 'fragment'):
        pages.append(dict(kind=kind, samples=200, minimum_ns=1, p50_ns=100, p95_ns=190,
                          maximum_ns=200, elapsed_ns=1000, durations_ns=list(range(200, 0, -1))))
    roles = []
    for role in ('core', 'console', 'pf-helper'):
        roles.append(dict(role=role, warm_rss_bytes=409600, user_cpu_us=1000000,
                          system_cpu_us=0, cpu_us=1000000, elapsed_lower_us=300000000,
                          elapsed_upper_us=300004001, cpu_lower_ppm=3333, cpu_upper_ppm=3334,
                          reaped_child_cpu_us=500000, accounted_cpu_us=1500000,
                          accounted_cpu_lower_ppm=4999, accounted_cpu_upper_ppm=5000))
    return dict(scope='qemu-tcg-smoke-not-declared-small-or-stress', readers=10,
                requests_per_reader_per_kind=20, warmups_per_reader_per_kind=1,
                interfaces=4, addresses=5, ipv4_routes=3, ipv6_routes=5, pages=pages, roles=roles,
                combined_warm_rss_bytes=1228800, combined_cpu_lower_ppm=9999,
                combined_cpu_upper_ppm=10002, combined_accounted_cpu_lower_ppm=14997,
                combined_accounted_cpu_upper_ppm=15000, periodic_generation_advance=30)


def receipt():
    read = NATIVE.READ
    return dict(version=1, kind=NATIVE.KIND, profile='openbsd-7.9-amd64',
                passed=read.PF_CHECKS[:-1] + NATIVE.CHECKS + read.PF_CHECKS[-1:], resource_pilot=measurements())


def calibration():
    sample = dict(version=2, kind='independent-native-process-and-reaped-child-resources',
                  identity=[1700000000, 1], ids=[0]*6, rss_pages=100, page_bytes=4096,
                  rss_bytes=409600, user_cpu_us=1000, system_cpu_us=2000, cpu_us=3000,
                  reaped_child_cpu_us=110000, live=True)
    return dict(version=1, kind='independent-native-reaped-child-calibration', checks=NATIVE.CHILD_CHECKS,
                child_cpu_us=100000, live_child_delta_us=0, wait4_cpu_us=110000,
                reaped_child_delta_us=110000, cpu_bracket=[110000,110000,110000], sample=sample)


class NativeResourceTests(unittest.TestCase):
    def test_child_calibration_requires_live_exclusion_exact_wait4_and_independent_bracket(self):
        encode = lambda v: (json.dumps(v)+'\n').encode()
        good = calibration()
        self.assertTrue(NATIVE.valid_child_calibration(0, encode(good), b''))
        for change in ({'child_cpu_us': 99999}, {'live_child_delta_us': 1},
                       {'wait4_cpu_us': 99999}, {'reaped_child_delta_us': 109999},
                       {'cpu_bracket': [110001,110000,110000]}, {'cpu_bracket': [0,0,0]},
                       {'version': True}, {'checks': NATIVE.CHILD_CHECKS[:-1]}, {'pid': 42}):
            self.assertFalse(NATIVE.valid_child_calibration(0, encode(good | change), b''), change)
        for key in good:
            self.assertFalse(NATIVE.valid_child_calibration(0, encode({k:v for k,v in good.items() if k!=key}), b''))
        for change in ({'version': 1}, {'kind': 'independent-native-process-resources'},
                       {'reaped_child_cpu_us': 0}, {'reaped_child_cpu_us': False},
                       {'ids': [32767]*6}, {'rss_bytes': 1}, {'pid': 42}):
            bad = copy.deepcopy(good)
            bad['sample'].update(change)
            self.assertFalse(NATIVE.valid_child_calibration(0, encode(bad), b''), change)
        for code, out, err in ((1,encode(good),b''), (False,encode(good),b''),
                               (0,encode(good),b'error'), (0,b'{}',b''),
                               (0,encode(good).replace(b'"version": 1', b'"version": 1,"version": 1',1),b'')):
            self.assertFalse(NATIVE.valid_child_calibration(code,out,err))

    def test_complete_numeric_zero_is_valid_but_missing_or_substituted_metrics_are_not(self):
        good = measurements()
        self.assertTrue(NATIVE.valid_measurements(good))
        zero = copy.deepcopy(good)
        for role in zero['roles']:
            for k in ('user_cpu_us', 'system_cpu_us', 'cpu_us', 'cpu_lower_ppm', 'cpu_upper_ppm', 'reaped_child_cpu_us', 'accounted_cpu_us',
                      'accounted_cpu_lower_ppm', 'accounted_cpu_upper_ppm'):
                role[k] = 0
        zero.update(combined_cpu_lower_ppm=0, combined_cpu_upper_ppm=0,
                    combined_accounted_cpu_lower_ppm=0, combined_accounted_cpu_upper_ppm=0)
        self.assertTrue(NATIVE.valid_measurements(zero))
        for key in good:
            for value in (None, False, '0'):
                self.assertFalse(NATIVE.valid_measurements(good | {key: value}), (key, value))
            self.assertFalse(NATIVE.valid_measurements({k: v for k, v in good.items() if k != key}))
        for change in ({'readers': 9}, {'requests_per_reader_per_kind': 19}, {'interfaces': 0},
                       {'scope': 'hardware'}, {'periodic_generation_advance': 19},
                       {'combined_warm_rss_bytes': 0}, {'combined_cpu_upper_ppm': 9999}, {'pid': 42}):
            self.assertFalse(NATIVE.valid_measurements(good | change))

    def test_independent_recomputation_requires_every_duration_and_exact_nearest_rank(self):
        for change in ({'samples': 199}, {'durations_ns': list(range(1, 200))},
                       {'durations_ns': [True] * 200}, {'durations_ns': [0] * 200},
                       {'p95_ns': 189}, {'p50_ns': 101}, {'minimum_ns': True},
                       {'maximum_ns': 199}, {'elapsed_ns': 199}, {'raw_path': 'private'}):
            bad = measurements()
            bad['pages'][0].update(change)
            self.assertFalse(NATIVE.valid_measurements(bad), change)
        bad = measurements()
        bad['pages'].reverse()
        self.assertFalse(NATIVE.valid_measurements(bad))

    def test_cpu_bounds_identity_roles_native_units_and_combined_sums_are_required(self):
        for change in ({'reaped_child_cpu_us': None}, {'reaped_child_cpu_us': -1}, {'reaped_child_cpu_us': True},
                       {'reaped_child_cpu_us': 3600000001}, {'accounted_cpu_us': 1000000},
                       {'accounted_cpu_lower_ppm': 5000}, {'accounted_cpu_upper_ppm': 4999},
                       {'elapsed_lower_us': 299999999}, {'elapsed_upper_us': 360000001},
                       {'elapsed_upper_us': 299999999}, {'user_cpu_us': -1},
                       {'cpu_us': 1}, {'cpu_lower_ppm': 3334}, {'cpu_upper_ppm': 3333},
                       {'warm_rss_bytes': 409601}, {'warm_rss_bytes': 0},
                       {'role': 'unowned'}, {'identity': [1, 1]}, {'pid': 42}):
            bad = measurements()
            bad['roles'][0].update(change)
            self.assertFalse(NATIVE.valid_measurements(bad), change)
        bad = measurements()
        bad['roles'] = bad['roles'][:2]
        self.assertFalse(NATIVE.valid_measurements(bad))

    def test_historical_receipts_or_omitted_prior_gates_cannot_be_promoted(self):
        good = receipt()
        encode = lambda v: json.dumps(v).encode()
        self.assertTrue(NATIVE.valid_probe(0, encode(good)))
        for i in range(len(good['passed'])):
            self.assertFalse(NATIVE.valid_probe(0, encode(good | {'passed': good['passed'][:i] + good['passed'][i+1:]})))
        for change in ({'version': True}, {'profile': 'portable'}, {'kind': 'independent-pf-composition-not-full-m1-acceptance'},
                       {'resource_pilot': {}}, {'private': 'row'},
                       {'kind': 'independent-pf-resource-pilot-not-small-stress-hardware-or-full-m1-acceptance'},
                       {'passed': NATIVE.READ.PF_CHECKS[:4] + NATIVE.CHECKS + NATIVE.READ.PF_CHECKS[4:]}):
            self.assertFalse(NATIVE.valid_probe(0, encode(good | change)))
        for rc in (False, 1):
            self.assertFalse(NATIVE.valid_probe(rc, encode(good)))
        self.assertFalse(NATIVE.valid_probe(0, b' ' * 32769))
        self.assertFalse(NATIVE.valid_probe(0, encode(good).replace(b'"version": 1', b'"version": 1,"version": 1', 1)))

    def test_qualification_keeps_read_pf_oracle_preservation_and_profile_gates(self):
        read = NATIVE.READ
        flags = ('independent_checks_passed', 'independent_components_passed', 'independent_pf_checks_passed',
                 'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged', 'bootstrap_key_rejected',
                 'source_inputs_unchanged', 'counter_oracle_refusals', 'pf_kernel_oracle_preflight',
                 'pf_kernel_oracle_refusals', 'resource_meter_selftest', 'resource_meter_owned_check', 'resource_meter_refusals',
                 'resource_child_calibration_passed', 'resource_child_refusals')
        report = dict.fromkeys(flags, True)
        counts = [{'family': 4, 'rows': 3}, {'family': 6, 'rows': 5}]
        ordinary = dict(version=1, kind='independent-read-composition-not-full-m1-acceptance',
                        profile='openbsd-7.9-amd64', passed=read.CHECKS, route_counts=counts, counter_rows=4)
        pf = dict(version=1, kind='independent-pf-resource-meter-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance',
                  profile='openbsd-7.9-amd64', passed=read.PF_CHECKS)
        probe = lambda v: dict(exit=0, stdout=json.dumps(v)+'\n', stderr='')
        refusal = dict(exit=1, refused=True)
        report.update(route_counts=counts, counter_rows=4, working_tree_dirty=False,
                      resource_child_calibration={k:v for k,v in calibration().items() if k!='sample'},
                      vm=dict(acceleration='TCG', cpu=4, memory_mib=4096), independent_resource_pilot_passed=True,
                      resource_pilot=measurements(), probes={
                          'resource-child-calibration': probe(calibration()),
                          'independent-read-composition': probe(ordinary), 'independent-pf-composition': probe(pf),
                          'pf-controller-unprivileged-refusal': refusal,
                          'resource-controller-unprivileged-refusal': refusal, 'independent-resource-pilot': probe(receipt())})
        self.assertTrue(NATIVE.qualified(report))
        for key in (*flags, 'independent_resource_pilot_passed'):
            self.assertFalse(NATIVE.qualified(report | {key: False}), key)
        for change in ({'working_tree_dirty': True}, {'resource_pilot': {}}, {'resource_child_calibration': {}},
                       {'vm': {'acceleration': 'HVF', 'cpu': 4, 'memory_mib': 4096}},
                       {'vm': {'acceleration': 'TCG', 'cpu': True, 'memory_mib': 4096}}):
            self.assertFalse(NATIVE.qualified(report | change))
        for change in ({'exit': 1}, {'stderr': 'diagnostics'}, {'stdout': '{}'}):
            bad = copy.deepcopy(report)
            bad['probes']['independent-resource-pilot'].update(change)
            self.assertFalse(NATIVE.qualified(bad))
        bad = copy.deepcopy(report)
        bad['probes']['resource-controller-unprivileged-refusal']['refused'] = False
        self.assertFalse(NATIVE.qualified(bad))

    def test_import_in_fresh_child_does_not_require_sibling_repositories(self):
        # The module must remain safe to import in isolated single-repository CI.
        code = "import runpy; m=runpy.run_path('tools/native-resources.py'); assert m['READ'] is None"
        subprocess.run([sys.executable, '-c', code], cwd=ROOT, check=True, timeout=10)
