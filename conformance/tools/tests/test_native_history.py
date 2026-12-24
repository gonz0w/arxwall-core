# SPDX-License-Identifier: BSD-3-Clause
"""A partial or contaminated fault receipt cannot qualify."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('native_history', ROOT / 'tools/native-history.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)
NATIVE.READ = NATIVE.load('history_read', ROOT / 'tools/native-read.py')


class NativeHistoryTests(unittest.TestCase):
    def receipt(self):
        return dict(version=1, kind='independent-history-failure-timing-identity-recreation-flags-command-failures-pressure-and-clock-composition-not-full-m1-acceptance',
                    profile='openbsd-7.9-amd64', passed=NATIVE.CHECKS)

    def test_every_named_fault_and_exact_public_receipt_required(self):
        for extended in (b'0', b'512', b'65535'):
            self.assertTrue(NATIVE.flags_preflight(b'ARXWALL-FLAGS-2\n32841\n' + extended + b'\n'))
        for output in (b'ARXWALL-FLAGS-1\n32841\n', b'ARXWALL-FLAGS-2\n32841\n0512\n', b'ARXWALL-FLAGS-2\n32841\n65536\n', b'ARXWALL-FLAGS-2\n32845\n512\n', b'ARXWALL-FLAGS-2\n32841\n512\n\n'):
            self.assertFalse(NATIVE.flags_preflight(output))
        v = self.receipt()
        self.assertTrue(NATIVE.valid_probe(0, json.dumps(v).encode()))
        for i in range(len(NATIVE.CHECKS)):
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(v | {'passed': NATIVE.CHECKS[:i] + NATIVE.CHECKS[i+1:]}).encode()))
        for changed in ({'version': True}, {'profile': 'portable'}, {'raw_totals': 'private'}, {'passed': list(reversed(NATIVE.CHECKS))}):
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(v | changed).encode()))
        self.assertFalse(NATIVE.valid_probe(1, json.dumps(v).encode()))
        self.assertFalse(NATIVE.valid_probe(False, json.dumps(v).encode()))
        self.assertFalse(NATIVE.valid_probe(0, b'{"version":1,"version":1}'))
        self.assertFalse(NATIVE.valid_probe(0, b'[]'))
        self.assertFalse(NATIVE.valid_probe(0, b' ' * 8193))

    def test_historical_receipts_cannot_qualify_native_pressure_scope(self):
        previous = [x for x in NATIVE.CHECKS if 'sustained' not in x]
        self.assertEqual(len(previous), 34)
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(self.receipt() | {'passed': previous}).encode()))
        old_checks = [x for x in previous if 'concurrent' not in x and 'clock' not in x]
        self.assertEqual(len(NATIVE.CHECKS), 35)
        self.assertEqual(len(old_checks), 28)
        for kind in ('independent-history-failure-timing-identity-recreation-flags-and-command-failures-composition-not-full-m1-acceptance', self.receipt()['kind']):
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(self.receipt() | {'kind': kind, 'passed': old_checks}).encode()))
        prior = [x for x in NATIVE.CHECKS if not x.startswith('history-native-mtu') and x != 'history-native-changed-mtu-continuous-deltas-and-pinned-views']
        mtu_receipt = self.receipt() | {'kind': 'independent-history-failure-timing-and-mtu-identity-composition-not-full-m1-acceptance',
                                       'passed': NATIVE.CHECKS[:17] + NATIVE.CHECKS[-1:]}
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(mtu_receipt).encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(mtu_receipt | {'kind': self.receipt()['kind']}).encode()))
        for kind, count in [('independent-history-failure-composition-not-full-m1-acceptance', 6),
                            ('independent-history-failure-and-timing-composition-not-full-m1-acceptance', 8),
                            ('independent-history-failure-timing-and-identity-composition-not-full-m1-acceptance', 11),
                            ('independent-history-failure-timing-and-initial-identity-composition-not-full-m1-acceptance', 14),
                            ('independent-history-failure-timing-and-mtu-identity-composition-not-full-m1-acceptance', 17)]:
            old = self.receipt() | {'kind': kind, 'passed': prior[:count] + prior[-1:]}
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(old).encode()))
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(old | {'kind': self.receipt()['kind']}).encode()))

    def test_previous_thirty_check_receipt_cannot_be_retagged_as_clock_coverage(self):
        prior = [name for name in NATIVE.CHECKS if 'clock' not in name and 'sustained' not in name]
        self.assertEqual(len(prior), 30)
        previous_kind = 'independent-history-failure-timing-identity-recreation-flags-command-failures-and-pressure-composition-not-full-m1-acceptance'
        for kind in (previous_kind, self.receipt()['kind']):
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(self.receipt() | {'kind': kind, 'passed': prior}).encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(self.receipt() | {'kind': previous_kind}).encode()))

    def result(self):
        read = NATIVE.READ
        ordinary = dict(version=1, kind='independent-read-composition-not-full-m1-acceptance',
                        profile='openbsd-7.9-amd64', passed=read.CHECKS,
                        route_counts=[{'family': 4, 'rows': 8}, {'family': 6, 'rows': 14}], counter_rows=4)
        v = dict.fromkeys(('independent_checks_passed', 'independent_components_passed', 'independent_pf_checks_passed',
                          'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged', 'bootstrap_key_rejected',
                          'source_inputs_unchanged', 'counter_oracle_refusals', 'pf_kernel_oracle_preflight', 'pf_kernel_oracle_refusals', 'resource_meter_selftest', 'resource_meter_owned_check', 'resource_meter_refusals', *NATIVE.FLAGS), True)
        v.update(history_interfaces_before_sha256='b'*64, history_interfaces_after_sha256='b'*64, history_loopback_before_sha256='a'*64, history_loopback_after_sha256='a'*64, working_tree_dirty=False, route_counts=ordinary['route_counts'], counter_rows=4, probes={
            'independent-read-composition': {'exit': 0, 'stdout': json.dumps(ordinary), 'stderr': ''},
            'history-controller-unprivileged-refusal': {'exit': 1, 'refused': True},
            'independent-history-composition': {'exit': 0, 'stdout': json.dumps(self.receipt()), 'stderr': ''}})
        pf = dict(version=1, kind='independent-pf-resource-meter-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance',
                  profile='openbsd-7.9-amd64', passed=read.PF_CHECKS)
        v['probes']['independent-pf-composition'] = {'exit': 0, 'stdout': json.dumps(pf), 'stderr': ''}
        v['probes']['pf-controller-unprivileged-refusal'] = {'exit': 1, 'refused': True}
        return v

    def test_all_native_preservation_restoration_and_authority_required(self):
        v = self.result()
        self.assertTrue(NATIVE.qualified(v))
        for field in [k for k, value in v.items() if value is True]:
            for wrong in (False, 1, None):
                self.assertFalse(NATIVE.qualified(v | {field: wrong}), field)
            self.assertFalse(NATIVE.qualified({k: x for k, x in v.items() if k != field}), field)
        for field in ('history_loopback_before_sha256', 'history_loopback_after_sha256', 'history_interfaces_before_sha256', 'history_interfaces_after_sha256'):
            for wrong in ('c'*64, '', True, None):
                self.assertFalse(NATIVE.qualified(v | {field: wrong}))
            self.assertFalse(NATIVE.qualified({k: x for k, x in v.items() if k != field}))
        for wrong in (True, 0, None):
            self.assertFalse(NATIVE.qualified(v | {'working_tree_dirty': wrong}))
        for key in ('independent-history-composition', 'history-controller-unprivileged-refusal', 'independent-read-composition'):
            altered = copy.deepcopy(v)
            altered['probes'][key]['exit'] = 2
            self.assertFalse(NATIVE.qualified(altered))
        altered = copy.deepcopy(v)
        altered['probes']['independent-history-composition']['stderr'] = 'private'
        self.assertFalse(NATIVE.qualified(altered))

    def test_fixed_command_fault_emissions_reject_short_or_wrong_stream_payloads(self):
        prefix, payload = b'native-counter-prefix\n', b'x' * (8 << 20)
        cases = [('stdout-limit', 0, prefix + payload, b''),
                 ('stderr-limit', 0, prefix, payload), ('nonzero', 42, prefix, b'')]
        for mode, rc, out, err in cases:
            self.assertTrue(NATIVE.output_preflight(mode, rc, out, err))
            self.assertFalse(NATIVE.output_preflight(mode, 1, out, err))
            self.assertFalse(NATIVE.output_preflight(mode, rc, b'', err))
            self.assertFalse(NATIVE.output_preflight(mode, rc, out, b'wrong-stream'))
        self.assertFalse(NATIVE.output_preflight('stdout-limit', 0, prefix + payload[:-1], b''))
        self.assertFalse(NATIVE.output_preflight('stderr-limit', 0, prefix, payload[:-1]))
        self.assertFalse(NATIVE.output_preflight('stdout-limit', 0, payload, b''))
        self.assertFalse(NATIVE.output_preflight('nonzero', 0, prefix, b''))
        self.assertFalse(NATIVE.output_preflight('unexpected', 0, prefix, b''))
