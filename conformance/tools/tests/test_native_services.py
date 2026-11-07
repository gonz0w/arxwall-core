# SPDX-License-Identifier: BSD-3-Clause
"""Incomplete checks, fabricated counts or changed fixture images cannot qualify."""
import importlib.util
import json
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('native_services', Path(__file__).resolve().parents[1] / 'native-services.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


class NativeServiceTests(unittest.TestCase):
    def result(self):
        rows = [{'name': name, 'observed_processes': 0, 'stopped_processes': 0, 'zombie_processes': 0} for name in NATIVE.NAMES]
        rows[6].update(observed_processes=4, stopped_processes=1, zombie_processes=1)
        return {'version': 1, 'kind': NATIVE.PROBE_KIND,
                'profile': 'openbsd-7.9-amd64', 'passed': NATIVE.CHECKS, 'service_counts': rows}

    def test_every_named_native_check_and_fixture_count_is_required(self):
        v = self.result()
        self.assertTrue(NATIVE.valid_probe(0, json.dumps(v).encode()))
        for i in range(len(NATIVE.CHECKS)):
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(v | {'passed': NATIVE.CHECKS[:i] + NATIVE.CHECKS[i+1:]}).encode()))
        self.assertFalse(NATIVE.valid_probe(1, json.dumps(v).encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(v | {'profile': 'portable'}).encode()))
        self.assertFalse(NATIVE.valid_probe(0, json.dumps(v | {'service_counts': None}).encode()))
        for field, value in [('observed_processes', True), ('zombie_processes', 5), ('observed_processes', 3), ('name', 'relayd-copy')]:
            v = self.result()
            v['service_counts'][6][field] = value
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(v).encode()))
        self.assertFalse(NATIVE.valid_probe(0, b'[]'))
        self.assertFalse(NATIVE.valid_probe(0, b'{}' * 8192))

    def test_all_preservation_and_source_gates_are_required(self):
        v = dict.fromkeys(NATIVE.FLAGS, True) | {'kind': NATIVE.KIND, 'probes': {'independent-service-composition': {'exit': 0, 'stdout': json.dumps(self.result())}}, 'service_failure_fixture_cases': list(NATIVE.PREFLIGHT_MODES)}
        self.assertTrue(NATIVE.qualified(v))
        for field in NATIVE.FLAGS:
            self.assertFalse(NATIVE.qualified(v | {field: False}))
            self.assertFalse(NATIVE.qualified({k: x for k, x in v.items() if k != field}))

    def test_public_vector_provenance(self):
        import hashlib
        root = Path(__file__).resolve().parents[2]
        p = root / 'internal/readcheck/fixtures'
        v = json.loads((p / 'provenance.json').read_text())['services']
        self.assertEqual(v['source_revision'], '60aff84e2a01012704baa08be0f4529a3689def4')
        self.assertEqual(v['sha256'], hashlib.sha256((p / 'services-v1-examples.json').read_bytes()).hexdigest())
        self.assertEqual(v['license'], 'BSD-3-Clause')

    def test_partial_old_reordered_and_duplicate_receipts_refused(self):
        v = self.result()
        for value in (v | {'version': True}, v | {'kind': 'independent-service-composition-not-full-m1-acceptance'},
                      v | {'passed': list(reversed(NATIVE.CHECKS))}):
            self.assertFalse(NATIVE.valid_probe(0, json.dumps(value).encode()))
        text = json.dumps(v)
        self.assertFalse(NATIVE.valid_probe(0, ('{"version":1,' + text[1:]).encode()))
        r = dict.fromkeys(NATIVE.FLAGS, True) | {'kind': NATIVE.KIND, 'probes': {'independent-service-composition': {'exit': 0, 'stdout': text}}, 'service_failure_fixture_cases': list(NATIVE.PREFLIGHT_MODES)}
        self.assertFalse(NATIVE.qualified(r | {'kind': 'independent-native-service-composition-not-full-m1-acceptance'}))
        self.assertFalse(NATIVE.qualified(r | {'service_failure_fixture_cases': list(NATIVE.PREFLIGHT_MODES[:-1])}))
        self.assertFalse(NATIVE.qualified(r | {'probes': {}}))

    def test_fixed_emission_requires_exact_bytes_stream_exit_and_bounds(self):
        cases = {'malformed': (b'S relayd\n? relayd\n', b''),
                 'stdout-limit': (b'x' * 4198400, b''), 'stderr-limit': (b'', b'x' * 4198400),
                 'truncated': (b'S relayd\nS relayd', b''), 'record-limit': (b'S relayd\n' * 16385, b''),
                 'line-limit': (b'S ' + b'x' * 4095 + b'\n', b'')}
        for mode, (out, err) in cases.items():
            self.assertTrue(NATIVE.valid_fixture_emission(mode, 0, out, err))
            self.assertFalse(NATIVE.valid_fixture_emission(mode, 71, out, err))
            self.assertFalse(NATIVE.valid_fixture_emission(mode, 0, out + b'x', err))
            self.assertFalse(NATIVE.valid_fixture_emission(mode, 0, out, err + b'x'))
        self.assertTrue(NATIVE.valid_fixture_emission('failed-exit', 71, b'S relayd\nI sshd\n', b''))
        for rc, out, err in ((0, b'S relayd\n', b''), (78, b'S relayd\n', b''), (71, b'S relayd', b''), (71, b'? relayd\n', b''), (71, b'', b''), (71, b'S relayd\n', b'error')):
            self.assertFalse(NATIVE.valid_fixture_emission('failed-exit', rc, out, err))
        self.assertFalse(NATIVE.valid_fixture_emission('arbitrary', 0, b'', b''))
