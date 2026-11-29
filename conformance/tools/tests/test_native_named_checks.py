# SPDX-License-Identifier: BSD-3-Clause
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('native_named_checks', ROOT / 'tools/native-named-checks.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def public_receipt():
    return json.dumps(dict(version=1, kind=M.KIND, profile='openbsd-7.9-amd64', passed=M.CHECKS)).encode()


def receipt():
    v = dict.fromkeys(('independent_components_passed', 'source_inputs_unchanged', 'bootstrap_key_rejected',
                       'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged'), True)
    v['service_snapshot_kind'] = 'passive-accounting-name-set'
    v['probes'] = {'independent-component-tests': {'exit': 0, 'passed': True},
                   'named-controller-root-refusal': {'exit': 1, 'refused': True},
                   'independent-named-consumers': {'exit': 0, 'stdout': public_receipt(), 'stderr': ''}}
    return v


class NamedConsumerTests(unittest.TestCase):
    def test_every_outcome_and_all_preservation_authority_cleanup_gates_required(self):
        self.assertTrue(M.qualified(receipt()))
        for key in receipt().keys() - {'probes'}:
            v = receipt(); v[key] = False
            self.assertFalse(M.qualified(v), key)
        for name in M.PROBES:
            v = receipt(); del v['probes'][name]
            self.assertFalse(M.qualified(v), name)
        for check in M.CHECKS:
            v = json.loads(public_receipt()); v['passed'].remove(check)
            self.assertFalse(M.valid_probe(0, json.dumps(v)))
        for value in (True, 1, '0', None):
            self.assertFalse(M.valid_probe(value, public_receipt()))
        v = json.loads(public_receipt()); v['passed'] = v['passed'][::-1]
        self.assertFalse(M.valid_probe(0, json.dumps(v)))
        self.assertFalse(M.valid_probe(0, public_receipt().decode().replace('"version": 1', '"version": 1, "version": 1')))
        v['profile'] = 'portable-consumers'
        self.assertFalse(M.valid_probe(0, json.dumps(v)))

    def test_source_symlinks_and_process_census_ambiguity_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / 'go.mod').write_text('module fixture\n')
            (root / 'src').mkdir()
            (root / 'src/public.go').write_text('package fixture\n')
            self.assertIn('src/public.go', M.inputs(root, ('src',), ('go.mod',)))
            (root / 'src/public.go').unlink()
            (root / 'src/public.go').symlink_to(root / 'go.mod')
            with self.assertRaises(ValueError): M.inputs(root, ('src',), ('go.mod',))
            # The shared VM selects C/Go/bootstrap text too, beyond the product
            # Go directories. Omitting these must not become a qualified run.
            names = ('tools/native-spike/boundary.c', 'tools/native-spike/go/main.go',
                     'tools/native-spike/testdata/README.md', 'tools/native-spike/testdata/native.txt')
            for name in names:
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('public fixture\n')
            self.assertEqual(set(M.infrastructure(root)), set(names))
            self.assertEqual(set(M.inputs(root, (), M.infrastructure(root))), set(names))
        self.assertEqual(M.process_names(b'sshd\nntpd\nsshd\n'), b'ntpd\nsshd\n')
        self.assertNotEqual(M.process_names(b'sshd\n'), M.process_names(b'ntpd\nsshd\n'))
        for data in (b'', b'ntpd', b'\n', b'\xff\n', b'bad\x01\n', b'x' * 4097 + b'\n', b'a\n' * 16385):
            with self.assertRaises(ValueError): M.process_names(data)

    def test_preparation_allowance_restores_original_transport_without_retry(self):
        experiment = M.ConsumerExperiment({}, {})
        with patch.object(M, 'VM') as vm:
            original = vm.remote
            def prepared(config, report): vm.remote(config, 'true')
            with patch.object(experiment, '_prepare', side_effect=prepared) as run:
                experiment.prepare(Path('/unused'), {})
                self.assertEqual(run.call_count, 1)
                self.assertEqual(vm.command.call_count, 1)
                self.assertIn('-oConnectTimeout=15', vm.command.call_args.args[0])
                self.assertIs(vm.remote, original)
            vm.command.reset_mock()
            with patch.object(experiment, '_prepare', side_effect=ValueError('preparation failure')) as run:
                with self.assertRaises(ValueError): experiment.prepare(Path('/unused'), {})
                self.assertEqual(run.call_count, 1)
                vm.command.assert_not_called()
                self.assertIs(vm.remote, original)

    def test_native_checklist_matches_independent_executable(self):
        source = (ROOT / 'internal/readcheck/named_checks.go').read_text()
        for name in M.CHECKS: self.assertIn('"' + name + '"', source)
        provenance = json.loads((ROOT / 'internal/readcheck/fixtures/provenance.json').read_text())['service_checks']
        self.assertEqual(provenance['source_revision'], '211d224c74da5a59ee69a24d17b23df0f2eda845')
        self.assertEqual(provenance['license'], 'BSD-3-Clause')
        path = ROOT / 'internal/readcheck/fixtures/service-checks-v1-examples.json'
        self.assertEqual(M.digest(path), provenance['sha256'])
        self.assertEqual(len(json.loads(path.read_text())['fixtures']), 18)
