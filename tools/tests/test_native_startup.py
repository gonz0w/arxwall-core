# SPDX-License-Identifier: BSD-3-Clause
"""Startup transfer remains narrow and every required probe gates success."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_startup', Path(__file__).resolve().parents[1] / 'native-startup.py')
STARTUP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STARTUP)


class NativeStartupTests(unittest.TestCase):
    def test_transfer_excludes_authority_and_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in (*STARTUP.DIRECTORIES, 'docs/contracts', '.tools'):
                (root / path).mkdir(parents=True)
            (root / 'go.mod').write_text('module fixture\n')
            (root / STARTUP.EXAMPLES).write_text('{}\n')
            (root / STARTUP.HISTORY_EXAMPLES).write_text('{}\n')
            (root / STARTUP.RULE_EXAMPLES).write_text('{}\n')
            (root / STARTUP.SERVICE_EXAMPLES).write_text('{}\n')
            (root / STARTUP.CHECK_EXAMPLES).write_text('{}\n')
            (root / 'cmd/arxwall-core/main.go').write_text('package fixture\n')
            (root / 'internal/policy/draft.go').write_text('package policy\n')
            (root / 'internal/policy/draft_test.go').write_text('package policy\n')
            (root / '.tools/management.token').write_text('private-fixture-value')
            with patch.object(STARTUP, 'ROOT', root):
                data = STARTUP.source_archive()
                (root / 'internal/management/escape.go').symlink_to(root / '.tools/management.token')
                with self.assertRaises(ValueError):
                    STARTUP.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(len(archive.getnames()), 8)
                self.assertIn('internal/policy/draft.go', archive.getnames())
                self.assertNotIn('internal/policy/draft_test.go', archive.getnames())
            self.assertNotIn(b'private-fixture-value', data)

    def test_native_build_dependencies_are_staged_without_unrelated_tests(self):
        with tarfile.open(fileobj=io.BytesIO(STARTUP.source_archive())) as archive:
            names = set(archive.getnames())
        for package in ('internal/gateway', 'internal/policycompiler', 'internal/adminverifier'):
            sources = {str(path.relative_to(STARTUP.ROOT)) for path in
                       (STARTUP.ROOT / package).glob('*.go') if not path.name.endswith('_test.go')}
            self.assertTrue(sources)
            self.assertEqual(sources, {name for name in names if name.startswith(package + '/')})

    def test_each_required_probe_failure_prevents_success(self):
        for failed in range(4):
            report = {'probes': {}}
            results = [(int(index == failed), b'assertion name only', b'') for index in range(4)]
            with patch.object(STARTUP.VM, 'remote', side_effect=results):
                STARTUP.StartupExperiment(Path('/unused')).probe(Path('/unused/config'), report)
            self.assertFalse(report['startup_tests_passed'])

    def test_zero_exit_missing_or_partial_assertions_is_not_success(self):
        report = {'probes': {}}
        with patch.object(STARTUP.VM, 'remote', return_value=(0, b'PASS\n', b'')):
            STARTUP.StartupExperiment(Path('/unused')).probe(Path('/unused/config'), report)
        self.assertFalse(report['startup_tests_passed'])
        outputs = []
        for name, probe in report['probes'].items():
            if name == 'startup-cli-native-composition':
                output = ''.join('PASS ' + check + '\n' for check in sorted(STARTUP.CLI_CHECKS))
            else:
                output = ''.join(f'--- PASS: {test} (0.00s)\n' for test in probe['required_tests']) + 'PASS\n'
            outputs.append((0, output.encode(), b''))
        with patch.object(STARTUP.VM, 'remote', side_effect=outputs):
            STARTUP.StartupExperiment(Path('/unused')).probe(Path('/unused/config'), report)
        self.assertTrue(report['startup_tests_passed'])
        for index in range(len(outputs)):
            altered = list(outputs)
            altered[index] = (0, b'PASS\n', b'')
            with patch.object(STARTUP.VM, 'remote', side_effect=altered):
                STARTUP.StartupExperiment(Path('/unused')).probe(Path('/unused/config'), report)
            self.assertFalse(report['startup_tests_passed'])

    def test_changed_source_and_isolation_failures_reject_qualification(self):
        report = {'source_sha256': {'go.mod': 'expected'}, 'working_tree_dirty': False,
                  'startup_tests_passed': True, 'bootstrap_key_rejected': True,
                  'observation_snapshot_unchanged': True, 'vm_teardown': True, 'baseline_unchanged': True}
        with patch.object(STARTUP.VM, 'digest', return_value='changed'):
            self.assertFalse(STARTUP.qualified(report))
        with patch.object(STARTUP.VM, 'digest', return_value='expected'):
            self.assertTrue(STARTUP.qualified(report))
            for key in ('startup_tests_passed','bootstrap_key_rejected','observation_snapshot_unchanged','vm_teardown','baseline_unchanged'):
                self.assertFalse(STARTUP.qualified(report | {key: False}))
