# SPDX-License-Identifier: BSD-3-Clause
"""Required native failures and source integrity cannot publish success."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_cache', Path(__file__).resolve().parents[1] / 'native-cache.py')
CACHE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CACHE)


class NativeCacheTests(unittest.TestCase):
    def test_failed_probe_is_not_qualification(self):
        report = {'probes': {}}
        with patch.object(CACHE.VM, 'remote', return_value=(1, b'failed synthetic test', b'')):
            CACHE.CacheExperiment().probe(Path('/fixture/config'), report)
        self.assertFalse(report['cache_tests_passed'])

    def test_unprivileged_runner_leaves_unreadable_root_cwd(self):
        report = {'probes': {}}
        with patch.object(CACHE.VM, 'remote', return_value=(1, b'', b'')) as remote:
            CACHE.CacheExperiment().probe(Path('/fixture/config'), report)
        script = remote.call_args.args[1]
        self.assertIn("su -m nobody -c 'set -eu\ncd /home/arxwall-cache\nexec ", script)

    def test_zero_exit_with_missing_or_skipped_tests_fails(self):
        report = {'probes': {}}
        for output in (b'PASS\n', b'--- SKIP: TestTrafficExactDeltaAndZero (0.00s)\nPASS\n'):
            with self.subTest(output=output):
                with patch.object(CACHE.VM, 'remote', return_value=(0, output, b'')):
                    CACHE.CacheExperiment().probe(Path('/fixture/config'), report)
                self.assertFalse(report['cache_tests_passed'])

    def test_required_tests_and_final_pass_are_needed(self):
        report = {'probes': {}}
        with patch.object(CACHE.VM, 'remote', return_value=(0, b'PASS\n', b'')):
            CACHE.CacheExperiment().probe(Path('/fixture/config'), report)
        output = ''.join(f'--- PASS: {name} (0.00s)\n' for name in report['required_cache_tests']).encode()
        with patch.object(CACHE.VM, 'remote', return_value=(0, output + b'PASS\n', b'')):
            CACHE.CacheExperiment().probe(Path('/fixture/config'), report)
        self.assertTrue(report['cache_tests_passed'])
        with patch.object(CACHE.VM, 'remote', return_value=(0, output, b'')):
            CACHE.CacheExperiment().probe(Path('/fixture/config'), report)
        self.assertFalse(report['cache_tests_passed'])

    def test_changed_source_or_isolation_failure_cannot_qualify(self):
        report = {'source_sha256': {'go.mod': 'expected'}, 'cache_tests_passed': True,
                  'working_tree_dirty': False, 'bootstrap_key_rejected': True,
                  'observation_snapshot_unchanged': True, 'vm_teardown': True, 'baseline_unchanged': True}
        with patch.object(CACHE.VM, 'digest', return_value='changed'):
            self.assertFalse(CACHE.qualification_passed(report))
        with patch.object(CACHE.VM, 'digest', return_value='expected'):
            self.assertTrue(CACHE.qualification_passed(report))
            for key in ('cache_tests_passed', 'bootstrap_key_rejected', 'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged'):
                with self.subTest(key=key):
                    self.assertFalse(CACHE.qualification_passed(report | {key: False}))
            self.assertFalse(CACHE.qualification_passed(report | {'working_tree_dirty': True}))

    def test_source_closure_includes_transitive_product_dependencies(self):
        hashes = CACHE.CacheExperiment().source_hashes()
        for name in ('internal/observation/history.go', 'internal/pfhelper/client.go', 'internal/platform/openbsd/security.go'):
            self.assertIn(name, hashes)

    def test_symlink_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'internal/observation').mkdir(parents=True)
            (root / 'internal/inventory').mkdir()
            (root / 'go.mod').write_text('module fixture\n')
            (root / 'internal/observation/escape.go').symlink_to(root / 'go.mod')
            with patch.object(CACHE, 'ROOT', root):
                with self.assertRaises(ValueError):
                    CACHE.CacheExperiment().source_hashes()
