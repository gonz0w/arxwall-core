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
