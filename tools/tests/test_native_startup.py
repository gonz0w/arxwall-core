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
            (root / 'cmd/arxwall-core/main.go').write_text('package fixture\n')
            (root / '.tools/management.token').write_text('private-fixture-value')
            with patch.object(STARTUP, 'ROOT', root):
                data = STARTUP.source_archive()
                (root / 'internal/management/escape.go').symlink_to(root / '.tools/management.token')
                with self.assertRaises(ValueError):
                    STARTUP.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(len(archive.getnames()), 3)
            self.assertNotIn(b'private-fixture-value', data)

    def test_each_required_probe_failure_prevents_success(self):
        for failed in range(4):
            report = {'probes': {}}
            results = [(int(index == failed), b'assertion name only', b'') for index in range(4)]
            with patch.object(STARTUP.VM, 'remote', side_effect=results):
                STARTUP.StartupExperiment(Path('/unused')).probe(Path('/unused/config'), report)
            self.assertFalse(report['startup_tests_passed'])
