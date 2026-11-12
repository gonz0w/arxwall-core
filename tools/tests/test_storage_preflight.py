# SPDX-License-Identifier: BSD-3-Clause
"""Storage limits use tiny deterministic source fixtures, not native workloads."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cache', TOOLS / 'ci-cache.py')
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)

class StoragePreflightTests(unittest.TestCase):
    def test_peak_counts_towards_budget(self):
        with patch.object(cache, 'allocated_bytes', return_value=19_000_000_000), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(total=2_000_000_000_000, free=900_000_000_000)):
            with self.assertRaisesRegex(ValueError, 'budget'):
                cache.storage_preflight([Path('.')])

    def test_reserve_after_peak(self):
        with patch.object(cache, 'allocated_bytes', return_value=0), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(total=2_000_000_000_000, free=201_000_000_000)):
            with self.assertRaisesRegex(ValueError, 'reserve'):
                cache.storage_preflight([Path('.')])

    def test_boundary_passes(self):
        with patch.object(cache, 'allocated_bytes', return_value=18_000_000_000), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(total=2_000_000_000_000, free=202_000_000_000)):
            cache.storage_preflight([Path('.')])

    def test_unavailable_measurement_fails_closed(self):
        with patch.object(cache, 'allocated_bytes', side_effect=OSError('unavailable')):
            with self.assertRaises(OSError):
                cache.storage_preflight([Path('.')])

    def test_isolated_import(self):
        import subprocess, sys
        code = "import importlib.util; s=importlib.util.spec_from_file_location('cache', %r); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)" % str(TOOLS / 'ci-cache.py')
        subprocess.run([sys.executable, '-I', '-B', '-c', code], check=True, capture_output=True)

    def test_go_wrapper_stops_before_go_on_preflight_failure(self):
        import os, subprocess, tempfile
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tools').mkdir()
            (root / '.tools/go/bin').mkdir(parents=True)
            (root / 'fakebin').mkdir()
            script = root / 'tools/go.sh'
            script.write_bytes((TOOLS / 'go.sh').read_bytes())
            marker = root / 'go-ran'
            go = root / '.tools/go/bin/go'
            go.write_text('#!/bin/sh\ntouch "' + str(marker) + '"\n')
            go.chmod(0o700)
            python = root / 'fakebin/python3'
            python.write_text('#!/bin/sh\nexit 23\n')
            python.chmod(0o700)
            result = subprocess.run(['sh', str(script), 'test'], env={**os.environ, 'PATH': str(root / 'fakebin') + ':' + os.defpath}, capture_output=True)
            self.assertEqual(result.returncode, 23)
            self.assertFalse(marker.exists())

    def test_small_bsd_filesystem_uses_proportional_reserve(self):
        with patch.object(cache, 'allocated_bytes', return_value=0), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(total=40_000_000_000, free=6_000_000_000)):
            cache.storage_preflight([Path('.')])

    def test_go_wrapper_preserves_stdout_on_success(self):
        import os, subprocess, tempfile
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tools').mkdir()
            (root / '.tools/go/bin').mkdir(parents=True)
            (root / 'fakebin').mkdir()
            script = root / 'tools/go.sh'
            script.write_bytes((TOOLS / 'go.sh').read_bytes())
            (root / '.go-version').write_text('1.27.1\n')
            go = root / '.tools/go/bin/go'
            go.write_text('#!/bin/sh\ncase "$1" in version) echo "go version go1.27.1 fixture";; fmt) :;; *) echo command-output;; esac\n')
            go.chmod(0o700)
            python = root / 'fakebin/python3'
            python.write_text('#!/bin/sh\necho capacity-diagnostic\n')
            python.chmod(0o700)
            env = {**os.environ, 'PATH': str(root / 'fakebin') + ':' + os.defpath}
            for command, expected in [('fmt', ''), ('test', 'command-output\n')]:
                with self.subTest(command=command):
                    result = subprocess.run(['sh', str(script), command], env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, expected)
                    self.assertEqual(result.stderr, 'capacity-diagnostic\n')
