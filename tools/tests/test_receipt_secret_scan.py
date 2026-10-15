# SPDX-License-Identifier: BSD-3-Clause
"""The public source digest exception must not suppress actual secret findings."""
from pathlib import Path
import json
import random
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCANNER = ROOT / '.tools/bin/gitleaks'


@unittest.skipUnless(SCANNER.is_file(), 'pinned scanner bootstrap required')
class ReceiptScanTests(unittest.TestCase):
    def test_exception_requires_exact_path_and_line(self):
        for name in ('management-2026-10-08.json', 'startup-2026-10-08.json', 'history-management-2026-10-09.json', 'service-observations-2026-10-10.json', 'ntpd-status-component-2026-10-15.json'):
            with self.subTest(receipt=name):
                self.check_receipt(name)
        self.check_receipt('history-management-2026-10-09.json', 'internal/management/credential_symlink_test.go')
        self.check_receipt('service-observations-2026-10-10.json', 'internal/management/credential_symlink_test.go')
        self.check_receipt('ntpd-status-component-2026-10-15.json', 'internal/management/credential_symlink_test.go')

    def check_receipt(self, name, source='internal/management/credential.go'):
        evidence = json.loads((ROOT / 'docs/research/M1' / name).read_text())
        line = json.dumps(source) + ': ' + json.dumps(evidence['source_sha256'][source]) + ',\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt = root / 'docs/research/M1' / name
            receipt.parent.mkdir(parents=True)
            receipt.write_text(line)

            def scan():
                result = subprocess.run([str(SCANNER), 'dir', '--redact', '--no-banner', '--config',
                                         str(ROOT / '.gitleaks.toml'), str(root)], capture_output=True, timeout=15)
                return result.returncode

            self.assertEqual(scan(), 0)
            # Each hex symbol occurs four times: entropy stays at 4 bits/symbol.
            # An unconstrained random hex token can fall below the scanner's
            # threshold and intermittently pass scanning despite this assertion.
            marker = ''.join(random.SystemRandom().sample('0123456789abcdef' * 4, 64))
            receipt.write_text(line + 'api_key = "' + marker + '"\n')
            self.assertEqual(scan(), 1)
            receipt.write_text('')
            (root / 'elsewhere.json').write_text(line)
            self.assertEqual(scan(), 1)
