# SPDX-License-Identifier: BSD-3-Clause
"""The public source digest exception must not suppress actual secret findings."""
from pathlib import Path
import json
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

            def check_scan(path, line_number):
                result = subprocess.run(
                    [str(SCANNER), 'dir', '--redact', '--no-banner', '--config',
                     str(ROOT / '.gitleaks.toml'), '--report-format', 'json',
                     '--report-path', '-', str(root)],
                    capture_output=True, timeout=15)
                case = (name, source, path.name, line_number)
                self.assertEqual(result.returncode, 0 if line_number is None else 1, case)
                # Report only rule and location on failure, never the scanned text.
                findings = [(item['RuleID'], Path(item['File']).name, item['StartLine'])
                            for item in json.loads(result.stdout)]
                expected = [] if line_number is None else [('generic-api-key', path.name, line_number)]
                self.assertEqual(findings, expected, case)

            check_scan(receipt, None)
            # A reproducible synthetic positive with four of each hex digit.
            marker = ''.join(('ad28bc106fe95734', 'f42a89e301bd6c75',
                              '38bc172a549ef06d', 'd4a658931b7cfe02'))
            receipt.write_text(line + 'api_key = "' + marker + '"\n')
            check_scan(receipt, 2)
            receipt.write_text('')
            elsewhere = root / 'elsewhere.json'
            elsewhere.write_text(line)
            check_scan(elsewhere, 1)
