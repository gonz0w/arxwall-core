# SPDX-License-Identifier: BSD-3-Clause
"""Vendored distribution and preserved license must match the explicit pin."""
import base64
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class HTMXPinTests(unittest.TestCase):
    def test_upstream_distribution_and_license(self):
        pin = json.loads((ROOT / 'third_party/htmx.json').read_text())
        data = (ROOT / 'internal/console/assets/htmx.min.js').read_bytes()
        license_data = (ROOT / 'third_party/htmx-LICENSE.txt').read_bytes()
        self.assertEqual(pin['version'], '2.0.11')
        self.assertEqual(pin['license'], 'BSD-0-Clause')
        self.assertEqual(hashlib.sha256(data).hexdigest(), pin['asset_sha256'])
        self.assertEqual('sha384-' + base64.b64encode(hashlib.sha384(data).digest()).decode(), pin['asset_integrity'])
        self.assertEqual(hashlib.sha256(license_data).hexdigest(), pin['license_sha256'])
        self.assertIn(pin['asset_integrity'], (ROOT / 'internal/console/templates/console.html').read_text())
