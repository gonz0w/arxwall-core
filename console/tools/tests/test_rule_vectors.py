# SPDX-License-Identifier: BSD-3-Clause
"""Published synthetic vectors retain their independently pinned provenance."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class RuleVectorTests(unittest.TestCase):
    def test_pin_hash_license_and_vector_names(self):
        pin = json.loads((ROOT / 'testdata/pf-rules-provenance.json').read_text())
        data = (ROOT / 'testdata/pf-rules-v1-examples.json').read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), pin['sha256'])
        self.assertEqual(pin['license'], 'BSD-3-Clause')
        self.assertEqual(pin['source_revision'], '53f5996813be7e5e889e6f535e9083e01f52db3f')
        self.assertEqual(pin['source_file'], 'docs/contracts/pf-rules-v1-examples.json')
        self.assertEqual({v['name'] for v in json.loads(data)},
                         {'precision-page', 'empty', 'missing', 'stale', 'summary', 'unconfigured'})
