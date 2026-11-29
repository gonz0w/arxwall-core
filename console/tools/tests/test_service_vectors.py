# SPDX-License-Identifier: BSD-3-Clause
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ServiceVectorTests(unittest.TestCase):
    def test_published_bytes_revision_license_and_cases(self):
        pin = json.loads((ROOT / 'testdata/services-provenance.json').read_text())
        data = (ROOT / 'testdata/services-v1-examples.json').read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), pin['sha256'])
        self.assertEqual(pin['license'], 'BSD-3-Clause')
        self.assertEqual(pin['source_revision'], '60aff84e2a01012704baa08be0f4529a3689def4')
        self.assertEqual(pin['source_file'], 'docs/contracts/services-v1-examples.json')
        self.assertEqual({v['name'] for v in json.loads(data)['fixtures']},
                         {'successful_absence', 'mixed_process_states', 'stale_after_timeout', 'missing_after_denial'})
