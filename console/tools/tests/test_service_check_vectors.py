# SPDX-License-Identifier: BSD-3-Clause
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ServiceCheckVectorTests(unittest.TestCase):
    def test_published_bytes_revision_license_and_cases(self):
        pin = json.loads((ROOT / 'testdata/service-checks-provenance.json').read_text())
        data = (ROOT / 'testdata/service-checks-v1-examples.json').read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), pin['sha256'])
        self.assertEqual(pin['license'], 'BSD-3-Clause')
        self.assertEqual(pin['source_revision'], '211d224c74da5a59ee69a24d17b23df0f2eda845')
        self.assertEqual(pin['source_file'], 'docs/contracts/service-checks-v1-examples.json')
        fixtures = json.loads(data)['fixtures']
        self.assertEqual(len(fixtures), 18)
        self.assertEqual(len({v['name'] for v in fixtures}), 18)
        self.assertEqual({v['status'] for v in fixtures}, {200, 400, 404, 410, 503})
        self.assertEqual(pin['kind'], 'synthetic-contract-vectors-not-native-evidence')
