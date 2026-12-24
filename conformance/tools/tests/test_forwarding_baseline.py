# SPDX-License-Identifier: BSD-3-Clause
"""Check the short Core window with only two pool workers free."""
import concurrent.futures
import threading
import unittest
from unittest.mock import patch

from test_native_forwarding import NATIVE


class BaselineTests(unittest.TestCase):
    def test_reads_overlap_and_keep_their_guest_identity(self):
        barrier = threading.Barrier(3, timeout=3)
        configs = {role: object() for role in NATIVE.ROLES}

        def read(vm, config):
            barrier.wait()
            return config

        with concurrent.futures.ThreadPoolExecutor(2) as pool, patch.object(NATIVE, 'snapshot', read):
            self.assertEqual(NATIVE.core_baseline(None, configs, pool), configs)

    def test_failure_waits_for_every_started_read(self):
        configs = dict.fromkeys(NATIVE.ROLES)
        for failed in NATIVE.ROLES:
            done = set()

            def read(vm, role):
                done.add(role)
                if role == failed:
                    raise ValueError('missing baseline')

            with concurrent.futures.ThreadPoolExecutor(2) as pool, patch.object(NATIVE, 'snapshot', read):
                with self.assertRaisesRegex(ValueError, 'missing baseline'):
                    NATIVE.core_baseline(None, {role: role for role in configs}, pool)
                self.assertEqual(done, set(configs))
