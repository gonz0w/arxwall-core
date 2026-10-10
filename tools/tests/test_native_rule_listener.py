# SPDX-License-Identifier: BSD-3-Clause
"""Listener acceptance requires all outcomes and safe explicit input transfer."""
import importlib.util
import io
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('listener', Path(__file__).resolve().parents[1] / 'native-rule-listener.py')
LISTENER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LISTENER)
FIXTURE = importlib.util.spec_from_file_location('supervision_tests', Path(__file__).with_name('test_native_rule_supervision.py'))
TESTS = importlib.util.module_from_spec(FIXTURE)
FIXTURE.loader.exec_module(TESTS)


class NativeRuleListenerTests(unittest.TestCase):
    def test_static_pie_refuses_loader_dependencies_and_malformed_tables(self):
        data = bytearray(512)
        data[:7] = b'\x7fELF\x02\x01\x01'
        struct.pack_into('<HHIQQ', data, 16, 3, 62, 1, 256, 64)
        struct.pack_into('<HHH', data, 52, 64, 56, 2)
        struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, 512, 512, 4096)
        struct.pack_into('<IIQQQQQQ', data, 120, 2, 6, 288, 288, 0, 32, 32, 8)
        struct.pack_into('<qQqQ', data, 288, 7, 0, 0, 0)
        self.assertTrue(LISTENER.static_pie_amd64_elf(data))
        for offset, fmt, value in ((16, '<H', 2), (18, '<H', 183), (24, '<Q', 1024),
                                   (32, '<Q', (1 << 64) - 1), (120, '<I', 3),
                                   (152, '<Q', 8193), (288, '<q', 1), (288, '<q', 22),
                                   (288, '<q', 0x7ffffffd), (288, '<q', 0x7fffffff),
                                   (304, '<q', 7)):
            changed = bytearray(data)
            struct.pack_into(fmt, changed, offset, value)
            self.assertFalse(LISTENER.static_pie_amd64_elf(changed))
        self.assertFalse(LISTENER.static_pie_amd64_elf(data[:200]))

    def test_every_new_and_previous_outcome_required(self):
        report = TESTS.NativeRuleSupervisionTests().receipt()
        transport = LISTENER.TRANSPORT
        report['probes']['rule-transport'] = {'exit': 0, 'stdout': '\n'.join(
            ['--- PASS: ' + name + ' (0.00s)' for name in transport.TESTS] + list(transport.ASSERTIONS))}
        report['listener_static_amd64_elf'] = True
        probe = {'exit': 0, 'stdout': '\n'.join(['--- PASS: ' + name + ' (0.00s)'
                 for name in LISTENER.TESTS] + list(LISTENER.ASSERTIONS))}
        report['probes']['rule-listener'] = probe
        self.assertTrue(LISTENER.qualified(report))
        for token in (*LISTENER.TESTS, *LISTENER.ASSERTIONS):
            changed = probe | {'stdout': probe['stdout'].replace(token, '')}
            self.assertFalse(LISTENER.qualified(report | {'probes': report['probes'] | {'rule-listener': changed}}))
        for name in report['probes']:
            self.assertFalse(LISTENER.qualified(report | {'probes': report['probes'] | {name: {'exit': 1}}}))
        self.assertFalse(LISTENER.qualified(report | {'listener_static_amd64_elf': False}))

    def test_source_closure_refuses_missing_and_symlinked_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'native/pfrule').mkdir(parents=True)
            entry = root / 'native/pfrule/listener.c'
            entry.write_text('/* public */')
            with patch.object(LISTENER, 'ROOT', root):
                data = LISTENER.source_archive()
                entry.unlink()
                with self.assertRaises(ValueError):
                    LISTENER.source_archive()
                entry.symlink_to(root / 'missing')
                with self.assertRaises(ValueError):
                    LISTENER.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(archive.getnames(), ['native/pfrule/listener.c'])
