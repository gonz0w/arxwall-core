# SPDX-License-Identifier: BSD-3-Clause
"""Narrow source transfer and failed native helper evidence handling."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_helper', Path(__file__).resolve().parents[1] / 'native-helper.py')
HELPER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPER)


class NativeHelperTests(unittest.TestCase):
    def test_transfer_excludes_unrelated_source_and_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in ('internal/pfhelper', 'tools/native-helper', '.tools'):
                (root / path).mkdir(parents=True)
            (root / 'internal/pfhelper/helper.go').write_text('package fixture\n')
            (root / 'tools/native-helper/launcher.c').write_text('int main(void) { return 0; }\n')
            (root / '.tools/credential').write_text('private-fixture-value')
            (root / 'internal/unrelated.go').write_text('package unrelated\n')
            with patch.object(HELPER, 'ROOT', root):
                data = HELPER.helper_archive()
                (root / 'internal/pfhelper/escape.go').symlink_to(root / '.tools/credential')
                with self.assertRaises(ValueError):
                    HELPER.helper_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(set(archive.getnames()), {'internal/pfhelper/helper.go', 'tools/native-helper/launcher.c'})
            self.assertNotIn(b'private-fixture-value', data)

    def test_failed_component_cannot_publish_success(self):
        def binding_probe(instance, config, report):
            report['binding_tests_passed'] = True
        report = {'probes': {}}
        experiment = HELPER.HelperExperiment(Path('/fixture/unused'))
        with patch.object(HELPER.BINDING.BindingExperiment, 'probe', binding_probe), patch.object(HELPER.VM, 'remote', side_effect=[(0, b'{}', b''), (1, b'failed-fixture', b'')]):
            experiment.probe(Path('/fixture/config'), report)
        self.assertFalse(report['helper_tests_passed'])
        self.assertEqual(report['probes']['helper-tests']['exit'], 1)
