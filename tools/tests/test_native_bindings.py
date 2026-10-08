# SPDX-License-Identifier: BSD-3-Clause
"""Native toolchain integrity and narrow source-transfer regression tests."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('native_bindings', Path(__file__).resolve().parents[1] / 'native-bindings.py')
BINDING = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BINDING)


class NativeBindingTests(unittest.TestCase):
    def fixture(self, root):
        package = root / BINDING.PACKAGE
        package.mkdir(parents=True)
        (root / 'go.mod').write_text('module fixture\n')
        (package / 'fixture.go').write_text('package fixture\n')
        (root / '.tools').mkdir()
        (root / '.tools/credential').write_text('private-fixture-value')
        return package

    def test_source_transfer_excludes_credentials_and_unrelated_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            (root / 'unrelated.go').write_text('package unrelated\n')
            with patch.object(BINDING, 'ROOT', root):
                data = BINDING.source_archive()
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(set(archive.getnames()), {'go.mod', 'internal/platform/openbsd/fixture.go'})
            self.assertNotIn(b'private-fixture-value', data)

    def test_symlinked_source_file_or_parent_cannot_escape_transfer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = self.fixture(root)
            alias = package / 'escape.go'
            alias.symlink_to(root / '.tools/credential')
            with patch.object(BINDING, 'ROOT', root), self.assertRaises(ValueError):
                BINDING.source_archive()
            alias.unlink()
            package.rename(root / 'outside')
            package.symlink_to(root / 'outside', target_is_directory=True)
            with patch.object(BINDING, 'ROOT', root), self.assertRaises(ValueError):
                BINDING.source_archive()

    def test_cached_go_archive_is_verified_not_silently_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache = root / '.tools/native-toolchains'
            cache.mkdir(parents=True)
            target = cache / (BINDING.GO['version'] + '.openbsd-amd64.tar.gz')
            target.write_bytes(b'changed-toolchain')
            with patch.object(BINDING, 'ROOT', root), patch.object(BINDING.urllib.request, 'urlopen') as download:
                with self.assertRaises(ValueError):
                    BINDING.fetch_go()
                download.assert_not_called()

    def test_symlinked_partial_archive_cannot_redirect_download(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache = root / '.tools/native-toolchains'
            cache.mkdir(parents=True)
            target = cache / (BINDING.GO['version'] + '.openbsd-amd64.tar.gz')
            outside = root / 'outside'
            target.with_suffix('.part').symlink_to(outside)
            with patch.object(BINDING, 'ROOT', root), self.assertRaises(ValueError):
                BINDING.fetch_go()
            self.assertFalse(outside.exists())
