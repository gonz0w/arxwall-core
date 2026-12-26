# SPDX-License-Identifier: BSD-3-Clause
"""Portable package-source guard; native pkg_create/install remain required."""
from pathlib import Path
import unittest


class OpenBSDPackageManifestTests(unittest.TestCase):
    def test_ordinary_and_commissioned_paths_are_unique_and_inert(self):
        package = Path(__file__).resolve().parents[2] / 'packaging/openbsd'
        for manifests in (('PLIST',), ('PLIST', 'PLIST.commissioned'), ('PLIST', 'PLIST.observation')):
            with self.subTest(manifests=manifests):
                paths = []
                for manifest in manifests:
                    for line in (package / manifest).read_text().splitlines():
                        fields = line.split()
                        if not fields or fields[0] in ('@comment', '@owner', '@group', '@mode'):
                            continue
                        if fields[0] in ('@bin', '@dir'):
                            paths.append(fields[1])
                        else:
                            self.assertFalse(fields[0].startswith('@'), line)
                            paths.append(fields[0])
                self.assertEqual(len(paths), len(set(paths)), 'duplicate package path')
                for name in ('provision-planning.sh', 'arxwall_planning.rc',
                             'arxwall_changes.rc', 'stage-verifier.sh'):
                    self.assertEqual(f'share/arxwall/{name}' in paths,
                                     'PLIST.commissioned' in manifests)
                self.assertFalse(any('rc.d/' in p for p in paths))
                self.assertFalse(any(p.endswith(('.token', 'planning-principal.json',
                                                 'observation.sha256', 'changes.sha256',
                                                 '.key', '.crt')) for p in paths))
                self.assertIn('bin/arxwall-console', paths)
                self.assertIn('share/arxwall/console-startup.md', paths)
                self.assertIn('share/arxwall/licenses/console/LICENSE', paths)
                self.assertIn('share/arxwall/licenses/htmx/LICENSE', paths)
                self.assertIn('share/arxwall/licenses/htmx/source.json', paths)


if __name__ == '__main__':
    unittest.main()
