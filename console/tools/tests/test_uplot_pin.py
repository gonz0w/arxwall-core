# SPDX-License-Identifier: BSD-3-Clause
"""Review is tied to exact upstream bytes, local SRI and the asset budget."""
import base64
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "internal/console/assets"


def verify(root):
    pin = json.loads((root / 'third_party/uplot.json').read_text())
    expected = json.loads((ROOT.parent / 'tools/chart-csp-spike/pins.json').read_text())
    if (pin["version"], pin["revision"]) != (expected["version"], expected["revision"]):
        raise ValueError("unreviewed revision")
    template = (root / 'internal/console/templates/console.html').read_text()
    total = 0
    for name in [*expected["assets"], "traffic.js"]:
        license_file = name == "LICENSE"
        path = root / ("third_party/uplot-LICENSE.txt" if license_file else "internal/console/assets/" + name)
        if path.is_symlink() or not path.is_file():
            raise ValueError("regular file required")
        data = path.read_bytes()
        if license_file:
            if not data.endswith(b"\n") or hashlib.sha256(data).hexdigest() != pin["assets"][name]["local_sha256"]:
                raise ValueError("license mismatch")
            data = data[:-1]  # Only the repository-required final LF is local.
        digest = hashlib.sha256(data).hexdigest()
        if name != "traffic.js" and digest != expected["assets"][name]["sha256"]:
            raise ValueError("unexpected upstream bytes")
        if digest != pin["assets"][name]["sha256"]:
            raise ValueError("inventory mismatch")
        if not license_file:
            total += len(data)
            integrity = "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()
            attr = "href" if name.endswith(".css") else "src"
            if pin["assets"][name]["integrity"] != integrity or template.count(
                    f'{attr}="/assets/{name}" integrity="{integrity}"') != 1:
                raise ValueError("local integrity mismatch")
    if total > 128 * 1024:
        raise ValueError("chart assets exceed budget")


class UPlotPinTests(unittest.TestCase):
    def test_reviewed_distribution_and_adapter(self):
        verify(ROOT)


    def test_refuse_replaced_or_remote_inputs(self):
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in ["third_party", "internal/console/assets", "internal/console/templates"]:
                shutil.copytree(ROOT / part, root / part)
            verify(root)
            file = root / "internal/console/assets/uPlot.min.css"
            data = file.read_bytes()
            file.write_bytes(data + b" ")
            with self.assertRaisesRegex(ValueError, "upstream"):
                verify(root)
            file.unlink()
            file.symlink_to(ASSETS / file.name)
            with self.assertRaisesRegex(ValueError, "regular file"):
                verify(root)
            file.unlink()
            file.write_bytes(data)
            page = root / "internal/console/templates/console.html"
            page.write_text(page.read_text().replace('/assets/uPlot.min.css', 'https://example.invalid/uPlot.min.css'))
            with self.assertRaisesRegex(ValueError, "integrity"):
                verify(root)
