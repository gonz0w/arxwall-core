# SPDX-License-Identifier: BSD-3-Clause
"""Verify nested Git source lookup using inert disposable source files only."""
import ast
import os
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "native-forwarding.py"
# Load only the pure Git lookup helper, never a native harness or VM machinery.
FUNCTION = next(node for node in ast.parse(SOURCE.read_text()).body
                if isinstance(node, ast.FunctionDef) and node.name == "committed_blob")
NAMESPACE = {"PurePosixPath": PurePosixPath, "subprocess": subprocess}
exec(compile(ast.Module(body=[FUNCTION], type_ignores=[]), str(SOURCE), "exec"), NAMESPACE)
committed_blob = NAMESPACE["committed_blob"]


class ComponentSourceTests(unittest.TestCase):
    def test_same_named_component_files_use_the_correct_committed_prefix(self):
        with tempfile.TemporaryDirectory(prefix="arxwall-component-source-") as temp:
            root = Path(temp)
            env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, env=env)
            git("init", "-b", "main")
            for key, value in (("user.name", "Test Author"), ("user.email", "author@example.invalid"),
                               ("commit.gpgsign", "false"), ("core.hooksPath", os.devnull),
                               ("maintenance.auto", "false"), ("gc.auto", "0")):
                git("config", key, value)
            for prefix, value in (("", b"core\n"), ("console", b"console\n"), ("conformance", b"conformance\n")):
                directory = root / prefix / "tools"
                directory.mkdir(parents=True)
                (directory / "identity.txt").write_bytes(value)
            git("add", ".")
            git("commit", "-m", "test: record distinct component fixtures")
            revision = git("rev-parse", "HEAD").decode().strip()
            for prefix, value in (("", b"core\n"), ("console", b"console\n"), ("conformance", b"conformance\n")):
                self.assertEqual(committed_blob(root / prefix, revision, "tools/identity.txt"), value)
                (root / prefix / "tools/identity.txt").write_bytes(b"uncommitted\n")
                self.assertEqual(committed_blob(root / prefix, revision, "tools/identity.txt"), value)

    def test_unsafe_or_noncanonical_paths_are_rejected_before_git(self):
        for path in ("", "/absolute", "../core/file", "tools/../file", "./file", "tools//file"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                committed_blob(Path("/not-an-existing-repository"), "unused", path)


if __name__ == "__main__":
    unittest.main()
