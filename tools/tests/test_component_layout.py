# SPDX-License-Identifier: BSD-3-Clause
"""Reject stale sibling-source wiring without executing native harnesses."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def path_expression(node, names):
    if isinstance(node, ast.Name):
        return names[node.id]
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        return path_expression(node.value, names).parent
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return path_expression(node.left, names) / path_expression(node.right, names)
    raise ValueError("not a fixed layout expression")


class ComponentLayout(unittest.TestCase):
    def test_native_harnesses_select_only_combined_components(self):
        checked = set()
        for component in ("console", "conformance"):
            for script in (ROOT / component / "tools").glob("native-*.py"):
                names = {"ROOT": ROOT / component}
                for statement in ast.parse(script.read_text()).body:
                    if not isinstance(statement, ast.Assign):
                        continue
                    target = statement.targets[0]
                    targets = target.elts if isinstance(target, ast.Tuple) else [target]
                    if not any(isinstance(key, ast.Name) and key.id in {"CORE", "CONSOLE"} for key in targets):
                        continue
                    values = statement.value.elts if isinstance(target, ast.Tuple) else [statement.value]
                    for key, expression in zip(targets, values, strict=True):
                        if isinstance(key, ast.Name) and key.id in {"CORE", "CONSOLE"}:
                            actual = path_expression(expression, names)
                            expected = ROOT if key.id == "CORE" else ROOT / "console"
                            self.assertEqual(actual, expected, str(script))
                            checked.add(str(script.relative_to(ROOT)))
        self.assertEqual(len(checked), 11)

    def test_component_modules_do_not_import_product_implementations(self):
        for component in ("console", "conformance"):
            mod = (ROOT / component / "go.mod").read_text()
            self.assertIn("module github.com/gonz0w/arxwall-" + component + "\n", mod)
            self.assertNotIn("replace ", mod)
            for source in (ROOT / component).rglob("*.go"):
                if ".tools" in source.parts:
                    continue
                text = source.read_text()
                self.assertNotIn('"github.com/gonz0w/arxwall-core/', text, str(source))
                if component == "conformance":
                    self.assertNotIn('"github.com/gonz0w/arxwall-console/', text, str(source))


if __name__ == "__main__":
    unittest.main()
