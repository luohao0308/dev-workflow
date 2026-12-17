import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core/scripts"))
import workflow_dependencies as deps  # noqa: E402


class DependencyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.modules: list[dict] = []

    def package(self, cwd, data):
        source = cwd + ("/package.json" if isinstance(data, dict) else "/pyproject.toml")
        path = self.root / source
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data) if isinstance(data, dict) else data, encoding="utf-8")
        self.modules.append({"source": source, "cwd": cwd})
        return path

    def impact(self):
        return deps.dependency_impact(self.root, self.modules, ["packages/lib/deleted.ts"])

    def test_nested_cycle_and_unrelated_edges(self):
        self.package("packages", {"name": "parent"})
        self.package("packages/lib", {"name": "@org/lib", "dependencies": {"client": "*"}})
        self.package("sdk", {"name": "client", "dependencies": {"@org/lib": "workspace:*"}})
        self.package("web", {"devDependencies": {"client": "*", "other": "*"}})
        self.package("unused", {"name": "other"})
        result = self.impact()
        self.assertEqual(result["direct"], ["packages/lib"])
        self.assertEqual(result["consumers"], ["sdk", "web"])
        self.assertEqual(
            {e["source"] for e in result["edges"]},
            {"web/package.json", "sdk/package.json", "packages/lib/package.json"},
        )
        self.assertEqual(result["issues"], [])

    def test_duplicate_and_unreadable(self):
        self.package("packages/lib", {"name": "a"})
        self.package("second", {"name": "a"})
        self.package("client", {"dependencies": {"a": "*"}})
        self.package("huge", " " * (1024 * 1024 + 1))
        self.package("bad", {}).write_text("[]")
        result = self.impact()
        self.assertEqual(result["consumers"], [])
        self.assertTrue(any("duplicate" in issue for issue in result["issues"]))
        self.assertTrue(any("huge" in issue for issue in result["issues"]))
        self.assertTrue(any("bad" in issue for issue in result["issues"]))

    def test_link_skipped(self):
        self.package("packages/lib", {"name": "a"})
        original = self.package("client", {"dependencies": {"a": "*"}})
        self.modules.pop()
        try:
            (self.root / "alias").symlink_to(original.parent, target_is_directory=True)
        except OSError:
            self.skipTest("Cannot create directory links")
        self.modules.append({"cwd": "alias", "source": "alias/package.json"})
        self.assertEqual(self.impact()["consumers"], [])
        self.assertTrue(self.impact()["issues"])

    def test_python_namespaces_and_no_tomllib(self):
        self.package("packages/lib", '[project]\nname="My_Lib"')
        self.package("client", '[project]\ndependencies=["my.lib[extra] >= 1"]')
        self.package("js", {"dependencies": {"my-lib": "*"}})
        if deps.tomllib:
            self.assertEqual(self.impact()["consumers"], ["client"])
        with patch.object(deps, "tomllib", None):
            result = self.impact()
            self.assertEqual(result["consumers"], [])
            self.assertTrue(any("tomllib" in issue for issue in result["issues"]))
