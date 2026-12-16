"""Adaptive planning on an isolated copy of Core, without running project commands."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class PlanTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copytree(Path(__file__).resolve().parents[1] / "core", self.root, dirs_exist_ok=True)
        self.write(".dev-workflow/manifest.json", {"managedBy": "dev-workflow", "schemaVersion": 5})

    def write(self, path, obj):
        output = self.root / path
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(obj), encoding="utf-8")

    def plan(self, *args, results=None, invalid=False):
        command = [sys.executable, "scripts/workflow_assist.py", "plan", *args]
        if results is not None:
            command.append("--results")
        proc = subprocess.run(
            command,
            input=json.dumps(results),
            text=True,
            encoding="utf-8",
            capture_output=True,
            cwd=self.root,
        )
        self.assertEqual(proc.returncode, 2 if invalid else 0, proc.stderr)
        return {} if invalid else json.loads(proc.stdout)

    def test_light_path_and_unknown_scope(self):
        args = ["--path", "title.py", "--criterion", "标题为 Comments"]
        before = sorted(self.root.rglob("*"))
        report = self.plan(*args)
        self.assertEqual(report["level"], "L0")
        self.assertEqual(len(report["checks"]), 1)
        self.assertEqual(report["nextAction"], "verify")
        self.assertEqual(before, sorted(self.root.rglob("*")))
        self.assertEqual(self.plan("--criterion", "标题")["nextAction"], "inspect")
        self.assertEqual(self.plan("--path", "title.py")["nextAction"], "define")
        self.assertEqual(self.plan(*args, "--question", "折扣能叠加吗")["nextAction"], "clarify")

    def test_impact_adds_checks_without_running_scripts(self):
        self.write("lib/package.json", {"name": "lib"})
        self.write("web/package.json", {"dependencies": {"lib": "*"}, "scripts": {"test": "touch RAN"}})
        self.write(
            "docs/development/ai/feature-catalog.json",
            {
                "schema_version": 1,
                "items": [
                    {
                        "id": "ship",
                        "name": "运费",
                        "level": "feature",
                        "code_paths": ["lib"],
                        "acceptance_criteria": ["满 100 元免运费"],
                        "test_paths": ["test.ts"],
                    }
                ],
            },
        )
        result = self.plan("--path", "lib/price.ts", "--criterion", "满 120 元免运费")
        self.assertEqual(result["level"], "L1")
        self.assertEqual(result["impact"]["modules"]["consumers"], ["web"])
        self.assertIn("consumer", result["checks"])
        self.assertNotIn("满 100 元免运费", str(result["checks"]))
        self.assertFalse((self.root / "RAN").exists())

    def test_cumulative_risk_and_no_authorization(self):
        report = self.plan(
            "--path", "api/openapi.yaml", "--touch", "permission", "--criterion", "保留旧字段"
        )
        self.assertEqual(report["level"], "L2")
        self.assertTrue({"contract", "consumer", "negative"} <= report["checks"].keys())
        self.assertEqual(report["nextAction"], "verify")
        self.assertNotIn("authorized", report)
        self.assertEqual(
            self.plan("--path", "db/migrations/001.sql", "--criterion", "保留数据")["level"], "L2"
        )

    def test_evidence_feedback(self):
        args = ["--path", "price.py", "--criterion", "valid", "--criterion", "invalid"]
        a, b = self.plan(*args)["checks"]
        ok = {"status": "passed", "evidence": "pytest test_price.py, 2 passed"}
        self.assertEqual(self.plan(*args, results={a: ok})["pending"], [b])
        self.assertEqual(
            self.plan(*args, results={a: ok, b: {"status": "failed", "evidence": "assertion"}})[
                "nextAction"
            ],
            "repair",
        )
        self.assertEqual(
            self.plan(*args, results={a: ok, b: {"status": "blocked", "evidence": "missing device"}})[
                "nextAction"
            ],
            "blocked",
        )
        self.assertEqual(self.plan(*args, results={a: ok, b: ok})["nextAction"], "review")
        malformed: object
        for malformed in (
            {"bogus": ok},
            {a: {"status": "passed", "evidence": ""}},
            [],
            {a: {"status": "skip"}},
        ):
            self.plan(*args, results=malformed, invalid=True)

    def test_input_errors_and_incomplete_scope(self):
        self.plan("--touch", "typo", invalid=True)
        self.plan("--criterion", "  ", invalid=True)
        self.plan("--question", "", invalid=True)
        report = self.plan("--path", "../external.py", "--criterion", "valid")
        self.assertEqual(report["level"], "unknown")
        self.assertEqual(report["nextAction"], "inspect")
        for raw in ('{"x":{},"x":{}}', "{}" + (" " * 65536)):
            proc = subprocess.run(
                [sys.executable, "scripts/workflow_assist.py", "plan", "--path", "title.py", "--results"],
                cwd=self.root,
                input=raw,
                text=True,
                capture_output=True,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

    def test_bug_and_eval_combine(self):
        result = self.plan(
            "--touch", "bug", "--touch", "agent", "--path", "routing.py", "--criterion", "route"
        )
        self.assertEqual(result["level"], "L1")
        self.assertEqual(set(result["checks"]), {"accept:route", "regression", "eval"})

    def test_unreadable_module_does_not_imply_no_consumers(self):
        self.write("lib/package.json", {"name": "lib"})
        self.write("web/package.json", {"dependencies": ["lib"]})
        result = self.plan("--path", "lib/foo.ts", "--criterion", "valid")
        self.assertTrue(result["impact"]["modules"]["issues"])
        self.assertIn("dependency-review", result["checks"])
        self.assertNotIn(
            "dependency-review", self.plan("--path", "title.py", "--criterion", "title")["checks"]
        )
