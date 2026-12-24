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

    def test_plan_and_new_checkpoint_inherit_only_the_named_task(self):
        def cli(*args):
            return subprocess.run(
                [sys.executable, "scripts/workflow_assist.py", *args],
                cwd=self.root,
                text=True,
                encoding="utf-8",
                capture_output=True,
            )

        def save(level, expiry="2099-12-31"):
            record = {"task": "T-1", "files": {}, "incomplete": True, "taskAutonomy": level}
            context.write_text(
                f"---\nstatus: active\nexpires: {expiry}\ntask_id: T-1\ncheckpoint: {json.dumps(record)}\n"
                "---\n## 下一步\n验证报告\n",
                encoding="utf-8",
            )

        self.assertEqual(cli("autonomy", "--set", "A3").returncode, 0)
        context = self.root / "docs/WORKING-CONTEXT.md"
        (self.root / "docs/TASKS.md").write_text(
            "## 进行中\n| T-1 | A | . | WORKING-CONTEXT.md |\n| T-2 | B | . | other.md |\n",
            encoding="utf-8",
        )
        save("A1")
        args = ["--path", "reports.py", "--criterion", "下载"]
        scoped = [*args, "--task", "T-1"]
        before = context.read_bytes()
        plain = self.plan(*args)
        inherited = self.plan(*scoped)
        self.assertEqual(plain["autonomy"]["level"], "A3")
        self.assertEqual(inherited["autonomy"]["source"], "checkpoint")
        self.assertEqual(inherited["autonomy"]["level"], "A1")
        self.assertEqual(inherited["checks"], plain["checks"])
        self.assertEqual(inherited["handoff"]["task"], "T-1")
        self.assertEqual(self.plan(*scoped, "--autonomy", "A2")["autonomy"]["level"], "A2")
        self.assertNotEqual(self.plan(*args, "--task", "T-2")["autonomy"].get("level"), "A1")
        self.plan(*args, "--task", "", invalid=True)
        self.plan(*scoped, "--task", "T-2", invalid=True)
        cp = ["checkpoint", "--task", "T-1", "--track", "scripts/workflow_plan.py"]
        snap = json.loads(cli(*cp).stdout.removeprefix("checkpoint: "))
        self.assertEqual(snap["taskAutonomy"], "A1")
        self.assertEqual(context.read_bytes(), before)
        save("A4")
        self.assertEqual(self.plan(*scoped)["autonomy"]["level"], "A3")
        self.assertNotIn("taskAutonomy", json.loads(cli(*cp).stdout.removeprefix("checkpoint: ")))
        save("A1", "2000-01-01")
        self.assertIn("context.expired", self.plan(*scoped)["handoff"]["issues"])
        self.assertNotIn("taskAutonomy", json.loads(cli(*cp).stdout.removeprefix("checkpoint: ")))
        save("bad")
        self.assertEqual(self.plan(*scoped)["autonomy"]["source"], "invalid")
        self.assertEqual(cli(*cp).returncode, 2)
        override = cli(*cp, "--autonomy", "A2")
        self.assertEqual(json.loads(override.stdout.removeprefix("checkpoint: "))["taskAutonomy"], "A2")

    def test_breakdown_follows_independent_outcomes_not_check_count_or_level(self):
        args = ["--path", "checkout.py", "--touch", "feature", "--touch", "cross-module"]
        for amount in range(10):
            args += ["--criterion", f"total {amount}"]
        direct = self.plan(*args)
        self.assertEqual(direct["breakdown"], {"mode": "direct", "outcomes": []})
        self.assertGreater(len(direct["checks"]), 10)
        for count in (1, 2, 9):
            outcomes = [f"region {index}" for index in range(count)]
            parts = [arg for name in outcomes for arg in ("--outcome", name)]
            result = self.plan(*args, *parts, "--autonomy", "A1")
            self.assertEqual(result["breakdown"]["mode"], "single" if count == 1 else "staged")
            self.assertEqual(result["breakdown"]["outcomes"], outcomes)
            self.assertEqual(result["checks"], direct["checks"])
        self.plan(*args, "--outcome", "   ", invalid=True)
        self.plan(*args, "--outcome", "A", "--outcome", " A ", invalid=True)

    def test_duplicate_criteria_cannot_share_a_single_passed_result(self):
        self.plan(
            "--path",
            "checkout.py",
            "--outcome",
            "北京",
            "--outcome",
            "广州",
            "--criterion",
            "可回退",
            "--criterion",
            " 可回退 ",
            results={"accept:可回退": {"status": "passed", "evidence": "北京"}},
            invalid=True,
        )

    def test_one_outcome_does_not_bypass_decision_or_recovery_checks(self):
        report = self.plan(
            "--path",
            "migrations/1.sql",
            "--criterion",
            "compatible",
            "--outcome",
            "upgrade",
            "--question",
            "window?",
            "--autonomy",
            "A4",
        )
        self.assertEqual(report["breakdown"]["mode"], "single")
        self.assertEqual((report["level"], report["nextAction"]), ("L2", "clarify"))
        self.assertIn("rollback", report["checks"])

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

    def test_exact_scan_limit_and_actionable_failure(self):
        files = sum(
            path.is_file()
            for path in self.root.rglob("*")
            if not {".dev-workflow", "__pycache__"}.intersection(path.relative_to(self.root).parts)
        )
        for index in range(1500 - files):
            (self.root / f"extra-{index}").touch()
        args = ("--path", "title.py", "--criterion", "valid")
        self.assertNotIn("modules.scan_limit", self.plan(*args)["impact"]["issues"])
        (self.root / "overflow").touch()
        failure = {"accept:valid": {"status": "failed", "evidence": "title mismatch"}}
        report = self.plan(*args, results=failure)
        self.assertIn("modules.scan_limit", report["impact"]["issues"])
        self.assertEqual(report["nextAction"], "repair")
        self.assertEqual(self.plan(*args, "--question", "scope?", results=failure)["nextAction"], "clarify")
        self.assertEqual(
            self.plan(*args, results={"accept:valid": {"status": "passed", "evidence": "ok"}})[
                "nextAction"
            ],
            "inspect",
        )
        self.assertEqual(
            self.plan("--path", "../bad", "--criterion", "valid", results=failure)["nextAction"], "inspect"
        )
        # An unrelated working-tree change is not an explicit task path.
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        (self.root / ".git/info/exclude").write_text("*\n!unrelated.py\n", encoding="utf-8")
        (self.root / "unrelated.py").touch()
        inferred = self.plan("--criterion", "valid", results=failure)
        self.assertEqual(inferred["impact"]["paths"], ["unrelated.py"])
        self.assertEqual(inferred["nextAction"], "inspect")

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
