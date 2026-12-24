"""The offline evaluator must both detect and signal regressions."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import evaluate_workflow as suite  # noqa: E402

sys.path.pop(0)


class EvaluationTests(unittest.TestCase):
    def test_installed_core_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            baseline = Path(folder) / "baseline.json"
            cmd = [sys.executable, str(suite.ROOT / "scripts/evaluate_workflow.py")]
            pinned = suite.ROOT / "tests/fixtures/workflow-baseline.json"
            run = subprocess.run([*cmd, "--baseline", str(pinned)], cwd=folder, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            result = json.loads(run.stdout)
            self.assertEqual(result["failed"], 0)
            self.assertTrue(
                {
                    "resume",
                    "contract-change",
                    "ambiguous",
                    "modules",
                    "knowledge",
                    "chinese-word-order",
                    "light",
                    "repair",
                    "independent-outcomes",
                    "autonomy-override",
                    "autonomy-boundary",
                    "autonomy-resume",
                    "task-plan",
                    "document-change",
                    "idle",
                    "lessons",
                }
                <= result["scenarios"].keys()
            )
            self.assertEqual(result["passed"], len(result["scenarios"]))
            self.assertEqual(list(Path(folder).iterdir()), [])
            result["scenarios"]["removed"] = {"status": "pass"}
            result["passed"] += 1
            baseline.write_text(json.dumps(result), encoding="utf-8")
            rerun = subprocess.run([*cmd, "--baseline", str(baseline)], cwd=folder, capture_output=True)
            self.assertEqual(rerun.returncode, 1, rerun.stdout + rerun.stderr)
            self.assertEqual(json.loads(rerun.stdout)["comparison"]["missing"], ["removed"])
            self.assertEqual(json.loads(baseline.read_bytes()), result)

    def test_invalid_baseline(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "input"
            valid = suite.report({"a": {"status": "pass"}})
            for bad in (
                "",
                "[]",
                "{}",
                '{"a":1,"a":2}',
                json.dumps(dict(valid, passed=0)),
                json.dumps(dict(valid, scenarios={})),
                json.dumps(dict(valid, scenarios={"a": {"status": "ok"}})),
            ):
                path.write_text(bad, encoding="utf-8")
                with self.assertRaises(ValueError):
                    suite.load_baseline(path)

    def test_compare_by_id(self):
        ok = {"status": "pass"}
        failed = {"status": "fail", "reason": "bad", "hint": "inspect"}
        previous = suite.report({"a": ok, "b": failed, "c": ok})
        report = suite.report({"a": failed, "b": ok, "d": ok}, previous)
        self.assertEqual(report["failed"], 1)
        self.assertEqual(report["comparison"]["regressed"], ["a"])
        self.assertEqual(report["comparison"]["recovered"], ["b"])
        self.assertEqual(report["comparison"]["added"], ["d"])
        self.assertEqual(report["comparison"]["missing"], ["c"])
