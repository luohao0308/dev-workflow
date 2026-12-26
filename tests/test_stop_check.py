"""Exercise an installed-style helper across consecutive stages of one delivery."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class StopCheckTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        installer = Path(__file__).resolve().parents[1] / "scripts/workflow.py"
        subprocess.run(
            [
                sys.executable,
                "-B",
                str(installer),
                "install",
                "--target",
                str(self.root),
                "--non-interactive",
            ],
            check=True,
            capture_output=True,
        )
        self.board = self.root / "docs/TASKS.md"
        self.board.write_text(
            "## 进行中\n| P2 | 自主交付 | 修订 | WORKING-CONTEXT.md | 模型调用待授权 |\n",
            encoding="utf-8",
        )
        self.context = self.root / "docs/WORKING-CONTEXT.md"
        self.file = self.root / "api.py"
        self.file.write_text("v1")
        for args in (
            ["init"],
            ["add", "api.py"],
            ["-c", "user.name=Test", "-c", "user.email=t@example.org", "commit", "-m", "base"],
        ):
            subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)
        self.save()

    def call(self, *args, code=0):
        proc = subprocess.run(
            [sys.executable, "-B", "scripts/workflow_assist.py", *args],
            cwd=self.root,
            capture_output=True,
            encoding="utf-8",
            env=dict(os.environ, DEV_WORKFLOW_AUTONOMY="A3"),
        )
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        return proc.stdout

    def save(self, *args):
        line = self.call("checkpoint", "--task", "P2", "--track", "api.py", *args)
        self.context.write_text(
            "---\nstatus: active\ntask_id: P2\nexpires: 2099-12-31\n"
            + line
            + "---\n## 下一步\n核对原生入口\n",
            encoding="utf-8",
        )

    def check(self, *args, code=3):
        result = json.loads(self.call("stop-check", "--task", "P2", *args, code=code))
        self.assertEqual(result["mayStop"], code == 0)
        return result

    def test_local_stage_is_not_the_goal_and_partial_block_does_not_stop(self):
        self.board.write_text(
            self.board.read_text(encoding="utf-8").replace("自主交付", "修提示"), encoding="utf-8"
        )
        for step in ("离线诊断", "回归验证"):
            self.file.write_text(step, encoding="utf-8")
            self.save()
            report = json.loads(self.call("resume"))
            self.assertEqual(report["goal"], "自主交付")
            self.assertEqual(report["stopCheck"]["mayStop"], False)
            self.assertEqual(report["stopCheck"]["action"], "assess")
            result = self.check("--blocked", "模型授权", "--ready", "requiredGap", step)
            self.assertEqual((result["action"], result["nextStep"]), ("continue", step))
        self.assertEqual(self.check("--accepted", "独立验收通过", code=0)["action"], "deliver")

    def test_only_stop_with_evidence_or_a_concrete_blocker(self):
        self.assertEqual(self.check()["action"], "assess")
        self.assertEqual(
            self.check("--blocked", "等待授权", "--resume-when", "获得新批次授权", code=0)["action"],
            "pause",
        )
        for args in (
            ("--blocked", "等待授权"),
            ("--accepted", " "),
            ("--ready", "other", "扩展"),
            ("--accepted", "完成", "--ready", "plannedStage", "测试"),
        ):
            self.call("stop-check", "--task", "P2", *args, code=2)

    def test_pick_allowed_action_and_keep_conservative_task_preference(self):
        self.save("--autonomy", "A2")
        result = self.check("--ready", "requiredGap", "补遗漏", "--ready", "plannedStage", "测试")
        self.assertEqual(result["nextStep"], "测试")
        self.assertEqual(self.check("--ready", "requiredGap", "补遗漏", code=0)["action"], "confirm")
        self.save("--autonomy", "A1")
        self.assertEqual(self.check("--ready", "plannedStage", "测试", code=0)["action"], "confirm")
        self.assertEqual(
            self.check("--autonomy", "A4", "--ready", "goalExploration", "对照")["action"], "continue"
        )

    def test_explicit_goal_survives_plan_and_checkpoint_but_not_expiry(self):
        self.save("--goal", "从修订到独立验收")
        self.save()
        plan = json.loads(self.call("plan", "--task", "P2", "--path", "api.py"))
        self.assertEqual(plan["handoff"]["goal"], "从修订到独立验收")
        self.context.write_text(
            self.context.read_text(encoding="utf-8").replace("2099", "2000"), encoding="utf-8"
        )
        self.assertEqual(self.check("--accepted", "旧验收")["action"], "review")
        self.save()
        self.assertEqual(json.loads(self.call("resume"))["goal"], "自主交付")
        for bad in ("  ", "a\nb", "x" * 501):
            self.call("checkpoint", "--task", "P2", "--goal", bad, "--track", "api.py", code=2)

    def test_final_acceptance_does_not_require_inventing_a_next_step(self):
        self.context.write_text(
            self.context.read_text(encoding="utf-8").split("## 下一步")[0], encoding="utf-8"
        )
        self.assertEqual(self.check("--ready", "plannedStage", "测试")["action"], "review")
        self.assertEqual(self.check("--accepted", "验收通过", code=0)["action"], "deliver")
        self.file.write_text("drift")
        self.assertEqual(self.check("--accepted", "验收通过")["action"], "review")

    def test_drift_or_missing_context_requires_review_not_automatic_execution(self):
        self.file.write_text("changed")
        self.assertEqual(self.check("--accepted", "已通过")["action"], "review")
        self.context.unlink()
        self.assertEqual(self.check("--ready", "plannedStage", "测试")["action"], "review")
