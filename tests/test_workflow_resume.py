"""Cold-start checks against the standalone Core scripts."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ResumeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        shutil.copytree(Path(__file__).resolve().parents[1] / "core", self.root, dirs_exist_ok=True)
        self.write(".dev-workflow/manifest.json", '{"managedBy":"dev-workflow","schemaVersion":5}')
        self.write("api/openapi.yaml", "old")
        self.board = "## 进行中 (In Progress)\n| T-1 | API | . | [任务](WORKING-CONTEXT.md) | 无 |\n"
        self.write("docs/TASKS.md", self.board)
        self.context = "---\nstatus: active\nexpires: 2099-12-31\ntask_id: T-1\n"
        self.body = "---\n## 下一步\n接入前端\n## 验证证据\n待验收\n"

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(data, encoding="utf-8")

    def cli(self, *args):
        return subprocess.check_output(
            [sys.executable, "scripts/workflow_assist.py", *args], cwd=self.root, encoding="utf-8"
        )

    def resume(self, *args):
        return json.loads(self.cli("resume", *args))

    def checkpoint(self, path="api/openapi.yaml"):
        return self.cli("checkpoint", "--task", "T-1", "--track", path)

    def test_same_head_changes_and_read_only(self):
        def git(*args):
            subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

        git("init")
        git("add", "api")
        git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-m", "base")
        self.write("docs/WORKING-CONTEXT.md", self.context + self.checkpoint() + self.body)
        self.write("other.md", "unrelated")

        def snapshot():
            return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

        before = snapshot()
        result = self.resume()
        self.assertEqual(result["status"], "matched")
        self.assertEqual(result["nextStep"], "接入前端")
        self.assertEqual(before, snapshot())
        self.write("api/openapi.yaml", "new")
        result = self.resume()
        self.assertEqual(result["status"], "review")
        self.assertEqual(result["changed"], ["api/openapi.yaml"])
        (self.root / "api/openapi.yaml").unlink()
        self.assertEqual(self.resume()["changed"], ["api/openapi.yaml"])

    def test_multiple_tasks_and_explicit_selection(self):
        self.write("docs/TASKS.md", self.board + "| T-2 | test | . | working-context/T-2.md | 无 |\n")
        self.write("docs/working-context/T-2.md", self.context.replace("T-1", "T-2") + self.body)
        self.assertEqual(self.resume()["status"], "ambiguous")
        result = self.resume("--task", "T-2")
        self.assertEqual(result["context"], "docs/working-context/T-2.md")
        self.assertEqual(result["status"], "review")
        self.assertEqual(self.resume("--task", "T-3")["status"], "unknown")

    def test_untrusted_context(self):
        for header in (
            "",
            self.context.replace("2099", "2000"),
            self.context.replace("T-1", "T-2"),
            self.context.replace("active", "inactive"),
            self.context.replace("2099", "oops"),
        ):
            self.write("docs/WORKING-CONTEXT.md", header + self.body)
            self.assertEqual(self.resume()["status"], "unknown")
            self.assertNotIn("nextStep", self.resume())
        self.write("docs/WORKING-CONTEXT.md", self.context + self.body)
        self.assertEqual(self.resume()["status"], "review")
        self.assertIn("git.unverified", self.resume()["issues"])
        self.write("docs/TASKS.md", "## 已完成\n| T-1 | test |\n")
        self.assertEqual(self.resume()["status"], "unknown")

    def test_adopted_board_relative_context_and_drift(self):
        self.write(
            "workflow.config.json",
            json.dumps(
                {"schemaVersion": 1, "enabledCapabilities": [], "documents": {"tasks": "team/current.md"}}
            ),
        )
        self.write(
            ".dev-workflow/manifest.json",
            json.dumps(
                {"managedBy": "dev-workflow", "schemaVersion": 5, "projectConfiguration": {"adopted": True}}
            ),
        )
        self.write("team/current.md", self.board)
        self.write("team/WORKING-CONTEXT.md", self.context + self.body)
        result = self.resume()
        self.assertEqual(result["context"], "team/WORKING-CONTEXT.md")
        self.assertIn("config.drift", result["issues"])
        self.assertEqual(result["nextStep"], "接入前端")
        self.write("team/current.md", self.board.replace("WORKING-CONTEXT.md", "../outside.md"))
        self.assertEqual(self.resume()["status"], "unknown")

    def test_missing_and_duplicate_records(self):
        self.write("docs/WORKING-CONTEXT.md", self.context + "checkpoint: not-json\n" + self.body)
        self.assertEqual(self.resume()["status"], "unknown")
        (self.root / "docs/WORKING-CONTEXT.md").unlink()
        self.assertEqual(self.resume()["status"], "unknown")
        self.write("docs/TASKS.md", self.board + self.board)
        self.assertEqual(self.resume()["status"], "unknown")

    def test_exclusions(self):
        self.write(".env", "secret")
        self.write("keys/private.pem", "secret")
        self.write("large.py", "x" * 1100000)
        paths = ["../test.py", ".env", "keys/private.pem", "large.py", "missing.py"]
        try:
            (self.root / "link.py").symlink_to(self.root / ".env")
            paths.append("link.py")
        except OSError:
            pass
        for path in paths:
            snap = json.loads(self.checkpoint(path).removeprefix("checkpoint: "))
            self.assertEqual(snap["files"], {})
            self.assertTrue(snap["incomplete"])


class ResumeUpgradeTest(unittest.TestCase):
    def test_upgrade_preserves_legacy_active_context(self):
        from tests.test_upgrade_historical import ENV, ROOT, archive_baseline

        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            baseline, repo, plan = root / "old", root / "repo", root / "plan.json"
            archive_baseline(baseline, "08dc10dafb772e034b16376c1c28089d5302663a")
            repo.mkdir()
            subprocess.run(["git", "init", "-q", repo], check=True)
            subprocess.run(
                [
                    sys.executable,
                    baseline / "scripts/workflow.py",
                    "install",
                    "--target",
                    repo,
                    "--non-interactive",
                ],
                env=ENV,
                check=True,
                capture_output=True,
            )
            board = repo / "docs/TASKS.md"
            board.write_text("## 进行中\n| T-1 | API | . | WORKING-CONTEXT.md | 无 |\n", encoding="utf-8")
            context = repo / "docs/WORKING-CONTEXT.md"
            context.write_text(
                "---\nstatus: active\ntask_id: T-1\nexpires: 2099-12-31\n---\n## 下一步\n验证接口\n",
                encoding="utf-8",
            )
            before = (board.read_bytes(), context.read_bytes())
            upgrade = [sys.executable, str(ROOT / "scripts/upgrade.py")]
            for args in (
                ["plan", "--target", str(repo), "--baseline", str(baseline), "--output", str(plan)],
                ["apply", "--target", str(repo), "--plan", str(plan)],
            ):
                result = subprocess.run([*upgrade, *args], env=ENV, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(before, (board.read_bytes(), context.read_bytes()))
            report = json.loads(
                subprocess.check_output(
                    [sys.executable, "scripts/workflow_assist.py", "resume"], cwd=repo, env=ENV
                )
            )
            self.assertEqual(report["nextStep"], "验证接口")
            self.assertIn("checkpoint.missing", report["issues"])
