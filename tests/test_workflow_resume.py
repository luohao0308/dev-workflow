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

    def test_task_preference_is_scoped_and_cannot_silently_raise_autonomy(self):
        self.cli("autonomy", "--set", "A4")

        def handoff(level):
            line = self.cli(
                "checkpoint", "--task", "T-1", "--track", "api/openapi.yaml", "--autonomy", level
            )
            self.write("docs/WORKING-CONTEXT.md", self.context + line + self.body)

        handoff("A1")
        restored = self.resume()["autonomy"]
        self.assertEqual((restored["level"], restored["source"]), ("A1", "checkpoint"))
        plan = json.loads(
            self.cli("plan", "--path", "title.py", "--criterion", "title", "--autonomy", restored["level"])
        )
        self.assertEqual(plan["level"], "L0")
        self.assertTrue(plan["autonomy"]["confirmPlan"])
        handoff(plan["autonomy"]["level"])
        self.assertEqual(self.resume()["autonomy"], restored)
        self.assertEqual(self.resume("--autonomy", "A2")["autonomy"]["level"], "A2")
        self.assertEqual(self.resume("--task", "T-2")["autonomy"]["level"], "A4")
        self.assertEqual(json.loads(self.cli("autonomy"))["level"], "A4")
        self.cli("autonomy", "--set", "A2")
        handoff("A4")
        result = self.resume()
        self.assertEqual(result["autonomy"]["level"], "A2")
        self.assertEqual(result["checkpointAutonomy"], "A4")
        self.assertEqual(self.resume("--autonomy", "A4")["autonomy"]["level"], "A4")
        handoff("A1")
        self.write(
            "docs/WORKING-CONTEXT.md",
            (self.root / "docs/WORKING-CONTEXT.md").read_text(encoding="utf-8").replace("2099", "2000"),
        )
        self.assertNotIn("checkpointAutonomy", self.resume())

    def test_equal_task_preference_survives_another_handoff_and_project_change(self):
        self.cli("autonomy", "--set", "A1")
        level = "A1"
        for project in ("A1", "A4"):
            line = self.cli(
                "checkpoint", "--task", "T-1", "--track", "api/openapi.yaml", "--autonomy", level
            )
            self.write("docs/WORKING-CONTEXT.md", self.context + line + self.body)
            self.cli("autonomy", "--set", project)
            policy = self.resume()["autonomy"]
            self.assertEqual((policy["level"], policy["source"]), ("A1", "checkpoint"))
            self.assertEqual(self.resume("--autonomy", level)["autonomy"]["source"], "task")
            level = policy["level"]

    def test_invalid_checkpoint_level_preserves_evidence_without_falling_back_to_a4(self):
        self.cli("autonomy", "--set", "A4")
        snap = json.loads(self.checkpoint().removeprefix("checkpoint: "))
        snap["taskAutonomy"] = ["A1"]
        self.write(
            "docs/WORKING-CONTEXT.md", self.context + "checkpoint: " + json.dumps(snap) + "\n" + self.body
        )
        report = self.resume()
        self.assertEqual(report["autonomy"]["source"], "invalid")
        self.assertNotIn("level", report["autonomy"])
        self.assertIn("checkpoint.autonomy_invalid", report["issues"])
        self.assertEqual(report["nextStep"], "接入前端")
        self.assertEqual(self.resume("--autonomy", "A2")["autonomy"]["level"], "A2")

    def test_ambiguous_or_truncated_checkpoint_never_restores_a_more_autonomous_default(self):
        self.cli("autonomy", "--set", "A4")
        prefix = self.checkpoint().rstrip().removesuffix("}")
        duplicate_lines = ', "taskAutonomy":"A1"}\n' + prefix + ', "taskAutonomy":"A4"}'
        for suffix in (
            ', "taskAutonomy":"A1", "taskAutonomy":"A4"}',
            ', "taskAutonomy":"A1", "task":"T-1"}',
            ', "taskAutonomy":"A1"',
            duplicate_lines,
        ):
            with self.subTest(suffix=suffix):
                self.write("docs/WORKING-CONTEXT.md", self.context + prefix + suffix + "\n" + self.body)
                report = self.resume()
                self.assertEqual(report["status"], "unknown")
                self.assertIn("checkpoint.invalid", report["issues"])
                self.assertNotIn("checkpointAutonomy", report)
                self.assertEqual(report["autonomy"]["source"], "invalid")
                self.assertNotIn("level", report["autonomy"])
                self.assertEqual(self.resume("--autonomy", "A2")["autonomy"]["level"], "A2")
        self.write(
            "docs/WORKING-CONTEXT.md",
            self.context.replace("2099", "2000") + prefix + duplicate_lines + "\n" + self.body,
        )
        expired = self.resume()
        self.assertIn("context.expired", expired["issues"])
        self.assertEqual(expired["autonomy"]["source"], "project")

    def test_broken_active_header_cannot_drop_the_checkpoint_preference(self):
        self.cli("autonomy", "--set", "A4")
        snap = self.cli("checkpoint", "--task", "T-1", "--autonomy", "A1", "--track", "api/openapi.yaml")
        for body in (self.context + snap, self.context + "updated: x\nupdated: y\n" + snap + self.body):
            self.write("docs/WORKING-CONTEXT.md", body)
            with self.subTest(body=body):
                self.assertEqual(self.resume()["autonomy"]["source"], "invalid")
                plan = json.loads(self.cli("plan", "--task", "T-1", "--path", "api/openapi.yaml"))
                self.assertEqual(plan["autonomy"]["source"], "invalid")
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    subprocess.check_output(
                        [
                            sys.executable,
                            "scripts/workflow_assist.py",
                            "checkpoint",
                            "--task",
                            "T-1",
                            "--track",
                            "api/openapi.yaml",
                        ],
                        cwd=self.root,
                        stderr=subprocess.PIPE,
                    )
                self.assertEqual(error.exception.returncode, 2)
                self.assertEqual(self.resume("--autonomy", "A2")["autonomy"]["level"], "A2")

    def test_multiple_tasks_and_explicit_selection(self):
        self.write("docs/TASKS.md", self.board + "| T-2 | test | . | working-context/T-2.md | 无 |\n")
        self.write("docs/working-context/T-2.md", self.context.replace("T-1", "T-2") + self.body)
        self.assertEqual(self.resume()["status"], "ambiguous")
        result = self.resume("--task", "T-2")
        self.assertEqual(result["context"], "docs/working-context/T-2.md")
        self.assertEqual(result["status"], "review")
        self.assertEqual(self.resume("--task", "T-3")["status"], "unknown")

    def test_idle_requires_a_recognized_empty_table_and_no_requested_task(self):
        template = Path(__file__).resolve().parents[1] / "core/docs/TASKS.md"
        header = "## 进行中\n| ID | 任务 | 范围 | 上下文 | 阻塞 |\n"
        table = header + "|---|---|---|---|---|\n"
        for board in (template.read_text(encoding="utf-8"), table + "## 已完成\n- [x] P-17\n"):
            self.write("docs/TASKS.md", board)
            idle = self.resume()
            self.assertEqual(idle["status"], "idle")
            self.assertEqual(idle["candidates"], [])
            self.assertNotIn("task.unverified", idle["issues"])
            explicit = self.resume("--task", "T-1")
            self.assertEqual(explicit["status"], "unknown")
            self.assertIn("task.unverified", explicit["issues"])
        for bad in ("", "## 已完成\n", header, table + "| | unfinished | . | - | |\n", table + "- T-1\n"):
            self.write("docs/TASKS.md", bad)
            self.assertEqual(self.resume()["status"], "unknown", bad)

    def test_track_markdown_reports_document_drift(self):
        paths = ["README.md", "docs/regression.md", "docs/plans/P-17.md"]
        for path in paths:
            self.write(path, "# Example\n\n```yaml\nstatus: active\ntask_id: T-1\n```\n")
        line = self.cli(
            "checkpoint", "--task", "T-1", *(part for path in paths for part in ("--track", path))
        )
        snap = json.loads(line.removeprefix("checkpoint: "))
        self.assertEqual(list(snap["files"]), paths)
        self.assertFalse(snap["incomplete"])
        self.write("docs/WORKING-CONTEXT.md", self.context + line + self.body)
        self.assertEqual(self.resume()["changed"], [])
        self.write(paths[-1], "# Updated\n")
        self.assertEqual(self.resume()["changed"], [paths[-1]])

    def test_skipped_tracks_use_only_argument_positions_and_safe_reasons(self):
        reasons = {
            "docs/WORKING-CONTEXT.md": "restricted_path",
            "docs/working-context/T-1.md": "restricted_path",
            "docs/project-memory/memo.md": "restricted_path",
            "docs/secret-notes.md": "restricted_path",
            ".hidden/notes.md": "restricted_path",
            "../other.md": "restricted_path",
            "docs/missing.md": "missing",
            "docs/large.md": "too_large",
            "docs/plan.pdf": "unsupported_type",
            "docs/custom-context.md": "restricted_path",
            "docs/custom-unicode.md": "restricted_path",
        }
        self.write("docs/custom-context.md", self.context + self.body)
        self.write("docs/custom-unicode.md", self.context.replace("task_id:", "　task_id:") + self.body)
        self.write("docs/WORKING-CONTEXT.md", self.context + self.body + "personal-information")
        for path in list(reasons)[1:5]:
            self.write(path, "personal-information")
        self.write("docs/large.md", "x" * 1048577)
        try:
            (self.root / "docs/alias.md").symlink_to(self.root / "docs/WORKING-CONTEXT.md")
            reasons["docs/alias.md"] = "unsafe_file"
        except OSError:
            pass
        args = [part for path in reasons for part in ("--track", path)]
        line = self.cli("checkpoint", "--task", "T-1", "--track", "api/openapi.yaml", *args)
        snap = json.loads(line.removeprefix("checkpoint: "))
        self.assertEqual(list(snap["files"]), ["api/openapi.yaml"])
        expected = [dict(index=i, reason=why) for i, why in enumerate(reasons.values(), 2)]
        self.assertEqual(snap["skipped"], expected)
        self.assertTrue(snap["incomplete"])
        for value in (*reasons, "personal-information"):
            self.assertNotIn(value, line)
        self.write("docs/WORKING-CONTEXT.md", self.context + line + self.body)
        report = self.resume()
        self.assertEqual(report["skipped"], expected)
        self.assertIn("checkpoint.incomplete", report["issues"])
        snap["skipped"][0]["reason"] = "personal-information"
        self.write(
            "docs/WORKING-CONTEXT.md", self.context + "checkpoint: " + json.dumps(snap) + "\n" + self.body
        )
        report = self.resume()
        self.assertIn("checkpoint.invalid", report["issues"])
        self.assertNotIn("personal-information", str(report))

    def test_forged_checkpoint_does_not_echo_restricted_file_names(self):
        snap = json.loads(self.checkpoint().removeprefix("checkpoint: "))
        snap["files"]["docs/secret-notes.md"] = "0" * 64
        self.write(
            "docs/WORKING-CONTEXT.md", self.context + "checkpoint: " + json.dumps(snap) + "\n" + self.body
        )
        report = self.resume()
        self.assertIn("checkpoint.invalid", report["issues"])
        self.assertNotIn("secret-notes", str(report))

    def test_overflow_diagnostics_are_bounded(self):
        line = self.cli("checkpoint", "--task", "T-1", *(["--track", "api/openapi.yaml"] * 35))
        snap = json.loads(line.removeprefix("checkpoint: "))
        self.assertTrue(snap["incomplete"])
        self.assertEqual(snap["skipped"], [{"index": 33, "reason": "limit", "count": 3}])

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
