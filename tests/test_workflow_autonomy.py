"""Exercise the same autonomy entry point an agent runs inside a project."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ASSIST = Path(__file__).resolve().parents[1] / "core/scripts/workflow_assist.py"


class AutonomyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.preference = self.root / ".dev-workflow/autonomy.txt"
        self.env = os.environ.copy()
        self.env.pop("DEV_WORKFLOW_AUTONOMY", None)

    def call(self, *args, command="autonomy", invalid=False):
        proc = subprocess.run(
            [sys.executable, "-B", str(ASSIST), command, *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=self.env,
        )
        self.assertEqual(proc.returncode, 2 if invalid else 0, proc.stderr)
        if invalid:
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("private-content", proc.stderr)
            return {}
        return json.loads(proc.stdout)

    def test_precedence_reset_and_no_implicit_writes(self):
        default = self.call()
        self.assertEqual((default["source"], default["level"]), ("default", "A3"))
        self.env["DEV_WORKFLOW_AUTONOMY"] = "A2"
        self.assertEqual(self.call()["source"], "environment")
        self.assertEqual(self.call("--task", "A1")["source"], "task")
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.call("--set", "A4")["source"], "project")
        self.assertEqual(self.call("--task", "A1")["level"], "A1")
        self.assertEqual(self.call()["level"], "A4")
        self.assertEqual(self.call("--reset")["level"], "A2")
        self.assertFalse(self.preference.exists())
        self.assertEqual(self.call("--reset")["source"], "environment")

    def test_project_switches_are_independent_and_respect_the_lock(self):
        other = self.root / "other"
        other.mkdir()
        self.call("--set", "A1")
        self.call("--repo", str(other), "--set", "A4")
        self.assertEqual(self.call()["level"], "A1")
        self.assertEqual(self.call("--repo", str(other))["level"], "A4")
        owner = self.preference.parent / "lifecycle.lock/owner.json"
        owner.parent.mkdir()
        owner.write_text(json.dumps({"pid": os.getpid(), "operation": "upgrade"}), encoding="utf-8")
        self.call("--set", "A3", invalid=True)
        self.call("--reset", invalid=True)
        self.assertEqual(self.call()["level"], "A1")
        self.assertTrue(owner.is_file())

    def test_ambiguous_arguments_cannot_select_a_level_or_target(self):
        self.call("--set", "A2")
        for command, args in (
            ("autonomy", ["--s", "A4"]),
            ("autonomy", ["--res"]),
            ("autonomy", ["--set", "A1", "--set=A4"]),
            ("autonomy", ["--task", "A1", "--task=A4"]),
            ("autonomy", ["--repo", ".", "--repo=.", "--set", "A4"]),
            ("plan", ["--autonomy", "A1", "--autonomy=A4"]),
            ("resume", ["--autonomy", "A1", "--autonomy=A4"]),
            ("checkpoint", ["--task", "T", "--track", "a.py", "--autonomy", "A1", "--autonomy=A4"]),
        ):
            with self.subTest(command=command, args=args):
                self.call(*args, command=command, invalid=True)
                self.assertEqual(self.preference.read_bytes(), b"A2\n")

    def test_nested_metadata_repository_is_not_a_local_preference_store(self):
        self.preference.parent.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.preference.parent, check=True)
        self.preference.write_bytes(b"A4\n")
        subprocess.run(["git", "add", "autonomy.txt"], cwd=self.preference.parent, check=True)
        self.env["DEV_WORKFLOW_AUTONOMY"] = "A1"
        for outer_git in (False, True):
            if outer_git:
                subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
            for args in ((), ("--set", "A3"), ("--reset",)):
                with self.subTest(outer_git=outer_git, args=args):
                    self.call(*args, invalid=True)
                    self.assertEqual(self.preference.read_bytes(), b"A4\n")
            self.assertEqual(self.call(command="resume")["autonomy"]["source"], "invalid")

    def test_preference_index_check_is_isolated_from_user_git_config(self):
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        (self.root / ".gitconfig").write_text("[broken\n", encoding="utf-8")
        self.env.update(HOME=str(self.root), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.call("--set", "A2")
        self.assertEqual(self.call()["level"], "A2")
        self.assertEqual(self.call("--reset")["level"], "A3")

    def test_progress_and_stop_boundaries(self):
        for index, level in enumerate(("A1", "A2", "A3", "A4")):
            with self.subTest(level=level):
                policy = self.call("--task", level)
                self.assertEqual(
                    policy["continueWhen"], ["plannedStage", "requiredGap", "goalExploration"][:index]
                )
                self.assertEqual(policy["confirmPlan"], index < 2)
                self.assertNotIn("authorized", policy)
        self.assertFalse(self.preference.exists())

    def test_tracked_preference_is_neither_local_nor_safe_to_modify(self):
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.preference.parent.mkdir()
        self.preference.write_bytes(b"A4\n")
        subprocess.run(["git", "add", "-f", "--", self.preference], cwd=self.root, check=True)
        self.env["DEV_WORKFLOW_AUTONOMY"] = "A1"
        for args in ((), ("--set", "A2"), ("--reset",)):
            self.call(*args, invalid=True)
            self.assertEqual(self.preference.read_bytes(), b"A4\n")
        for command in ("plan", "resume"):
            self.assertEqual(self.call(command=command)["autonomy"]["source"], "invalid")
        self.preference.unlink()
        self.call("--set", "A3", invalid=True)
        self.assertFalse(self.preference.exists())

    def test_preference_cannot_collide_with_a_differently_cased_index_entry(self):
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.preference.parent.mkdir()
        alias = self.preference.with_name("Autonomy.txt")
        alias.write_bytes(b"A4\n")
        subprocess.run(["git", "add", "-f", "--", alias], cwd=self.root, check=True)
        self.call("--set", "A1", invalid=True)
        self.assertEqual(alias.read_bytes(), b"A4\n")

    def test_interrupted_upgrade_blocks_preference_changes(self):
        self.call("--set", "A2")
        transaction = "a" * 32
        journal = self.preference.parent / "upgrades" / transaction / "journal.json"
        journal.parent.mkdir(parents=True)
        journal.write_text(
            json.dumps(
                dict(
                    schemaVersion=1,
                    target=str(self.root.resolve()),
                    transaction=transaction,
                    status="applying",
                )
            ),
            encoding="utf-8",
        )
        for args in (("--set", "A4"), ("--reset",)):
            self.call(*args, invalid=True)
        self.assertEqual(self.call()["level"], "A2")

    def test_plan_and_resume_keep_risk_and_handoff_separate(self):
        self.preference.parent.mkdir()
        manifest = self.preference.parent / "manifest.json"
        original = b'{"managedBy":"dev-workflow","schemaVersion":5,"gitPolicy":{"pushMode":"manual"}}'
        manifest.write_bytes(original)
        self.call("--set", "A4")
        self.assertEqual(self.call(command="resume")["autonomy"]["level"], "A4")
        args = ("--touch", "permission", "--path", "a.py", "--criterion", "read only", "--question", "who?")
        plan = self.call(*args, command="plan")
        self.assertEqual((plan["level"], plan["nextAction"]), ("L2", "clarify"))
        self.assertEqual(plan["autonomy"]["level"], "A4")
        for command in ("plan", "resume"):
            report = self.call("--autonomy", "A1", command=command)
            self.assertEqual(report["autonomy"]["source"], "task")
            self.assertEqual(report["autonomy"]["level"], "A1")
        self.assertEqual(self.call()["level"], "A4")
        self.assertEqual(manifest.read_bytes(), original)

    def test_invalid_setting_does_not_silently_escalate_or_overwrite(self):
        self.call("--set", "A5", invalid=True)
        self.call("--task", "A4", "--set", "A2", invalid=True)
        self.env["DEV_WORKFLOW_AUTONOMY"] = "unknown"
        self.call(invalid=True)
        self.assertFalse(self.preference.exists())
        self.call("--set", "A1")
        self.call("--reset", invalid=True)
        self.assertEqual(self.call()["level"], "A1")
        self.preference.write_text("private-content", encoding="utf-8")
        for args in ((), ("--set", "A4"), ("--reset",)):
            self.call(*args, invalid=True)
        self.assertEqual(self.preference.read_bytes(), b"private-content")
        for command in ("plan", "resume"):
            result = self.call(command=command)
            self.assertEqual(result["autonomy"]["source"], "invalid")
            self.assertNotIn("level", result["autonomy"])
            self.assertNotIn("private-content", str(result))

    def test_symlinked_directory_and_file_are_refused(self):
        other = self.root / "other"
        other.mkdir()
        target = other / self.preference.name
        target.write_bytes(b"A1\n")
        try:
            self.preference.parent.symlink_to(other, target_is_directory=True)
        except OSError:
            self.skipTest("symlink creation unavailable")
        for args in ((), ("--set", "A4"), ("--reset",)):
            self.call(*args, invalid=True)
        self.preference.parent.unlink()
        self.preference.parent.mkdir()
        self.preference.symlink_to(target)
        for args in ((), ("--set", "A4"), ("--reset",)):
            self.call(*args, invalid=True)
        self.assertTrue(self.preference.is_symlink())
        self.assertEqual(target.read_bytes(), b"A1\n")
