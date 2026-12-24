"""Check autonomy through the installed entry point and an offline Core upgrade."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.test_upgrade import snapshot
from tests.test_upgrade_historical import archive_baseline, outside_core

ROOT = Path(__file__).resolve().parents[1]


class AutonomyInstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.target = self.root / "project"
        self.target.mkdir()
        self.manifest = self.target / ".dev-workflow/manifest.json"
        self.agents = self.target / "AGENTS.md"
        self.env = dict(os.environ, PYTHONUTF8="1", DEV_WORKFLOW_AUTONOMY="A1")

    def command(self, script, *args):
        result = subprocess.run(
            [sys.executable, "-B", str(script), *map(str, args)],
            cwd=self.target,
            env=self.env,
            capture_output=True,
            encoding="utf-8",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def autonomy(self, *args):
        return json.loads(self.command("scripts/workflow_assist.py", "autonomy", *args))

    def test_fresh_install_exposes_project_and_temporary_settings(self):
        self.command(ROOT / "scripts/workflow.py", "install", "--target", self.target, "--non-interactive")
        original = self.manifest.read_bytes()
        self.autonomy("--set", "A2")
        before = snapshot(self.target)
        override = self.autonomy("--task", "A4")
        self.assertEqual((override["level"], override["source"]), ("A4", "task"))
        current = self.autonomy()
        self.assertEqual((current["level"], current["source"]), ("A2", "project"))
        self.assertEqual(snapshot(self.target), before)
        self.assertEqual(self.manifest.read_bytes(), original)
        self.assertIn(b"workflow_assist.py autonomy", self.agents.read_bytes())

    def test_subdirectory_and_delivery_rules(self):
        self.command(
            ROOT / "scripts/workflow.py",
            "install",
            "--target",
            self.target,
            "--non-interactive",
            "--packs",
            "delivery",
        )
        root = self.target
        self.target = root / "frontend"
        self.target.mkdir()
        helper = root / "scripts/workflow_assist.py"
        self.command(helper, "autonomy", "--set", "A2")
        self.assertFalse((self.target / ".dev-workflow").exists())
        for action in ("resume", "plan"):
            self.assertEqual(json.loads(self.command(helper, action))["autonomy"]["level"], "A2")
        self.target = root
        self.assertEqual(self.autonomy()["level"], "A2")
        for name in (
            "AGENTS.md",
            "docs/plans/README.md",
            "docs/plans/TEMPLATE.md",
            "docs/development/GIT-WORKTREE-WORKFLOW.md",
        ):
            rules = (root / name).read_text(encoding="utf-8")
            self.assertNotRegex(rules, r"(?m)2-6|3-5|最多扩展到|^### S2")
            self.assertIn("awaiting_user_confirmation", rules)

    def test_installed_helper_outside_project_requires_explicit_repo_to_switch(self):
        self.command(ROOT / "scripts/workflow.py", "install", "--target", self.target, "--non-interactive")
        project = self.target
        helper = project / "scripts/workflow_assist.py"
        self.target = self.root / "other"
        self.target.mkdir()
        self.command(helper, "autonomy", "--set", "A2")
        self.assertFalse((self.target / ".dev-workflow").exists())
        self.assertEqual((project / ".dev-workflow/autonomy.txt").read_bytes(), b"A2\n")
        self.command(helper, "autonomy", "--repo", ".", "--set", "A1")
        for command in ("plan", "resume"):
            self.assertEqual(json.loads(self.command(helper, command))["autonomy"]["level"], "A2")
            other = json.loads(self.command(helper, command, "--repo", "."))
            self.assertEqual(other["autonomy"]["level"], "A1")

    def test_upgrade_delivers_command_and_preserves_project_boundaries(self):
        baseline = self.root / "baseline"
        archive_baseline(baseline, "477bb37575fe5c9cf636705240b29533b1ce92a0")  # v0.16.0
        self.command(
            baseline / "scripts/workflow.py",
            "install",
            "--target",
            self.target,
            "--non-interactive",
            "--all-packs",
        )
        policy = json.loads(self.manifest.read_bytes())["gitPolicy"]
        self.agents.write_bytes(self.agents.read_bytes() + b"\n# Local project rules\n")
        project_rules = outside_core(self.agents.read_bytes())
        preference = self.target / ".dev-workflow/autonomy.txt"
        preference.write_bytes(b"A2\n")

        before = snapshot(self.target)
        plan = self.root / "plan.json"
        upgrade = ROOT / "scripts/upgrade.py"
        self.command(upgrade, "plan", "--target", self.target, "--baseline", baseline, "--output", plan)
        applied = json.loads(self.command(upgrade, "apply", "--target", self.target, "--plan", plan))
        current = self.autonomy()
        self.assertEqual((current["level"], current["source"]), ("A2", "project"))
        self.assertEqual(preference.read_bytes(), b"A2\n")
        self.autonomy("--set", "A3")
        self.assertEqual(self.autonomy()["level"], "A3")
        self.assertEqual(outside_core(self.agents.read_bytes()), project_rules)
        self.assertIn(b"workflow_assist.py autonomy", self.agents.read_bytes())
        self.assertEqual(json.loads(self.manifest.read_bytes())["gitPolicy"], policy)
        self.command(upgrade, "rollback", "--target", self.target, "--transaction", applied["transaction"])
        after = snapshot(self.target)
        self.assertEqual(after.pop(".dev-workflow/autonomy.txt"), b"A3\n")
        before.pop(".dev-workflow/autonomy.txt")
        self.assertEqual(
            {k: v for k, v in after.items() if not k.startswith(".dev-workflow/upgrades/")}, before
        )
