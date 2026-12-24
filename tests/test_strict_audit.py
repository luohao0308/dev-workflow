"""Regression tests for classifying intentional Git sharing in strict audit."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENTS = "AGENTS.md"
GUARD = "scripts/delivery_guard.py"
REFERENCE = "docs/WORKFLOW-CORE-REFERENCE.md"
TEMPLATES = ("docs/working-context/TEMPLATE.md", "docs/工作日志/TEMPLATE.md")


def digest(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipIf(os.name == "nt", "Bash wrapper coverage")
class StrictAuditTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.target = Path(fixture.name).resolve()
        self.git("init", "-q")
        self.command("install", "--packs", "delivery", "--non-interactive", check=True)
        self.manifest_path = self.target / ".dev-workflow/manifest.json"
        self.manifest = json.loads(self.manifest_path.read_text())
        (self.target / "docs/WORKFLOW-ADOPTION.md").write_text("---\nstatus: ready\n---\n")
        (self.target / "docs/PROJECT-SUMMARY.md").write_text("# Fixture project\n")
        self.manifest["onboarding"] = {"status": "ready", "lastAuditAt": "2026-12-11T00:00:00Z"}
        self.save_manifest()

    def save_manifest(self):
        self.manifest_path.write_text(json.dumps(self.manifest))

    def command(self, action, *args, check=False):
        return subprocess.run(
            ["bash", str(ROOT / f"scripts/{action}.sh"), "--target", str(self.target), *args],
            capture_output=True, text=True, check=check,
        )

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.target), *args], capture_output=True, check=True)

    def audit(self, *args):
        result = self.command("audit", "--strict", "--json", *args)
        return result.returncode, json.loads(result.stdout)

    def test_overview_separates_strict_adoption_health_and_delivery(self):
        doc = self.target / "docs/README.md"
        doc.write_text("[Missing](missing.md)\n", encoding="utf-8")
        original = self.manifest_path.read_bytes()
        code, audit = self.audit()
        self.assertEqual(code, 0, audit)
        self.assertNotIn("health", audit)
        result = self.command("audit", "--overview", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["result"], "ready")
        self.assertEqual(report["warnings"], [])
        self.assertEqual(report["health"]["result"], "warning")
        self.assertIn("capability.empty", {i["code"] for i in report["health"]["doctor"]["issues"]})
        self.assertIn("budget.broken_doc_link", {i["code"] for i in report["health"]["budget"]["issues"]})
        for key in ("result", "ci", "business", "remote", "production"):
            self.assertEqual(report["delivery"][key], "unknown")
        text = self.command("audit", "--overview", check=True).stdout
        for label in ("严格接入审计", "项目健康", "交付就绪度", "budget.broken_doc_link", "capability.empty"):
            self.assertIn(label, text)
        self.assertEqual(self.manifest_path.read_bytes(), original)
        self.manifest["onboarding"]["lastAuditAt"] = None
        self.save_manifest()
        warning = self.command("audit", "--overview", "--json")
        self.assertEqual(warning.returncode, 1, warning.stderr)
        self.assertEqual(json.loads(warning.stdout)["result"], "warning")

    def test_only_declared_shared_paths_pass_and_content_is_checked(self):
        task_board = "docs/TASKS.md"
        paths = AGENTS, task_board, *TEMPLATES
        self.git("add", "-f", "--", *paths)
        code, report = self.audit()
        self.assertEqual(code, 1)
        self.assertEqual(len(report["warnings"]), len(paths))

        # The project maintains the task board while the distributed templates stay blank.
        (self.target / task_board).write_text("# Tasks\n\n- [ ] Team task\n")
        agents = self.target / AGENTS
        agents.write_bytes(agents.read_bytes() + b"\n# Project rules\n")
        declarations = [arg for path in paths for arg in ("--shared-path", path)]
        code, report = self.audit(*declarations)
        self.assertEqual(code, 0, report)
        self.assertEqual(len(report["notes"]), len(paths))

        path = self.target / TEMPLATES[0]
        stock = path.read_bytes()
        path.write_bytes(stock + b"custom content\n")
        self.git("add", "-f", "--", TEMPLATES[0])
        path.write_bytes(stock)
        code, report = self.audit(*declarations)
        self.assertEqual(code, 1)
        self.assertTrue(any(TEMPLATES[0] in alert for alert in report["errors"]))

        self.git("add", "-f", "--", TEMPLATES[0], "scripts/workflow_check.py")
        code, report = self.audit(*declarations)
        self.assertEqual(code, 1)
        self.assertTrue(any("scripts/workflow_check.py" in alert for alert in report["warnings"]))
        code, report = self.audit(*declarations, "--shared-path", "scripts/workflow_check.py")
        self.assertEqual(code, 1)
        self.assertTrue(any("scripts/workflow_check.py" in alert for alert in report["errors"]))

        agents.write_bytes(agents.read_bytes().replace(b"# AI ", b"# Modified AI ", 1))
        code, report = self.audit(*declarations)
        self.assertEqual(code, 1)
        self.assertTrue(any(AGENTS in alert for alert in report["errors"]))

    def test_modified_reference_is_invalid_even_when_untracked(self):
        path = self.target / REFERENCE
        path.write_bytes(path.read_bytes() + b"unreviewed edit\n")
        code, report = self.audit()
        self.assertEqual(code, 1)
        self.assertTrue(any(REFERENCE in alert for alert in report["errors"]))

    def test_guard_requires_independent_pin_and_keeps_tamper_failure(self):
        guard = self.target / GUARD
        source_hash = digest(guard.read_bytes())
        guard.write_bytes(guard.read_bytes() + b"\n# independently reviewed customization\n")
        installed_hash = digest(guard.read_bytes())
        retained = {
            "path": GUARD, "installedSha256": installed_hash,
            "distributionSha256": source_hash, "status": "reviewed-retained",
        }
        self.manifest["upgradeState"] = {
            "schemaVersion": 1, "projectOwned": [], "lastTransaction": None,
            "reviewedRetainedGuard": retained,
        }
        next(row for row in self.manifest["files"] if row["path"] == GUARD)["installedSha256"] = installed_hash
        self.save_manifest()
        code, report = self.audit()
        self.assertEqual(code, 1)
        self.assertTrue(any("delivery guard" in alert for alert in report["warnings"]))
        code, report = self.audit("--reviewed-guard-sha256", installed_hash)
        self.assertEqual(code, 0, report)
        self.assertTrue(any("delivery guard" in note for note in report["notes"]))
        with tempfile.TemporaryDirectory() as outside:
            scripts = self.target / "scripts"
            moved = Path(outside) / "scripts"
            scripts.rename(moved)
            scripts.symlink_to(moved, target_is_directory=True)
            code, report = self.audit("--reviewed-guard-sha256", installed_hash)
            self.assertEqual(code, 1, report)
            self.assertTrue(any(GUARD in alert for alert in report["errors"]))
            self.assertFalse(report.get("notes"))
            scripts.unlink()
            moved.rename(scripts)
        code, report = self.audit("--reviewed-guard-sha256", source_hash)
        self.assertEqual(code, 1)
        self.assertTrue(report["errors"])
        guard.write_bytes(guard.read_bytes() + b"# unreviewed edit\n")
        code, report = self.audit("--reviewed-guard-sha256", installed_hash)
        self.assertEqual(code, 1)
        self.assertTrue(report["errors"])


class OverviewCLITests(unittest.TestCase):
    def test_overview_uses_bundled_scripts_and_retains_pending_status(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp).resolve()
            cli = [sys.executable, "-B", str(ROOT / "scripts/workflow.py")]
            subprocess.run(
                [*cli, "install", "--target", repo, "--non-interactive", "--packs", "feature-catalog"],
                capture_output=True, check=True,
            )
            marker = repo / "ran"
            for name in ("workflow_check.py", "workflow_assist.py", "workflow_config.py", "feature_catalog.py"):
                (repo / "scripts" / name).write_text(
                    f"from pathlib import Path\nPath({str(marker)!r}).touch()\n", encoding="utf-8"
                )
            result = subprocess.run(
                [*cli, "audit", "--target", repo, "--overview", "--json"],
                cwd=repo, capture_output=True, encoding="utf-8",
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["result"], "pending")
            self.assertTrue(any("feature-catalog" in w for w in report["warnings"]))
            self.assertEqual(report["health"]["doctor"]["onboarding"]["status"], "pending")
            self.assertFalse(marker.exists())
