"""Runtime collisions and managed Core drift must be visible before onboarding."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dev_workflow.errors import ErrorCode, WorkflowError  # noqa: E402
from dev_workflow.installer import audit_workflow, install_workflow  # noqa: E402


class RuntimeCollisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.target = Path(temp.name).resolve()

    def install(self, dry_run=False):
        return install_workflow(target=self.target, dist_root=ROOT, non_interactive=True, dry_run=dry_run)

    def test_conflicting_core_runtime_files_are_never_silently_kept(self):
        scripts = self.target / "scripts"
        scripts.mkdir()
        for source in (ROOT / "core/scripts").glob("workflow_*.py"):
            with self.subTest(script=source.name):
                path = scripts / source.name
                original = b"# Project-owned helper\n"
                path.write_bytes(original)
                for dry_run in (True, False):
                    with self.assertRaises(WorkflowError) as error:
                        self.install(dry_run)
                    self.assertEqual(error.exception.code, ErrorCode.INSTALL_CONFLICT)
                    self.assertIn(source.name, str(error.exception))
                    self.assertEqual(path.read_bytes(), original)
                    self.assertEqual(set(self.target.rglob("*")), {scripts, path})
                path.unlink()

    def test_cross_version_upgrade_message_precedes_helper_conflict(self):
        self.install()
        manifest = self.target / ".dev-workflow/manifest.json"
        data = json.loads(manifest.read_bytes())
        data["workflowVersion"] = "0.15.0"
        manifest.write_text(json.dumps(data), encoding="utf-8")
        (self.target / "scripts/workflow_lock.py").write_bytes(b"# old version\n")
        with self.assertRaises(WorkflowError) as error:
            self.install()
        self.assertEqual(error.exception.code, ErrorCode.UPGRADE_CONFLICT)
        self.assertIn("upgrade.py plan", str(error.exception))

    def test_old_untracked_block_is_preserved_and_fails_strict_audit(self):
        path = self.target / "AGENTS.md"
        current = (ROOT / "core/AGENTS.md").read_bytes().replace(b"\r\n", b"\n")
        original = b"# Project\n" + current.replace(b"# AI ", b"# Earlier AI ", 1)
        path.write_bytes(original)
        for dry_run in (True, False):
            code, _, warnings = self.install(dry_run)
            self.assertEqual(code, 0)
            self.assertTrue(any("AGENTS.md" in line and "迁移" in line for line in warnings))
            self.assertEqual(path.read_bytes(), original)
        manifest = self.target / ".dev-workflow/manifest.json"
        data = json.loads(manifest.read_bytes())
        data["onboarding"] = {"status": "ready", "lastAuditAt": "2026-12-11T00:00:00Z"}
        manifest.write_text(json.dumps(data), encoding="utf-8")
        (self.target / "docs/WORKFLOW-ADOPTION.md").write_bytes(b"---\nstatus: ready\n---\n")
        (self.target / "docs/PROJECT-SUMMARY.md").write_bytes(b"# Fixture\n")
        code, report, _ = audit_workflow(target=self.target, strict=True, dist_root=ROOT)
        self.assertEqual(code, 1, report)
        self.assertTrue(any("AGENTS.md" in s for s in report["errors"] + report["warnings"]))
        path.write_bytes(b"# Project\n" + current.replace(b"\n", b"\r\n"))
        code, report, _ = audit_workflow(target=self.target, strict=True, dist_root=ROOT)
        self.assertEqual(code, 0, report)
