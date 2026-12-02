"""Hermetic tests for standard-CLI release & deployment guardrails (`dev_workflow.guardrails`)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from dev_workflow.config import run_config_action  # noqa: E402
from dev_workflow.errors import WorkflowError  # noqa: E402
from dev_workflow.guardrails import (  # noqa: E402
    build_guarded_command,
    execute_guarded_command,
    guardrail_status,
)
from dev_workflow.primitives import sha256_file  # noqa: E402


class GuardrailsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve() / "project"
        self.repo.mkdir()
        self._git("init", "-q")
        self._git("config", "user.name", "Test")
        self._git("config", "user.email", "test@example.invalid")
        (self.repo / ".git/info/exclude").write_text("/.dev-workflow/\n", encoding="utf-8")
        (self.repo / ".dev-workflow").mkdir()
        (self.repo / ".dev-workflow/manifest.json").write_text(
            json.dumps({"managedBy": "dev-workflow", "schemaVersion": 5, "enabledCapabilities": []}),
            encoding="utf-8",
        )
        cfg = {
            "schemaVersion": 1,
            "enabledCapabilities": ["release", "deployment:compose"],
            "commands": {"deploy": {"command": "echo ok", "cwd": "."}},
            "documents": {},
            "extensions": {
                "release": {"strategy": "semver-tag", "tagPrefix": "v", "components": ["web"]},
                "deployment": {
                    "components": ["web"],
                    "environments": {
                        "production": {
                            "production": True,
                            "target": "blog-prod",
                            "capability": "deployment:compose",
                            "components": ["web"],
                            "commands": {"deploy": "deploy"},
                        }
                    },
                },
            },
        }
        (self.repo / "workflow.config.json").write_text(json.dumps(cfg), encoding="utf-8")
        rc, _, err = run_config_action("adopt", repo=self.repo)
        self.assertEqual(rc, 0, err)
        self._git("add", "workflow.config.json")
        self._git("commit", "-qm", "init")
        self.head_sha = self._git("rev-parse", "HEAD")

    def _git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.repo), *args],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def test_status_defaults_to_execution_disabled(self) -> None:
        st = guardrail_status()
        self.assertFalse(st["defaultExecutionAvailable"])
        self.assertIn("gh-release", st["adapters"])
        self.assertIn("docker-compose", st["adapters"])

    def test_release_guard_preview_and_single_use_approval_burn(self) -> None:
        plan_path = self.repo / ".dev-workflow/releases/v1.0.0.json"
        plan_path.parent.mkdir(parents=True)
        plan_path.write_text(
            json.dumps(
                {
                    "kind": "release-preparation",
                    "schemaVersion": 1,
                    "headSha": self.head_sha,
                    "targetSha": self.head_sha,
                    "tag": "v1.0.0",
                }
            ),
            encoding="utf-8",
        )

        # Preview mode never executes
        preview = execute_guarded_command(
            repo=self.repo,
            adapter="gh-release",
            plan_path=plan_path,
            extra_args=["--notes", "Initial release"],
        )
        self.assertFalse(preview["executed"])
        self.assertEqual(
            preview["command"],
            [
                "gh",
                "release",
                "create",
                "v1.0.0",
                "--target",
                self.head_sha,
                "--verify-tag",
                "--latest=false",
                "--notes",
                "Initial release",
            ],
        )

        # Execute without ticket is refused
        with self.assertRaises(WorkflowError):
            execute_guarded_command(repo=self.repo, adapter="gh-release", plan_path=plan_path, execute=True)

        # Create valid single-use user ticket
        ticket_path = self.repo / ".dev-workflow/ticket.json"
        expires = (datetime.now(timezone.utc) + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ticket_path.write_text(
            json.dumps(
                {
                    "grantId": "grant-rel-001",
                    "approvedBy": "user",
                    "repository": str(self.repo),
                    "adapter": "gh-release",
                    "planSha256": sha256_file(plan_path),
                    "command": preview["command"],
                    "expiresAt": expires,
                }
            ),
            encoding="utf-8",
        )

        fake_proc = subprocess.CompletedProcess(preview["command"], 0, stdout="https://github.com/x/y/releases/v1.0.0\n", stderr="")
        with mock.patch("dev_workflow.guardrails._invoke_external_cli", return_value=fake_proc) as mocked_run:
            receipt = execute_guarded_command(
                repo=self.repo,
                adapter="gh-release",
                plan_path=plan_path,
                extra_args=["--notes", "Initial release"],
                execute=True,
                approval_path=ticket_path,
            )
            mocked_run.assert_called_once()
        self.assertTrue(receipt["executed"])
        self.assertEqual(receipt["status"], "succeeded")
        self.assertTrue((self.repo / receipt["receiptPath"]).is_file())

        # Replaying the same single-use ticket MUST fail!
        with self.assertRaisesRegex(WorkflowError, "already been consumed"):
            execute_guarded_command(
                repo=self.repo,
                adapter="gh-release",
                plan_path=plan_path,
                extra_args=["--notes", "Initial release"],
                execute=True,
                approval_path=ticket_path,
            )

    def test_deploy_guard_rejects_blocked_plan_mutable_latest_and_force_flags(self) -> None:
        plan_path = self.repo / ".dev-workflow/releases/deployments/plan.json"
        plan_path.parent.mkdir(parents=True)
        plan_path.write_text(
            json.dumps(
                {
                    "kind": "deployment-plan",
                    "schemaVersion": 1,
                    "headSha": self.head_sha,
                    "environment": "production",
                    "target": "blog-prod",
                    "blocked": False,
                    "blockers": [],
                }
            ),
            encoding="utf-8",
        )

        with self.assertRaisesRegex(WorkflowError, "Mutable `:latest`"):
            build_guarded_command(
                repo=self.repo,
                adapter="docker-compose",
                plan_path=plan_path,
                extra_args=["app:latest"],
            )

        with self.assertRaisesRegex(WorkflowError, "Destructive or unsafe CLI flag"):
            build_guarded_command(
                repo=self.repo,
                adapter="docker-compose",
                plan_path=plan_path,
                extra_args=["--force"],
            )


if __name__ == "__main__":
    unittest.main()
