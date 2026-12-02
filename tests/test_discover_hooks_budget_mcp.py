"""Fast hermetic tests for `discover`, `hooks`, `context_budget`, `mcp_server`, and `cli`."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from dev_workflow.cli import main as cli_main  # noqa: E402
from dev_workflow.context_budget import archive_completed_tasks, check_context_budget  # noqa: E402
from dev_workflow.discover import apply_discovery, discover_project  # noqa: E402
from dev_workflow.hooks import evaluate_shell_command, install_hooks, uninstall_hooks, verify_pre_push_lines  # noqa: E402
from dev_workflow.installer import install_workflow  # noqa: E402
from dev_workflow.mcp_server import handle_mcp_request  # noqa: E402


class DiscoverHooksBudgetMcpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve() / "sample-app"
        self.repo.mkdir()
        subprocess.run(["git", "-C", str(self.repo), "init", "-q"], check=True)

    def test_discover_identifies_stack_commands_and_applies_safely(self) -> None:
        (self.repo / "package.json").write_text(
            json.dumps(
                {
                    "name": "sample-app",
                    "workspaces": ["packages/*"],
                    "dependencies": {"typescript": "^5.0.0"},
                    "scripts": {"test": "vitest run", "lint": "eslint .", "build": "tsc -b"},
                }
            ),
            encoding="utf-8",
        )
        (self.repo / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
        (self.repo / ".github/workflows").mkdir(parents=True)
        (self.repo / ".github/workflows/ci.yml").write_text("name: CI\n", encoding="utf-8")
        (self.repo / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
        (self.repo / "backend").mkdir()
        (self.repo / "backend/openapi.yaml").write_text("openapi: 3.1.0\n", encoding="utf-8")

        profile = discover_project(self.repo)
        self.assertEqual(profile["topology"], "monorepo")
        self.assertIn("TypeScript", profile["languages"])
        self.assertEqual(profile["commands"]["test"]["command"], "pnpm test")
        self.assertIn("cicd:github-actions", profile["detectedCapabilities"])
        self.assertIn("containers:compose", profile["detectedCapabilities"])
        self.assertIn("api:rest-openapi", profile["detectedCapabilities"])

        applied = apply_discovery(self.repo)
        self.assertIn("workflow.config.json", applied["writes"])
        self.assertIn("docs/PROJECT-SUMMARY.md", applied["writes"])
        summary_text = (self.repo / "docs/PROJECT-SUMMARY.md").read_text(encoding="utf-8")
        self.assertIn("TypeScript", summary_text)

        # User-curated summary without placeholders is never overwritten without force_summary
        (self.repo / "docs/PROJECT-SUMMARY.md").write_text("# Custom Summary\nHand-written.\n", encoding="utf-8")
        second = apply_discovery(self.repo)
        self.assertIn("docs/PROJECT-SUMMARY.md", second["skipped"])
        self.assertIn("Hand-written.", (self.repo / "docs/PROJECT-SUMMARY.md").read_text(encoding="utf-8"))

    def test_hooks_command_guard_and_lifecycle(self) -> None:
        # Default policy (pushActor=user, forcePushAllowed=false)
        self.assertFalse(evaluate_shell_command("git push --force origin main", repo=self.repo)["allowed"])
        self.assertFalse(evaluate_shell_command("git push origin codex/experiment", repo=self.repo)["allowed"])
        self.assertFalse(evaluate_shell_command("git push origin feat/login", repo=self.repo)["allowed"])
        self.assertFalse(evaluate_shell_command("gh pr merge 12 --squash", repo=self.repo)["allowed"])
        self.assertTrue(evaluate_shell_command("git status && pytest -q", repo=self.repo)["allowed"])

        # Preserve existing user CLAUDE.md content while appending managed pointer
        (self.repo / "CLAUDE.md").write_text("# Team Claude Notes\nKeep this.\n", encoding="utf-8")
        install_hooks(self.repo, targets=["git", "claude", "cursor", "copilot"])
        pre_push_hook = self.repo / ".git/hooks/pre-push"
        self.assertTrue(pre_push_hook.is_file())
        self.assertTrue(
            verify_pre_push_lines(
                ["refs/heads/feat/login 1111111111111111111111111111111111111111 refs/heads/feat/login 0000000000000000000000000000000000000000"],
                repo=self.repo,
            )[0]
        )
        self.assertFalse(
            verify_pre_push_lines(
                ["refs/heads/codex/temp 1111111111111111111111111111111111111111 refs/heads/codex/temp 0000000000000000000000000000000000000000"],
                repo=self.repo,
            )[0]
        )
        if os.name != "nt":
            # Verify real POSIX shell execution of pre-push hook allows feat/* and blocks codex/*
            ok_push = subprocess.run(
                ["bash", str(pre_push_hook)],
                input="refs/heads/feat/login 1111111111111111111111111111111111111111 refs/heads/feat/login 0000000000000000000000000000000000000000\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_push.returncode, 0, ok_push.stderr)
            bad_push = subprocess.run(
                ["bash", str(pre_push_hook)],
                input="refs/heads/codex/temp 1111111111111111111111111111111111111111 refs/heads/codex/temp 0000000000000000000000000000000000000000\n",
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_push.returncode, 0)
        self.assertTrue((self.repo / ".claude/settings.json").is_file())
        self.assertTrue((self.repo / ".cursor/rules/dev-workflow.mdc").is_file())
        self.assertTrue((self.repo / ".github/copilot-instructions.md").is_file())

        uninstall_hooks(self.repo, targets=["git", "claude", "cursor", "copilot"])
        self.assertFalse((self.repo / ".git/hooks/pre-push").exists())
        self.assertFalse((self.repo / ".cursor/rules/dev-workflow.mdc").exists())
        self.assertFalse((self.repo / ".github/copilot-instructions.md").exists())
        self.assertEqual((self.repo / "CLAUDE.md").read_text(encoding="utf-8"), "# Team Claude Notes\nKeep this.\n")

    def test_context_budget_and_archive_completed_tasks(self) -> None:
        (self.repo / "docs").mkdir(parents=True)
        (self.repo / "AGENTS.md").write_text(
            "# Rules\nSee [missing](docs/DOES-NOT-EXIST.md).\n",
            encoding="utf-8",
        )
        (self.repo / "docs/WORKING-CONTEXT.md").write_text(
            "# Context\nstatus: active\nexpires: 2020-01-01\n\n## Goal\nOld task.\n",
            encoding="utf-8",
        )
        completed_lines = [f"- [x] Completed task #{i}" for i in range(25)]
        (self.repo / "docs/TASKS.md").write_text(
            "# Tasks\n\n- [ ] Active item\n" + "\n".join(completed_lines) + "\n",
            encoding="utf-8",
        )

        report = check_context_budget(self.repo, max_completed_tasks=20)
        codes = {issue["code"] for issue in report["issues"]}
        self.assertIn("budget.completed_tasks_pileup", codes)
        self.assertIn("budget.working_context_expired", codes)
        self.assertIn("budget.broken_doc_link", codes)

        archived = archive_completed_tasks(self.repo)
        self.assertEqual(archived["archivedCount"], 25)
        self.assertTrue((self.repo / archived["archivePath"]).is_file())
        remaining = (self.repo / "docs/TASKS.md").read_text(encoding="utf-8")
        self.assertIn("- [ ] Active item", remaining)
        self.assertNotIn("Completed task #0", remaining)

    def test_mcp_server_jsonrpc_handlers_and_cli_dispatch(self) -> None:
        init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "dev-workflow")

        tools_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools_resp is not None
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertIn("workflow_discover", tool_names)
        self.assertIn("workflow_check_command", tool_names)

        call_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "workflow_check_command",
                    "arguments": {"command": "git push --force origin main", "repo": str(self.repo)},
                },
            }
        )
        assert call_resp is not None
        self.assertTrue(call_resp["result"]["isError"])

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["discover", "--repo", str(self.repo), "--json"], dist_root=ROOT)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["projectName"], "sample-app")

    def test_installed_target_workflow_assist_runs_standalone_without_bytecode(self) -> None:
        env = dict(os.environ, DEV_WORKFLOW_NON_INTERACTIVE="1")
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONDONTWRITEBYTECODE", None)
        rc, _, _ = install_workflow(target=self.repo, non_interactive=True, dist_root=ROOT)
        self.assertEqual(rc, 0)
        assist = self.repo / "scripts/workflow_assist.py"
        self.assertTrue(assist.is_file())
        self.assertIn("自然语言意图路由", (self.repo / "AGENTS.md").read_text(encoding="utf-8"))

        for sub_args in (
            ["discover", "--repo", str(self.repo), "--apply"],
            ["budget", "--repo", str(self.repo)],
            ["hooks", "install", "--repo", str(self.repo), "--targets", "git,cursor"],
        ):
            proc = subprocess.run(
                [sys.executable, str(assist), *sub_args],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse((self.repo / "scripts/__pycache__").exists())
        self.assertTrue((self.repo / ".cursor/rules/dev-workflow.mdc").is_file())


if __name__ == "__main__":
    unittest.main()
