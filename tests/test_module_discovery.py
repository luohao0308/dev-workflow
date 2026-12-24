"""Distribution and standalone discovery must agree on module-local candidates."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dev_workflow.discover import apply_discovery, discover_project  # noqa: E402
from dev_workflow.installer import install_workflow  # noqa: E402


class ModuleDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name).resolve()
        (self.repo / "apps/web").mkdir(parents=True)
        (self.repo / "services/api").mkdir(parents=True)
        (self.repo / "pnpm-workspace.yaml").write_text("packages: ['apps/*']\n", encoding="utf-8")
        (self.repo / "apps/web/package.json").write_text(
            json.dumps(
                {
                    "devDependencies": {"typescript": "5"},
                    "scripts": {"test": "touch NEVER", "build": "vite build"},
                }
            ),
            encoding="utf-8",
        )
        (self.repo / "services/api/pyproject.toml").write_text(
            "[tool.pytest.ini_options]\n", encoding="utf-8"
        )
        (self.repo / "services/api/openapi.yaml").write_text("openapi: 3.1.0\n", encoding="utf-8")
        rc, _, _ = install_workflow(target=self.repo, non_interactive=True, dist_root=ROOT)
        self.assertEqual(rc, 0)

    def installed(self, *extra: str) -> dict:
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        proc = subprocess.run(
            [sys.executable, "scripts/workflow_assist.py", "discover", "--repo", ".", "--json", *extra],
            cwd=self.repo,
            check=True,
            capture_output=True,
            encoding="utf-8",
            env=env,
        )
        return json.loads(proc.stdout)

    def test_nested_manifests_are_read_only_candidates(self) -> None:
        def snapshot() -> dict[Path, bytes]:
            return {p: p.read_bytes() for p in self.repo.rglob("*") if p.is_file()}

        before = snapshot()
        profile = discover_project(self.repo)
        installed = self.installed()
        self.assertEqual(before, snapshot())
        for key in ("languages", "commands", "moduleProfiles", "topology"):
            self.assertEqual(profile[key], installed[key])
        self.assertCountEqual(profile["languages"], ["TypeScript", "Python"])
        self.assertEqual(profile["commands"], {})
        web, api = profile["moduleProfiles"]
        self.assertEqual(web["source"], "apps/web/package.json")
        self.assertEqual(web["languages"], ["TypeScript"])
        self.assertEqual(web["commands"]["test"], {"command": "pnpm test", "cwd": "apps/web"})
        self.assertEqual(web["commands"]["build"], {"command": "pnpm build", "cwd": "apps/web"})
        self.assertEqual(api["source"], "services/api/pyproject.toml")
        self.assertEqual(api["commands"]["test"], {"command": "pytest", "cwd": "services/api"})

    def test_apply_preserves_configuration_and_does_not_enable_capabilities(self) -> None:
        (self.repo / "package.json").write_text('{"scripts":{"test":"root"}}', encoding="utf-8")
        config = self.repo / "workflow.config.json"
        summary = self.repo / "docs/PROJECT-SUMMARY.md"
        command = {"command": "make verify", "cwd": "."}
        for apply in (lambda: apply_discovery(self.repo), lambda: self.installed("--apply")):
            config.write_text(
                json.dumps({"schemaVersion": 1, "commands": {"test": command}, "enabledCapabilities": []}),
                encoding="utf-8",
            )
            summary.unlink(missing_ok=True)
            first = apply()
            self.assertEqual(first["profile"]["commands"]["test"], {"command": "pnpm test", "cwd": "."})
            initial = config.read_bytes()
            self.assertEqual(json.loads(initial)["commands"], {"test": command})
            self.assertEqual(json.loads(initial)["enabledCapabilities"], [])
            self.assertIn("apps/web/package.json", summary.read_text(encoding="utf-8"))
            self.assertIn("pytest", summary.read_text(encoding="utf-8"))
            apply()
            self.assertEqual(initial, config.read_bytes())

    def test_fresh_apply_keeps_detected_capabilities_in_profile_only(self) -> None:
        for apply in (lambda: apply_discovery(self.repo), lambda: self.installed("--apply")):
            config = self.repo / "workflow.config.json"
            config.unlink(missing_ok=True)
            profile = apply()["profile"]
            self.assertIn("api:rest-openapi", profile["detectedCapabilities"])
            self.assertEqual(json.loads(config.read_bytes())["enabledCapabilities"], [])
            self.assertNotIn("workflow.config.json", apply()["writes"])

    def test_locked_modules_propose_scoped_verification_commands_and_preserve_overrides(self) -> None:
        backend = self.repo / "backend"
        frontend = self.repo / "frontend"
        backend.mkdir()
        frontend.mkdir()
        (backend / "uv.lock").touch()
        (backend / "pyproject.toml").write_text(
            "[tool.pytest.ini_options]\n[tool.ruff]\n[tool.mypy]\n", encoding="utf-8"
        )
        (frontend / "package-lock.json").touch()
        (frontend / "package.json").write_text(
            json.dumps({"scripts": {"typecheck": "tsc", "build": "touch NEVER", "start": "vite"}}),
            encoding="utf-8",
        )
        ci = self.repo / ".github/workflows/ci.yml"
        ci.parent.mkdir(parents=True)
        ci.write_text(
            "jobs:\n  api:\n    defaults:\n      run:\n        working-directory: backend\n"
            "    steps:\n      - name: Check\n        run: |\n"
            "          uv run --locked ruff check .\n          uv run --locked mypy app tests\n"
            "      - run: uv run --locked pytest -q\n",
            encoding="utf-8",
        )
        expected = {
            "backend-test": {"command": "uv run --locked pytest -q", "cwd": "backend"},
            "backend-lint": {"command": "uv run --locked ruff check .", "cwd": "backend"},
            "backend-typecheck": {"command": "uv run --locked mypy app tests", "cwd": "backend"},
            "frontend-build": {"command": "npm run build", "cwd": "frontend"},
            "frontend-typecheck": {"command": "npm run typecheck", "cwd": "frontend"},
        }
        config = self.repo / "workflow.config.json"
        for apply in (
            lambda **kw: apply_discovery(self.repo, **kw),
            lambda **kw: self.installed("--apply", *(["--dry-run"] if kw.get("dry_run") else [])),
        ):
            config.unlink(missing_ok=True)
            preview = apply(dry_run=True)
            self.assertFalse(config.exists())
            self.assertEqual(preview["profile"]["moduleCommands"], expected)
            self.assertNotIn("touch NEVER", str(preview))
            apply()
            saved = json.loads(config.read_bytes())
            self.assertEqual(saved["commands"], expected)
            saved["commands"]["backend-test"]["command"] = "make verify"
            config.write_text(json.dumps(saved), encoding="utf-8")
            self.assertNotIn("workflow.config.json", apply()["writes"])
            self.assertEqual(json.loads(config.read_bytes()), saved)
            self.assertFalse((frontend / "NEVER").exists())

    def test_ci_hints_do_not_cross_jobs_or_copy_shell_text(self) -> None:
        (self.repo / "services/api/uv.lock").touch()
        ci = self.repo / ".github/workflows/ci.yaml"
        ci.parent.mkdir(parents=True)
        ci.write_text(
            "jobs:\n  api:\n    defaults:\n      run:\n        working-directory: services/api\n"
            "    steps:\n      - run: uv run --locked pytest -q && touch NEVER\n"
            "  other:\n    defaults:\n      run:\n        working-directory: other\n"
            "    steps:\n      - run: uv run --locked pytest -q\n",
            encoding="utf-8",
        )
        for profile in (self.installed(), discover_project(self.repo)):
            self.assertEqual(
                profile["moduleCommands"],
                {"services-api-test": {"command": "uv run --locked pytest", "cwd": "services/api"}},
            )
            self.assertNotIn("NEVER", str(profile))
        self.assertFalse((self.repo / "NEVER").exists())

    def test_ci_does_not_borrow_a_check_after_a_directory_or_job_change(self) -> None:
        (self.repo / "services/api/uv.lock").touch()
        ci = self.repo / ".github/workflows/ci.yml"
        ci.parent.mkdir(parents=True)
        for steps in (
            "      - run: |\n          cd child\n          uv run --locked pytest -q\n",
            "      - run: echo ok\n  other: # different job\n    steps:\n      - run: uv run --locked pytest -q\n",
        ):
            ci.write_text(
                "jobs:\n  api:\n    defaults:\n      run:\n        working-directory: services/api\n"
                "    steps:\n" + steps,
                encoding="utf-8",
            )
            for profile in (self.installed(), discover_project(self.repo)):
                with self.subTest(steps=steps):
                    self.assertEqual(
                        profile["moduleCommands"]["services-api-test"]["command"], "uv run --locked pytest"
                    )

    def test_existing_command_takes_precedence_in_summary_without_copying_its_body(self) -> None:
        (self.repo / "services/api/uv.lock").touch()
        config = {
            "schemaVersion": 1,
            "enabledCapabilities": [],
            "commands": {"services-api-test": {"cwd": "services/api", "command": "make verify-local"}},
        }
        (self.repo / "workflow.config.json").write_text(json.dumps(config), encoding="utf-8")
        for apply in (
            lambda: apply_discovery(self.repo, force_summary=True),
            lambda: self.installed("--apply", "--force-summary"),
        ):
            apply()
            text = (self.repo / "docs/PROJECT-SUMMARY.md").read_text(encoding="utf-8")
            commands = text.split("## 常用开发与验证命令")[1].split("## ")[0]
            self.assertIn("workflow.config.json", commands)
            self.assertNotIn("uv run --locked pytest", commands)
            self.assertNotIn("verify-local", text)

    def test_local_lockfile_overrides_workspace_and_bad_manifests_are_skipped(self) -> None:
        (self.repo / "apps/web/package-lock.json").touch()
        (self.repo / "apps/bad").mkdir()
        (self.repo / "apps/bad/package.json").write_text("not json", encoding="utf-8")
        (self.repo / "services/api/package.json").write_text(
            '{"scripts":{"test":"test"}}', encoding="utf-8"
        )
        modules = discover_project(self.repo)["moduleProfiles"]
        self.assertEqual(modules, self.installed()["moduleProfiles"])
        self.assertEqual(
            [m["commands"]["test"]["command"] for m in modules], ["npm test", "pnpm test", "pytest"]
        )

    def test_duplicate_module_keys_or_multiple_lockfiles_stay_candidates_only(self) -> None:
        (self.repo / "services/api/uv.lock").touch()
        alias = self.repo / "services-api"
        alias.mkdir()
        (alias / "uv.lock").touch()
        (alias / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
        (self.repo / "apps/web/package-lock.json").touch()
        (self.repo / "apps/web/yarn.lock").touch()
        for profile in (self.installed(), discover_project(self.repo)):
            self.assertEqual(profile["moduleCommands"], {})
            self.assertEqual(len(profile["moduleProfiles"]), 3)

    def test_apply_replaces_only_unchanged_installer_template(self) -> None:
        summary = self.repo / "docs/PROJECT-SUMMARY.md"
        template = summary.read_bytes()
        for apply in (lambda: apply_discovery(self.repo), lambda: self.installed("--apply")):
            with self.subTest(entry=apply):
                summary.write_bytes(template)
                self.assertIn("docs/PROJECT-SUMMARY.md", apply()["writes"])
                edited = template + "已核实的业务事实，日期 YYYY-MM-DD\n".encode()
                summary.write_bytes(edited)
                self.assertIn("docs/PROJECT-SUMMARY.md", apply()["skipped"])
                self.assertEqual(summary.read_bytes(), edited)

    def test_custom_mapping_does_not_create_second_summary(self) -> None:
        summary = self.repo / "docs/PROJECT-SUMMARY.md"
        summary.unlink()
        (self.repo / "workflow.config.json").write_text(
            json.dumps(
                {
                    "schemaVersion": 1,
                    "enabledCapabilities": [],
                    "documents": {"summary": "team/overview.md"},
                }
            ),
            encoding="utf-8",
        )
        for apply in (lambda: apply_discovery(self.repo), lambda: self.installed("--apply")):
            apply()
            self.assertFalse(summary.exists())
            self.assertFalse((self.repo / "team/overview.md").exists())

    def test_malformed_dependency_group_does_not_abort_discovery(self) -> None:
        (self.repo / "package.json").write_text('{"dependencies":["unexpected"]}', encoding="utf-8")
        self.assertEqual(discover_project(self.repo)["languages"], self.installed()["languages"])

    def test_top_level_modules_and_requirements_only_python(self) -> None:
        root = self.repo
        (root / "pnpm-workspace.yaml").unlink()
        for path in ("apps/web/package.json", "services/api/pyproject.toml"):
            (root / path).unlink()
        for name in ("frontend/package.json", "backend/requirements.txt"):
            (root / name).parent.mkdir()
            (root / name).write_text("{}" if name.endswith("json") else "pytest\n")
        for profile in (self.installed(), discover_project(root)):
            self.assertEqual(profile["topology"], "monorepo")
            self.assertIn("Python", profile["languages"])
            modules = {m["cwd"]: m for m in profile["moduleProfiles"]}
            self.assertEqual(modules["backend"]["commands"], {})
