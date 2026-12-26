#!/usr/bin/env python3
"""Target-project conversational automation helper (`scripts/workflow_assist.py`).

Installed automatically with Core so AI agents in ANY target repository can
execute natural-language user requests without the user typing CLI commands:
- `autonomy`: read or set how far to proceed between user decisions
- `stop-check`: decide whether an active delivery can end after a stage
- `discover`: 1-second static repo profiler & `PROJECT-SUMMARY.md` / `workflow.config.json` initializer
- `lessons`: select general engineering lessons or screen one local candidate
- `plan`: combine task scope, risk and acceptance evidence into a verification plan
- `knowledge`: find affected features, consumers and documentation for a query or change
- `budget`: check AI context line/token budgets, expired `WORKING-CONTEXT.md`, and broken doc links
- `archive-tasks`: archive completed `- [x]` items from `docs/TASKS.md` into `docs/archive/`
- `hooks`: install/uninstall deterministic Git `pre-push` and Claude/Cursor/Copilot guardrails

Uses only the Python 3.10+ standard library and never writes `.pyc` bytecode.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

sys.dont_write_bytecode = True

from workflow_config import (  # noqa: E402
    CAPABILITY_PACKS,
    CONFIG_NAME,
    fingerprint,
    resolve_configuration,
    safe_path,
    validate_config,
)
from workflow_lock import LifecycleLock, linked, pending_upgrades  # noqa: E402

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".dev-workflow",
    ".omx",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "dist",
    "build",
    "target",
    "out",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    "vendor",
}

COMPLETED_TASK_RE = re.compile(r"^\s*-\s*\[[xX]\]\s+(.+)$")
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")

POINTER_START = "<!-- dev-workflow:pointer:start -->"
POINTER_END = "<!-- dev-workflow:pointer:end -->"
GIT_HOOK_MARKER = "# managed-by: dev-workflow-pre-push-v1"
CURSOR_OWNER_MARKER = "<!-- managed-by: dev-workflow-cursor-v1 -->"
CLAUDE_HOOK_TAG = "# dev-workflow-managed-hook"

DEFAULT_BUDGETS: dict[str, dict[str, int]] = {
    "AGENTS.md": {"max_lines": 280, "max_tokens": 4200},
    "docs/TASKS.md": {"max_lines": 160, "max_tokens": 2800},
    "docs/PROJECT-SUMMARY.md": {"max_lines": 220, "max_tokens": 3200},
    "docs/WORKING-CONTEXT.md": {"max_lines": 120, "max_tokens": 1800},
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write(path: Path, data: bytes, *, mode: int | None = None) -> None:
    if linked(path):
        raise ValueError(f"Refusing to write linked path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None and os.name != "nt":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


CONTINUATIONS = ["plannedStage", "requiredGap", "goalExploration"]
AUTONOMY = {"A1": "精细控制", "A2": "计划执行", "A3": "自主推进", "A4": "目标驱动"}


def _project_level(path: Path) -> str | None:
    if linked(path):
        raise ValueError("linked autonomy preference")
    root = path.parent.parent
    if any((p / ".git").exists() for p in (root, *root.parents)):
        # Protect missing tracked files and case aliases on macOS and Windows.
        git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        git_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        try:
            tracked = subprocess.check_output(
                [
                    "git", "--no-optional-locks", "-c", "core.fsmonitor=false", "ls-files", "-z",
                    "--", ":(icase,literal)" + path.relative_to(root).as_posix(),
                ],
                cwd=root,
                env=git_env,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("cannot verify local autonomy preference in Git") from exc
        if tracked:
            raise ValueError("autonomy preference must not be tracked by Git")
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4:
        raise ValueError("unsafe or unrecognized autonomy preference")
    value = path.read_bytes()
    for level in AUTONOMY:
        if value in (level.encode(), (level + "\n").encode(), (level + "\r\n").encode()):
            return level
    raise ValueError("invalid project autonomy preference, expected A1 through A4")


def _autonomy(root: Path, task: str | None, *, setting: str | None = None, reset: bool = False) -> dict:
    """Resolve collaboration preferences only. Never change execution permissions."""
    if not root.is_dir():
        raise ValueError("expected a project directory")
    path = root / ".dev-workflow/autonomy.txt"
    if not task:
        # The outer index cannot attest to files inside a separate metadata repository.
        nested = path.parent / ".git"
        if linked(path.parent) or linked(nested) or nested.exists():
            raise ValueError("expected a local, unlinked .dev-workflow directory outside nested Git repositories")

    def inherited() -> tuple[str, str]:
        value = os.environ.get("DEV_WORKFLOW_AUTONOMY")
        if value is None:
            return "A3", "default"
        if value not in AUTONOMY:
            raise ValueError("DEV_WORKFLOW_AUTONOMY must be A1 through A4")
        return value, "environment"

    if setting or reset:
        with LifecycleLock(root, "autonomy"):
            if pending_upgrades(root):
                raise ValueError("resolve the pending workflow upgrade before changing autonomy")
            current = _project_level(path)
            if setting:
                if current != setting:
                    _atomic_write(path, (setting + "\n").encode(), mode=0o600)
                level, source = setting, "project"
            else:
                level, source = inherited()
                if current is not None:
                    path.unlink()
    elif task:
        level, source = task, "task"
    elif project := _project_level(path):
        level, source = project, "project"
    else:
        level, source = inherited()
    return {
        "level": level,
        "name": AUTONOMY[level],
        "source": source,
        "confirmPlan": level in ("A1", "A2"),
        "continueWhen": CONTINUATIONS[: int(level[1]) - 1],
    }


def _task_policy(root: Path, override: str | None, handoff: dict) -> dict:
    """A verified task preference can narrow the default, never increase it."""
    if not override and {"context.invalid", "checkpoint.invalid", "checkpoint.autonomy_invalid"}.intersection(handoff.get("issues", [])):
        return {"source": "invalid", "error": "check the task checkpoint and its taskAutonomy"}
    try:
        policy = _autonomy(root, override)
    except (OSError, ValueError):
        return {"source": "invalid", "error": "check workflow_assist.py autonomy"}
    saved = handoff.get("checkpointAutonomy")
    if not override and saved in AUTONOMY and saved <= policy["level"]:
        return {**_autonomy(root, saved), "source": "checkpoint"}
    return policy


def _stop_check(
    report: dict,
    policy: dict,
    ready: list[list[str]],
    blocked: str | None = None,
    resume_when: str | None = None,
    accepted: str | None = None,
) -> dict:
    """Assess declared, already authorized work. A matching snapshot alone proves no outcome."""
    if any(value is not None and not value.strip() for value in (blocked, resume_when, accepted)):
        raise ValueError("empty evidence or blocker")
    if accepted and (ready or blocked):
        raise ValueError("acceptance conflicts with remaining work")
    if (resume_when and not blocked) or (blocked and not ready and not resume_when):
        raise ValueError("a full pause needs both --blocked and --resume-when")
    for kind, step in ready:
        if kind not in CONTINUATIONS or not step.strip():
            raise ValueError("expected a continuation kind and a non-empty action")
    if report["status"] != "matched" or "level" not in policy or not report.get("goal"):
        return {"action": "review", "mayStop": False, "reason": "核对目标、档位和接续证据后重判"}
    if accepted:
        return {"action": "deliver", "mayStop": True, "evidence": accepted}
    # A blocked branch cannot veto independent work within the authorized scope.
    for kind, step in ready:
        if kind in policy["continueWhen"]:
            return {"action": "continue", "mayStop": False, "kind": kind, "nextStep": step}
    if ready:
        return {"action": "confirm", "mayStop": True, "reason": "下一阶段超出当前档位"}
    if blocked:
        return {"action": "pause", "mayStop": True, "blocked": blocked, "resumeWhen": resume_when}
    return {
        "action": "assess",
        "mayStop": False,
        "reason": "按原目标核对下一步与独立可做项，运行 stop-check。阶段完成不能代替目标验收。",
    }


def _project_root() -> Path:
    """An installed helper belongs to its project. Standalone copies use the caller's directory."""
    project = Path(__file__).resolve().parents[1]
    if (project / ".dev-workflow/manifest.json").is_file():
        return project
    return Path.cwd().resolve()


SCAN_LIMIT = 1500


def _iter_files(root: Path, *, max_depth: int = 3, max_files: int = SCAN_LIMIT) -> list[Path]:
    out: list[Path] = []

    def _walk(cur: Path, depth: int) -> None:
        if len(out) >= max_files or depth > max_depth:
            return
        try:
            items = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for item in items:
            if len(out) >= max_files or linked(item):
                continue
            if item.is_dir():
                if item.name not in SKIP_DIRS and not item.name.startswith(".codex"):
                    _walk(item, depth + 1)
            elif item.is_file():
                out.append(item)

    _walk(root, 0)
    return out


def _detect_package_manager(root: Path, workspace: Path | None = None) -> str:
    for folder in (root, workspace):
        if folder is None:
            continue
        for marker, manager in (
            ("pnpm-lock.yaml", "pnpm"), ("pnpm-workspace.yaml", "pnpm"),
            ("bun.lockb", "bun"), ("bun.lock", "bun"), ("yarn.lock", "yarn"),
            ("package-lock.json", "npm"),
        ):
            if (folder / marker).is_file():
                return manager
    return "npm"


def _ci_uv_commands(root: Path, files: set[str]) -> dict[str, set[str]]:
    """Recognize only fixed uv checks in simple GitHub jobs with a literal default cwd."""
    hints: dict[str, set[str]] = {}
    for name in ("ci.yml", "ci.yaml", "checks.yml", "checks.yaml"):
        source = ".github/workflows/" + name
        if source not in files:
            continue
        try:
            with (root / source).open("rb") as stream:
                data = stream.read(131073)
            if len(data) > 131072:
                continue
            text = data.decode("utf-8").replace("\r\n", "\n")
        except (OSError, UnicodeError):
            continue
        # Do not infer through step overrides, expressions or alternative YAML layouts.
        jobs = ("\n" + text).partition("\njobs:\n")[2]
        for job in re.split(r"(?m)^ {0,2}[^ \n][^\n]*$", jobs)[1:]:
            cwd = re.search(r"(?m)^    defaults:\n      run:\n        working-directory: (?:\./)?([\w./-]+) *$", job)
            if not cwd or job.count("working-directory:") != 1:
                continue
            steps = job.partition("\n    steps:\n")[2]
            for step in re.finditer(r"(?m)^(?:      - |        )run: (.+)$", steps):
                script = [step[1].strip()]
                if script == ["|"]:
                    block = re.match(r"(?:\n(?: {10}[^\n]*| *$))+", steps[step.end():], re.M)
                    if not block:
                        continue
                    script = [line.strip() for line in block[0].splitlines() if line.strip()]
                # A cd, shell expression or unknown wrapper invalidates the entire block.
                if not all(re.fullmatch(
                    r'uv run --locked (?:pytest -q|mypy app tests|ruff check \.|ruff format --check \.)'
                    r'|(?:[A-Z_]+="\$[A-Z_]+" )?uv run --locked alembic (?:check|upgrade head)', line
                ) for line in script):
                    continue
                for line in script:
                    if line in ("uv run --locked pytest -q", "uv run --locked mypy app tests"):
                        hints.setdefault(cwd[1], set()).add(line.removeprefix("uv run --locked "))
    return hints


def _module_commands(profiles: list[dict[str, Any]], files: set[str]) -> dict[str, dict[str, str]]:
    """Promote checks with a module-local lockfile, skipping ambiguous names."""
    commands: dict[str, dict[str, str]] = {}
    conflicts: set[str] = set()
    for profile in profiles:
        cwd = profile["cwd"]
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./-]*", cwd):
            continue
        source = Path(profile["source"]).name
        locks: tuple[str, ...]
        if source == "pyproject.toml":
            locks = ("uv.lock",)
        elif source == "package.json":
            locks = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
        else:
            continue
        if sum(f"{cwd}/{name}" in files for name in locks) != 1:
            continue
        for action, spec in profile["commands"].items():
            if action not in ("test", "lint", "typecheck", "build"):
                continue
            key = cwd.replace("/", "-") + "-" + action
            if key in commands:
                conflicts.add(key)
            commands[key] = spec
    return {key: spec for key, spec in commands.items() if key not in conflicts}


def _module_profiles(root: Path, rel_files: list[str]) -> list[dict[str, Any]]:
    """Keep candidates scoped to their source. Never execute or copy script bodies."""
    profiles: list[dict[str, Any]] = []
    files = set(rel_files)
    hints = _ci_uv_commands(root, files) if any(path.endswith("/uv.lock") for path in files) else {}
    for rel in rel_files:
        cwd, _, name = rel.rpartition("/")
        if not cwd or name not in {"package.json", "pyproject.toml", "go.mod", "Cargo.toml", "pom.xml", "requirements.txt"}:
            continue
        manifest = root / rel
        folder = manifest.parent
        candidates: dict[str, str] = {}
        if name in {"package.json", "pyproject.toml"}:
            try:
                if manifest.stat().st_size > 1024 * 1024:
                    continue
                raw = manifest.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
        if name == "package.json":
            try:
                pkg = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if not isinstance(pkg, dict):
                continue
            ts = (folder / "tsconfig.json").is_file() or any(
                isinstance(pkg.get(key), dict) and "typescript" in pkg[key]
                for key in ("dependencies", "devDependencies")
            )
            language = "TypeScript" if ts else "JavaScript"
            pm = _detect_package_manager(folder, root)
            scripts = pkg.get("scripts")
            if isinstance(scripts, dict):
                for key in ("test", "lint", "typecheck", "check-types", "build", "dev", "start"):
                    if isinstance(scripts.get(key), str) and scripts[key].strip():
                        prefix = "npm run" if pm == "npm" and key != "test" else pm
                        action = "typecheck" if key == "check-types" else key
                        candidates.setdefault(action, f"{prefix} {key}")
        elif name == "requirements.txt":
            if (folder / "pyproject.toml").is_file():
                continue
            language = "Python"
        elif name == "pyproject.toml":
            language = "Python"
            for tool, action, cmd in (("pytest", "test", "pytest"), ("ruff", "lint", "ruff check ."),
                                      ("mypy", "typecheck", "mypy .")):
                if re.search(rf"(?m)^\s*\[tool\.{tool}[.\]]", raw):
                    if f"{cwd}/uv.lock" in files:
                        ci_checks = hints.get(cwd, set())
                        if tool == "pytest" and "pytest -q" in ci_checks:
                            cmd = "pytest -q"
                        if tool == "mypy" and "mypy app tests" in ci_checks:
                            cmd = "mypy app tests"
                        cmd = "uv run --locked " + cmd
                    candidates[action] = cmd
        elif name == "go.mod":
            language = "Go"
            candidates = {"test": "go test ./...", "build": "go build ./..."}
        elif name == "Cargo.toml":
            language = "Rust"
            candidates = {"test": "cargo test", "build": "cargo build"}
        else:
            language = "Java/Kotlin"
            candidates = {"test": "mvn test", "build": "mvn package -DskipTests"}
        profiles.append({
            "source": rel, "cwd": cwd, "languages": [language],
            "commands": {k: {"command": v, "cwd": cwd} for k, v in candidates.items()},
        })
    return profiles


def _module_summary(profile: dict[str, Any]) -> str:
    modules = profile.get("moduleProfiles", [])
    if not modules:
        return ""
    lines = ["", "", "## 子模块候选命令（静态发现，未验证，优先采用项目显式配置）", ""]
    for item in modules[:25]:
        commands = ", ".join(f"`{v['command']}`" for v in item["commands"].values()) or "Unknown"
        lines.append(f"- `{item['source']}` ({item['languages'][0]}, cwd: `{item['cwd']}`) — {commands}")
    if len(modules) > 25:
        lines.append("- 更多模块见 discover --json。")
    return "\n".join(lines)


def discover(root: Path) -> dict[str, Any]:
    files = _iter_files(root)
    rel_files = [f.relative_to(root).as_posix() for f in files]
    rel_set = set(rel_files)
    languages: list[str] = []
    commands: dict[str, dict[str, str]] = {}
    capabilities: list[str] = []
    modules: list[str] = []
    contracts: list[str] = []

    def add_lang(lang: str) -> None:
        if lang not in languages:
            languages.append(lang)

    def add_cap(cap: str) -> None:
        if cap in CAPABILITY_PACKS and cap not in capabilities:
            capabilities.append(cap)

    def set_cmd(name: str, cmd: str, cwd: str = ".") -> None:
        if name not in commands:
            commands[name] = {"command": cmd, "cwd": cwd}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file() and not linked(pyproject):
        add_lang("Python")
        raw_py = pyproject.read_text(encoding="utf-8", errors="ignore")
        try:
            py_data = tomllib.loads(raw_py) if tomllib else {}
        except Exception:
            py_data = {}
        tools = py_data.get("tool", {}) if isinstance(py_data, dict) else {}
        has_pytest = "pytest" in tools or "[tool.pytest" in raw_py
        if has_pytest or (root / "tests").is_dir():
            set_cmd("test", "pytest" if has_pytest else "python3 -m unittest discover -s tests")
        if "ruff" in tools or "[tool.ruff" in raw_py:
            set_cmd("lint", "ruff check .")
        if "mypy" in tools or "[tool.mypy" in raw_py:
            set_cmd("typecheck", "mypy .")
    elif any(k in rel_set for k in ("requirements.txt", "setup.py")):
        add_lang("Python")

    pkg_json = root / "package.json"
    is_workspace = (root / "pnpm-workspace.yaml").is_file()
    if pkg_json.is_file() and not linked(pkg_json):
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
        except Exception:
            pkg = {}
        if isinstance(pkg, dict):
            if "workspaces" in pkg:
                is_workspace = True
            ts = (root / "tsconfig.json").is_file() or any(
                isinstance(pkg.get(key), dict) and "typescript" in pkg[key]
                for key in ("dependencies", "devDependencies")
            )
            add_lang("TypeScript" if ts else "JavaScript")
            pm = _detect_package_manager(root)
            prefix = f"{pm} run" if pm == "npm" else pm
            scripts = pkg.get("scripts")
            if isinstance(scripts, dict):
                for sk, ck in (("test", "test"), ("lint", "lint"), ("typecheck", "typecheck"), ("build", "build"), ("dev", "dev")):
                    if isinstance(scripts.get(sk), str):
                        set_cmd(ck, f"{pm} test" if (pm == "npm" and sk == "test") else f"{prefix} {sk}")

    if "go.mod" in rel_set:
        add_lang("Go")
        set_cmd("test", "go test ./...")
        set_cmd("build", "go build ./...")
    if "Cargo.toml" in rel_set:
        add_lang("Rust")
        set_cmd("test", "cargo test")
        set_cmd("build", "cargo build")

    for rel in rel_files:
        parts = rel.split("/")
        if len(parts) >= 2 and parts[-1] in ("package.json", "pyproject.toml", "go.mod", "Cargo.toml", "pom.xml", "requirements.txt"):
            mod = "/".join(parts[:-1])
            if mod not in modules:
                modules.append(mod)
        lower = rel.lower()
        base = parts[-1].lower()
        if lower.startswith(".github/workflows/") and lower.endswith((".yml", ".yaml")):
            add_cap("cicd:github-actions")
        elif base == ".gitlab-ci.yml":
            add_cap("cicd:gitlab-ci")
        if base in ("dockerfile", "containerfile"):
            add_cap("containers:oci-docker")
        if base in ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"):
            add_cap("containers:compose")
            add_cap("deployment:compose")
        if base in ("openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.json"):
            add_cap("api:rest-openapi")
            contracts.append(rel)
        elif lower.endswith((".graphql", ".gql")):
            add_cap("api:graphql")
            contracts.append(rel)
        elif lower.endswith(".proto"):
            add_cap("api:grpc")
            contracts.append(rel)

    for d in ("src", "backend", "frontend", "api", "web", "apps", "packages", "services", "scripts", "tests"):
        if (root / d).is_dir() and not linked(root / d) and d not in modules:
            modules.append(d)

    doc_map = {
        k: p
        for k, p in (
            ("readme", "README.md"),
            ("agents", "AGENTS.md"),
            ("tasks", "docs/TASKS.md"),
            ("summary", "docs/PROJECT-SUMMARY.md"),
            ("adoption", "docs/WORKFLOW-ADOPTION.md"),
        )
        if (root / p).is_file() and not linked(root / p)
    }
    module_profiles = _module_profiles(root, rel_files)
    for item in module_profiles:
        for language in item["languages"]:
            add_lang(language)

    return {
        "moduleProfiles": module_profiles,
        "moduleCommands": _module_commands(module_profiles, rel_set),
        "schemaVersion": 1,
        "discoveredAt": _utc_now(),
        "projectName": root.name,
        "topology": "monorepo" if (is_workspace or len({item["cwd"] for item in module_profiles}) >= 2) else "single-repo",
        "languages": languages or ["Unknown"],
        "modules": sorted(modules),
        "commands": commands,
        "detectedCapabilities": capabilities,
        "contracts": sorted(contracts)[:25],
        "documents": doc_map,
    }


def apply_discover(root: Path, *, force_summary: bool = False, dry_run: bool = False) -> dict[str, Any]:
    prof = discover(root)
    commands = {**prof["moduleCommands"], **prof["commands"]}
    writes: list[str] = []
    cfg_path = safe_path(root, CONFIG_NAME)
    cfg = None
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        if validate_config(cfg):
            raise ValueError("Existing workflow.config.json is invalid")
        new_cfg = {
            **cfg,
            "commands": {**commands, **cfg.get("commands", {})},
            "documents": {**prof["documents"], **cfg.get("documents", {})},
        }
    else:
        new_cfg = {
            "schemaVersion": 1,
            "enabledCapabilities": [],
            "commands": commands,
            "documents": dict(prof["documents"]),
            "extensions": {},
        }
    new_cfg["documents"].setdefault("summary", "docs/PROJECT-SUMMARY.md")
    if not cfg_path.exists() or cfg != new_cfg:
        writes.append(CONFIG_NAME)
        if not dry_run:
            _atomic_write(cfg_path, (json.dumps(new_cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))

    skipped = [] if CONFIG_NAME in writes else [CONFIG_NAME]
    summary_rel = "docs/PROJECT-SUMMARY.md"
    summary_path = safe_path(root, summary_rel)
    # Placeholder text can occur in a partly completed, user-owned document.
    mapped = new_cfg["documents"]["summary"] == summary_rel
    initialize = mapped and (force_summary or not summary_path.exists())
    if mapped and not initialize and summary_path.is_file():
        inventory = resolve_configuration(root)["manifest"].get("files")
        if isinstance(inventory, list):
            entries = [e for e in inventory if isinstance(e, dict) and e.get("path") == summary_rel]
            initialize = (
                len(entries) == 1 and entries[0].get("action") == "created"
                and entries[0].get("source") == "core"
                and entries[0].get("installedSha256") == fingerprint(summary_path)
            )
    if initialize:
        cmds_md = "\n".join(
            f"- **{k}**: `{v['command']}` (cwd: `{v.get('cwd', '.')}`)"
            if new_cfg["commands"][k] == v else f"- **{k}**：见 `workflow.config.json` 中的项目配置"
            for k, v in commands.items()
        ) or "- Unknown"
        md = (
            f"# 项目画像摘要（Project Summary）\n\n"
            f"- **项目名称**: `{prof['projectName']}`\n"
            f"- **最近静态扫描日期**: {prof['discoveredAt'][:10]}\n"
            f"- **仓库拓扑**: `{prof['topology']}`\n"
            f"- **主要语言/技术栈**: {', '.join(prof['languages'])}\n"
            f"- **主要目录/模块**: {', '.join(f'`{m}`' for m in prof['modules']) or 'Unknown'}\n"
            f"- **识别到的技术能力**: {', '.join(f'`{c}`' for c in prof['detectedCapabilities']) or 'None'}\n\n"
            f"## 常用开发与验证命令\n\n{cmds_md}{_module_summary(prof)}\n\n"
            "## 待人工确认边界（Unknowns）\n\n"
            "- 生产环境地址、凭据与发布审批窗口：Unknown\n"
        )
        writes.append(summary_rel)
        if not dry_run:
            _atomic_write(summary_path, md.encode("utf-8"))
    else:
        skipped.append(summary_rel)
    return {"dryRun": dry_run, "writes": writes, "skipped": skipped, "profile": prof}


def budget_check(root: Path, *, max_completed: int = 20) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    files_out: list[dict[str, Any]] = []
    total_tokens = 0
    for rel, lim in DEFAULT_BUDGETS.items():
        p = root / rel
        if not p.is_file() or linked(p):
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        lines = len(txt.splitlines())
        cjk = sum(1 for c in txt if "\u4e00" <= c <= "\u9fff")
        toks = int(cjk * 0.7 + (len(txt) - cjk) / 3.8)
        total_tokens += toks
        over = lines > lim["max_lines"] or toks > lim["max_tokens"]
        files_out.append({"path": rel, "lines": lines, "estimatedTokens": toks, "overBudget": over})
        if over:
            issues.append({"code": "budget.file_overweight", "path": rel, "message": f"{rel} 超出推荐预算（{lines} 行 / ~{toks} tokens）"})

    tasks_p = root / "docs/TASKS.md"
    completed = 0
    if tasks_p.is_file() and not linked(tasks_p):
        completed = sum(1 for ln in tasks_p.read_text(encoding="utf-8", errors="replace").splitlines() if COMPLETED_TASK_RE.match(ln))
        if completed > max_completed:
            issues.append({"code": "budget.completed_tasks_pileup", "path": "docs/TASKS.md", "message": f"堆积了 {completed} 条已完成任务，可归档至 docs/archive/"})

    ctx_p = root / "docs/WORKING-CONTEXT.md"
    if ctx_p.is_file() and not linked(ctx_p):
        ctx_txt = ctx_p.read_text(encoding="utf-8", errors="replace")
        st_m = re.search(r"^status:\s*(active|inactive)\s*$", ctx_txt, re.M)
        ex_m = re.search(r"^expires:\s*(\S+)\s*$", ctx_txt, re.M)
        if st_m and st_m.group(1) == "active" and ex_m and ex_m.group(1) not in ("YYYY-MM-DD", "none", "null"):
            try:
                exp_s = ex_m.group(1)[:-1] + "+00:00" if ex_m.group(1).endswith("Z") else ex_m.group(1)
                exp_dt = datetime.fromisoformat(exp_s if "T" in exp_s else exp_s + "T23:59:59+00:00")
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if exp_dt < datetime.now(timezone.utc):
                    issues.append({"code": "budget.working_context_expired", "path": "docs/WORKING-CONTEXT.md", "message": f"WORKING-CONTEXT.md 已超过过期时间（{ex_m.group(1)}）"})
            except ValueError:
                pass

    scan_docs = [root / "AGENTS.md"]
    if (root / "docs").is_dir() and not linked(root / "docs"):
        scan_docs.extend(p for p in sorted((root / "docs").glob("*.md")) if p.is_file() and not linked(p))
    for doc_f in scan_docs:
        if not doc_f.is_file() or linked(doc_f):
            continue
        in_fence = False
        prose_lines: list[str] = []
        for ln in doc_f.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.lstrip().startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if not in_fence:
                prose_lines.append(ln)
        for raw_t in MD_LINK_RE.findall("\n".join(prose_lines)):
            t = raw_t.strip().split()[0].split("#", 1)[0]
            if not t or t.startswith(("http://", "https://", "mailto:", "file://", "conversation://")) or any(c in t for c in ("<", ">", "{", "}", "YYYY")):
                continue
            resolved_l = (doc_f.parent / t).resolve()
            if resolved_l.is_relative_to(root) and not resolved_l.exists():
                rel_l = resolved_l.relative_to(root).as_posix()
                if not rel_l.startswith(("docs/architecture", "docs/design", "DESIGN.md", "docs/development", "docs/plans", "docs/testing", "docs/working-context", "docs/工作日志", "docs/contracts", "docs/operations", "docs/release", "docs/FEATURE-MATRIX.md")):
                    issues.append({"code": "budget.broken_doc_link", "path": doc_f.relative_to(root).as_posix(), "message": f"引用了不存在的本地文档：{t}"})

    return {
        "result": "warning" if issues else "healthy",
        "totalActiveEstimatedTokens": total_tokens,
        "completedTasksInBoard": completed,
        "files": files_out,
        "issues": issues,
    }


def archive_tasks(root: Path, *, dry_run: bool = False) -> dict[str, Any]:
    tasks_p = safe_path(root, "docs/TASKS.md")
    if not tasks_p.is_file():
        raise ValueError("docs/TASKS.md does not exist")
    kept: list[str] = []
    moved: list[str] = []
    in_fence = False
    for ln in tasks_p.read_text(encoding="utf-8").splitlines():
        if ln.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            kept.append(ln)
        elif not in_fence and COMPLETED_TASK_RE.match(ln):
            moved.append(ln)
        else:
            kept.append(ln)
    now_iso = _utc_now()
    arc_rel = f"docs/archive/TASKS-{now_iso[:7]}.md"
    if moved and not dry_run:
        arc_p = safe_path(root, arc_rel)
        existing = arc_p.read_text(encoding="utf-8") if arc_p.exists() else f"# 任务归档（{now_iso[:7]}）\n"
        _atomic_write(arc_p, (existing.rstrip() + f"\n\n## 归档于 {now_iso[:10]}\n\n" + "\n".join(moved) + "\n").encode("utf-8"))
        _atomic_write(tasks_p, ("\n".join(kept).rstrip() + "\n").encode("utf-8"))
    return {"dryRun": dry_run, "archivedCount": len(moved), "archivePath": arc_rel if moved else None}


def _check_command(command: str, root: Path) -> dict[str, Any]:
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    policy = {"pushActor": "user", "pullRequestActor": "user", "mergeActor": "user"}
    mp = root / ".dev-workflow/manifest.json"
    if mp.is_file() and not linked(mp):
        try:
            gp = json.loads(mp.read_text(encoding="utf-8")).get("gitPolicy")
            if isinstance(gp, dict):
                policy.update(gp)
        except Exception:
            pass
    joined = " " + " ".join(tokens) + " "
    if "git push" in joined:
        if any(f in tokens for f in ("-f", "--force", "--force-with-lease", "--delete", "-d")):
            return {"allowed": False, "reason": "禁止强制推送或删除远端分支。"}
        if "codex/" in command:
            return {"allowed": False, "reason": "禁止将 codex/* 临时分支推送到远端。"}
        if policy.get("pushActor") == "user":
            return {"allowed": False, "reason": "策略要求由用户本人执行 git push（pushActor=user）。"}
    if ("gh pr merge" in joined or "glab mr merge" in joined) and policy.get("mergeActor") == "user":
        return {"allowed": False, "reason": "策略要求由用户本人合并远端 PR/MR（mergeActor=user）。"}
    return {"allowed": True, "reason": None}


def manage_hooks(root: Path, action: str, targets: list[str], *, dry_run: bool = False) -> dict[str, Any]:
    pointer_body = (
        f"{POINTER_START}\n"
        "## dev-workflow 协作协议入口\n\n"
        "请优先读取仓库根目录 `AGENTS.md`（切勿在此复制整套规则）；涉及远端操作前先核对 `.dev-workflow/manifest.json`。\n"
        f"{POINTER_END}\n"
    )
    actions: list[str] = []
    if "git" in targets:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--git-path", "hooks/pre-push"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0 and proc.stdout.strip():
            raw_h = Path(proc.stdout.strip())
            hp = raw_h if raw_h.is_absolute() else (root / raw_h).resolve()
            if action == "install":
                if not hp.exists() or GIT_HOOK_MARKER in hp.read_text(encoding="utf-8", errors="ignore"):
                    script = (
                        f"#!/usr/bin/env bash\n{GIT_HOOK_MARKER}\nset -euo pipefail\n"
                        'while IFS= read -r line; do [[ -n "$line" ]] || continue; set -- $line\n'
                        '  if [[ "${1:-}" == refs/heads/codex/* || "${3:-}" == refs/heads/codex/* ]]; then echo "dev-workflow: 禁止推送 codex/* 分支" >&2; exit 1; fi\n'
                        '  if [[ "${1:-}" == "(delete)" || "${2:-}" =~ ^0+$ ]]; then echo "dev-workflow: 默认禁止远端删除" >&2; exit 1; fi\n'
                        "done\n"
                    )
                    actions.append(f"[install] {hp}")
                    if not dry_run:
                        _atomic_write(hp, script.encode("utf-8"), mode=0o755)
                        if hasattr(stat, "S_IXUSR"):
                            hp.chmod(0o755)
            elif hp.is_file() and GIT_HOOK_MARKER in hp.read_text(encoding="utf-8", errors="ignore"):
                actions.append(f"[remove] {hp}")
                if not dry_run:
                    hp.unlink(missing_ok=True)

    if "claude" in targets:
        cm = safe_path(root, "CLAUDE.md")
        sp = safe_path(root, ".claude/settings.json")
        if action == "install":
            cur = cm.read_text(encoding="utf-8") if cm.exists() else ""
            if POINTER_START not in cur and not dry_run:
                _atomic_write(cm, ((cur.rstrip() + "\n\n" if cur.strip() else "") + pointer_body).encode("utf-8"))
            cfg = json.loads(sp.read_text(encoding="utf-8")) if sp.exists() else {}
            hk = cfg.setdefault("hooks", {})
            pre_cmd = f"python3 -B scripts/workflow_assist.py hooks check-command --repo . --stdin-claude {CLAUDE_HOOK_TAG}"
            sess_cmd = f"python3 -B scripts/workflow_check.py --repo . {CLAUDE_HOOK_TAG}"
            if not any(CLAUDE_HOOK_TAG in json.dumps(x) for x in hk.setdefault("SessionStart", [])):
                hk["SessionStart"].append({"hooks": [{"type": "command", "command": sess_cmd}]})
            if not any(CLAUDE_HOOK_TAG in json.dumps(x) for x in hk.setdefault("PreToolUse", [])):
                hk["PreToolUse"].append({"matcher": "Bash", "hooks": [{"type": "command", "command": pre_cmd}]})
            if not dry_run:
                _atomic_write(sp, (json.dumps(cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            actions.append("[install] CLAUDE.md + .claude/settings.json")
        else:
            if cm.is_file():
                cleaned = re.sub(r"\n*" + re.escape(POINTER_START) + r".*?" + re.escape(POINTER_END) + r"\n?", "\n", cm.read_text(encoding="utf-8"), flags=re.S).strip()
                if not dry_run:
                    _atomic_write(cm, (cleaned + "\n").encode("utf-8")) if cleaned else cm.unlink(missing_ok=True)
            if sp.is_file():
                cfg = json.loads(sp.read_text(encoding="utf-8"))
                hk = cfg.get("hooks")
                if isinstance(hk, dict):
                    for k in ("SessionStart", "PreToolUse"):
                        if isinstance(hk.get(k), list):
                            hk[k] = [x for x in hk[k] if CLAUDE_HOOK_TAG not in json.dumps(x)]
                            if not hk[k]:
                                hk.pop(k, None)
                    if not hk:
                        cfg.pop("hooks", None)
                if not dry_run:
                    _atomic_write(sp, (json.dumps(cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8")) if cfg else sp.unlink(missing_ok=True)
            actions.append("[clean] CLAUDE.md + .claude/settings.json")

    if "cursor" in targets:
        mdc = safe_path(root, ".cursor/rules/dev-workflow.mdc")
        if action == "install":
            if not mdc.exists() or CURSOR_OWNER_MARKER in mdc.read_text(encoding="utf-8", errors="ignore"):
                if not dry_run:
                    _atomic_write(mdc, f"---\ndescription: Follow AGENTS.md workflow rules\nalwaysApply: true\n---\n\n{CURSOR_OWNER_MARKER}\n\n{pointer_body}".encode())
                actions.append("[install] .cursor/rules/dev-workflow.mdc")
        elif mdc.is_file() and CURSOR_OWNER_MARKER in mdc.read_text(encoding="utf-8", errors="ignore"):
            if not dry_run:
                mdc.unlink(missing_ok=True)
            actions.append("[remove] .cursor/rules/dev-workflow.mdc")

    if "copilot" in targets:
        cp = safe_path(root, ".github/copilot-instructions.md")
        if action == "install":
            cur = cp.read_text(encoding="utf-8") if cp.exists() else ""
            if POINTER_START not in cur and not dry_run:
                _atomic_write(cp, ((cur.rstrip() + "\n\n" if cur.strip() else "") + pointer_body).encode("utf-8"))
            actions.append("[install] .github/copilot-instructions.md")
        elif cp.is_file():
            cleaned = re.sub(r"\n*" + re.escape(POINTER_START) + r".*?" + re.escape(POINTER_END) + r"\n?", "\n", cp.read_text(encoding="utf-8"), flags=re.S).strip()
            if not dry_run:
                _atomic_write(cp, (cleaned + "\n").encode("utf-8")) if cleaned else cp.unlink(missing_ok=True)
            actions.append("[clean] .github/copilot-instructions.md")

    return {"dryRun": dry_run, "actions": actions}


class _StoreOnce(argparse.Action):
    """Reject conflicting project, task or level arguments before doing any work."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            raise argparse.ArgumentError(self, "may only be specified once")
        setattr(namespace, self.dest, values)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if callable(reconf) and enc and enc != "utf8":
            try:
                reconf(encoding="utf-8", errors="backslashreplace")
            except Exception:
                pass
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    autonomy = sub.add_parser("autonomy", allow_abbrev=False, help="Show or change how often to ask before continuing")
    autonomy.add_argument("--repo", type=Path, action=_StoreOnce)
    choice = autonomy.add_mutually_exclusive_group()
    choice.add_argument("--set", choices=AUTONOMY, action=_StoreOnce, help="Save a local project preference")
    choice.add_argument("--reset", action="store_true", help="Return to the inherited default")
    choice.add_argument("--task", choices=AUTONOMY, action=_StoreOnce, help="Resolve a one-task override without saving it")

    p_disc = sub.add_parser("discover")
    p_disc.add_argument("--repo", type=Path, default=Path.cwd())
    p_disc.add_argument("--apply", action="store_true")
    p_disc.add_argument("--force-summary", action="store_true")
    p_disc.add_argument("--dry-run", action="store_true")
    p_disc.add_argument("--json", action="store_true")

    for name in ("checkpoint", "resume", "stop-check"):
        handoff = sub.add_parser(name, allow_abbrev=False)
        handoff.add_argument("--repo", type=Path, action=_StoreOnce)
        handoff.add_argument("--task", action=_StoreOnce, required=name != "resume")
        if name == "checkpoint":
            handoff.add_argument("--track", action="append", required=True)
            handoff.add_argument("--goal", action=_StoreOnce, help="Original delivery goal or explicit scope change")
        if name == "stop-check":
            handoff.add_argument("--ready", action="append", nargs=2, default=[], metavar=("KIND", "STEP"),
                                 help="Authorized next action: " + ", ".join(CONTINUATIONS))
            handoff.add_argument("--accepted", action=_StoreOnce, metavar="EVIDENCE")
            handoff.add_argument("--blocked", action=_StoreOnce, metavar="REASON")
            handoff.add_argument("--resume-when", action=_StoreOnce, metavar="CONDITION")
        handoff.add_argument("--autonomy", choices=AUTONOMY, action=_StoreOnce, help="One-task override")

    lookup = sub.add_parser("knowledge", help="Read-only feature and change impact lookup")
    planner = sub.add_parser("plan", allow_abbrev=False, help="Read-only adaptive verification plan")
    for command in (lookup, planner):
        command.add_argument("--repo", type=Path, action=_StoreOnce)
        command.add_argument("--path", action="append", default=[], help="Repo-relative task file")
        command.add_argument("--query", help="Feature name, keyword or task ID")
    planner.add_argument("--task", action=_StoreOnce, help="Inherit a named active task's checkpoint preference")
    planner.add_argument("--autonomy", choices=AUTONOMY, action=_StoreOnce, help="One-task override")
    planner.add_argument("--touch", action="append", default=[], help="Repeat for each risk category in the Core reference")
    planner.add_argument("--outcome", action="append", default=[], help="Independent deliverable, in dependency order")
    planner.add_argument("--criterion", action="append", default=[], help="One observable acceptance condition")
    planner.add_argument("--question", action="append", default=[], help="Unresolved product decision")
    planner.add_argument("--results", action="store_true", help="Read a JSON map of check results from stdin")

    lessons = sub.add_parser("lessons", help="Look up reusable lessons or check an anonymous draft")
    mode = lessons.add_mutually_exclusive_group(required=True)
    mode.add_argument("--touch", action="append", help="Repeat for each applicable risk category")
    mode.add_argument("--candidate", action="store_true", help="Screen JSON from stdin without saving it")

    p_bud = sub.add_parser("budget")
    p_bud.add_argument("--repo", type=Path, default=Path.cwd())
    p_bud.add_argument("--json", action="store_true")

    p_arc = sub.add_parser("archive-tasks")
    p_arc.add_argument("--repo", type=Path, default=Path.cwd())
    p_arc.add_argument("--dry-run", action="store_true")
    p_arc.add_argument("--json", action="store_true")

    p_hk = sub.add_parser("hooks")
    p_hk.add_argument("hook_action", choices=("install", "uninstall", "check-command"))
    p_hk.add_argument("--repo", type=Path, default=Path.cwd())
    p_hk.add_argument("--targets", default="git,claude,cursor,copilot")
    p_hk.add_argument("--command", default="")
    p_hk.add_argument("--stdin-claude", action="store_true")
    p_hk.add_argument("--dry-run", action="store_true")
    p_hk.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "lessons":
        from workflow_lessons import candidate, select

        try:
            output = candidate(sys.stdin.read(16385)) if args.candidate else {"lessons": select(args.touch)}
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return 0
    root = args.repo.resolve() if args.repo is not None else _project_root()
    if args.cmd == "autonomy":
        try:
            policy = _autonomy(root, args.task, setting=args.set, reset=args.reset)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps(policy, ensure_ascii=False, indent=2))
        return 0
    if args.cmd in ("plan", "checkpoint", "resume", "stop-check"):
        from workflow_resume import TASK_ID, checkpoint, resume, task_goal

        if args.task is not None and not TASK_ID.fullmatch(args.task):
            parser.error("invalid task ID")
        # An unscoped plan must not borrow another task's preference.
        handoff_report = {}
        if args.task or args.cmd == "resume":
            # Final acceptance need not invent a successor just to pass the handoff check.
            accepting = args.cmd == "stop-check" and bool(args.accepted)
            handoff_report = resume(root, args.task, require_step=not accepting)
        policy = _task_policy(root, args.autonomy, handoff_report)
        if args.cmd == "stop-check":
            try:
                decision = _stop_check(handoff_report, policy, args.ready, args.blocked, args.resume_when, args.accepted)
            except ValueError as exc:
                parser.error(str(exc))
            decision.update(task=args.task, goal=handoff_report.get("goal"), autonomy=policy)
            if decision["action"] == "review":
                decision["handoff"] = handoff_report
            print(json.dumps(decision, ensure_ascii=False, indent=2))
            return 0 if decision["mayStop"] else 3
        if args.cmd == "resume":
            handoff_report["autonomy"] = policy
            if handoff_report.get("task") and handoff_report["status"] in ("matched", "review"):
                handoff_report["stopCheck"] = _stop_check(handoff_report, policy, [])
            print(json.dumps(handoff_report, ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "checkpoint":
            if policy["source"] == "invalid":
                parser.error(policy["error"])
            snap = checkpoint(root, args.task, args.track)
            goal = args.goal if args.goal is not None else handoff_report.get("goal")
            if goal is not None:
                try:
                    snap["goal"] = task_goal(goal)
                except ValueError as exc:
                    parser.error(str(exc))
            if policy["source"] in ("task", "checkpoint"):
                snap["taskAutonomy"] = policy["level"]
            print("checkpoint: " + json.dumps(snap))
            return 0
    if args.cmd in ("knowledge", "plan"):
        from workflow_knowledge import knowledge

        if args.query is not None and not args.query.strip():
            parser.error("empty query")
        scanned = _iter_files(root, max_files=SCAN_LIMIT + 1)
        files = [f.relative_to(root).as_posix() for f in scanned[:SCAN_LIMIT]]
        manifests = [
            {"source": f, "cwd": Path(f).parent.as_posix()}
            for f in files
            if Path(f).name in {"package.json", "pyproject.toml", "go.mod", "Cargo.toml", "pom.xml", "requirements.txt"}
        ]
        report = knowledge(root, manifests, args.path, (args.query or "").strip(), files)
        if len(scanned) > SCAN_LIMIT:
            report["issues"].append("modules.scan_limit")
        if args.cmd == "plan":
            from workflow_lessons import select
            from workflow_plan import parse_results, plan

            try:
                results = parse_results(sys.stdin.read(65537)) if args.results else {}
                report = plan(
                    report, args.touch, args.criterion, args.question, results, args.outcome,
                    explicit_paths=bool(args.path),
                )
                report["lessons"] = select(report["touches"])
                report["autonomy"] = policy
                if args.task:
                    report["handoff"] = {
                        "task": args.task,
                        "status": handoff_report["status"],
                        "goal": handoff_report.get("goal"),
                        "issues": handoff_report["issues"],
                        "changed": handoff_report["changed"],
                    }
            except (ValueError, RecursionError) as exc:
                parser.error(str(exc))
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "discover":
        res = apply_discover(root, force_summary=args.force_summary, dry_run=args.dry_run) if args.apply else discover(root)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "budget":
        print(json.dumps(budget_check(root), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "archive-tasks":
        print(json.dumps(archive_tasks(root, dry_run=args.dry_run), ensure_ascii=False, indent=2))
        return 0
    if args.hook_action == "check-command":
        cmd_s = args.command
        if args.stdin_claude:
            cmd_s = str((json.loads(sys.stdin.read() or "{}").get("tool_input") or {}).get("command", ""))
        verdict = _check_command(cmd_s, root)
        if not verdict["allowed"]:
            print(f"[BLOCKED] {verdict['reason']}", file=sys.stderr)
            return 2
        return 0
    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    print(json.dumps(manage_hooks(root, args.hook_action, targets, dry_run=args.dry_run), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
