"""Zero-config static repository auto-profiler (`dev-workflow discover`).

Scans a target repository in <1 second without executing untrusted code or touching
the network, automatically identifying languages, monorepo modules, build/test/lint
commands, contracts, and technical capabilities to pre-fill `workflow.config.json`
and `docs/PROJECT-SUMMARY.md`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

from dev_workflow.config import CAPABILITY_PACKS, CONFIG_NAME, resolve_configuration, validate_config
from dev_workflow.errors import ErrorCode, WorkflowError
from dev_workflow.primitives import (
    atomic_write_bytes,
    dump_json_bytes,
    is_linked,
    load_json_object,
    resolve_safe_path,
    utc_now_iso,
)
from dev_workflow.primitives import (
    sha256_file as fingerprint,
)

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



def _iter_repo_files(root: Path, *, max_depth: int = 3, max_files: int = 1500) -> list[Path]:
    """Bounded, symlink-safe directory walk for fast static discovery."""
    results: list[Path] = []

    def _walk(current: Path, depth: int) -> None:
        if len(results) >= max_files or depth > max_depth:
            return
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for entry in entries:
            if len(results) >= max_files:
                return
            if is_linked(entry):
                continue
            if entry.is_dir():
                if entry.name in SKIP_DIRS or entry.name.startswith(".codex"):
                    continue
                _walk(entry, depth + 1)
            elif entry.is_file():
                results.append(entry)

    _walk(root, 0)
    return results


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


def _parse_makefile_targets(makefile: Path) -> set[str]:
    targets: set[str] = set()
    try:
        text = makefile.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return targets
    for line in text.splitlines():
        match = re.match(r"^([a-zA-Z0-9_-]+)\s*:(?!=)", line)
        if match:
            name = match.group(1)
            if name != ".PHONY":
                targets.add(name)
    return targets


def discover_project(repo: Path) -> dict[str, Any]:
    """Perform pure static inspection of `repo` and return a structured project profile."""
    if is_linked(repo) or not repo.is_dir():
        raise WorkflowError(ErrorCode.UNSAFE_PATH, f"Repository root is missing or linked: {repo}")
    root = repo.resolve()
    files = _iter_repo_files(root)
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

    # 1. Python detection
    pyproject_path = root / "pyproject.toml"
    if pyproject_path.is_file() and not is_linked(pyproject_path):
        add_lang("Python")
        try:
            py_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8")) if tomllib else {}
        except Exception:
            py_data = {}
        tool_cfg = py_data.get("tool", {}) if isinstance(py_data, dict) else {}
        raw_pyproject = pyproject_path.read_text(encoding="utf-8", errors="ignore")
        has_pytest = "pytest" in tool_cfg or "[tool.pytest" in raw_pyproject
        has_ruff = "ruff" in tool_cfg or "[tool.ruff" in raw_pyproject
        has_mypy = "mypy" in tool_cfg or "[tool.mypy" in raw_pyproject
        if has_pytest or (root / "tests").is_dir():
            set_cmd("test", "pytest" if has_pytest else "python3 -m unittest discover -s tests")
        if has_ruff:
            set_cmd("lint", "ruff check .")
        if has_mypy:
            set_cmd("typecheck", "mypy src" if (root / "src").is_dir() else "mypy .")
    elif any(name in rel_set for name in ("requirements.txt", "setup.py", "setup.cfg")):
        add_lang("Python")
        if (root / "tests").is_dir():
            set_cmd("test", "python3 -m unittest discover -s tests")

    # 2. Node / TypeScript detection
    pkg_json_path = root / "package.json"
    is_workspace = (root / "pnpm-workspace.yaml").is_file()
    if pkg_json_path.is_file() and not is_linked(pkg_json_path):
        try:
            pkg = json.loads(pkg_json_path.read_text(encoding="utf-8"))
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
            run_prefix = f"{pm} run" if pm == "npm" else pm
            scripts = pkg.get("scripts")
            if isinstance(scripts, dict):
                for script_key, canonical_name in (
                    ("test", "test"),
                    ("lint", "lint"),
                    ("typecheck", "typecheck"),
                    ("check-types", "typecheck"),
                    ("build", "build"),
                    ("dev", "dev"),
                    ("start", "start"),
                ):
                    if script_key in scripts and isinstance(scripts[script_key], str):
                        cmd_str = f"{pm} test" if (pm == "npm" and script_key == "test") else f"{run_prefix} {script_key}"
                        set_cmd(canonical_name, cmd_str)

    # 3. Go / Rust / JVM detection
    if "go.mod" in rel_set or "go.work" in rel_set:
        add_lang("Go")
        if "go.work" in rel_set:
            is_workspace = True
        set_cmd("test", "go test ./...")
        set_cmd("build", "go build ./...")

    if "Cargo.toml" in rel_set:
        add_lang("Rust")
        try:
            cargo_txt = (root / "Cargo.toml").read_text(encoding="utf-8", errors="ignore")
            cargo_data = tomllib.loads(cargo_txt) if tomllib else {}
            if (isinstance(cargo_data, dict) and "workspace" in cargo_data) or "[workspace]" in cargo_txt:
                is_workspace = True
        except Exception:
            pass
        set_cmd("test", "cargo test")
        set_cmd("lint", "cargo clippy --all-targets")
        set_cmd("build", "cargo build")

    if any(n in rel_set for n in ("pom.xml", "build.gradle", "build.gradle.kts")):
        add_lang("Java/Kotlin")
        if "pom.xml" in rel_set:
            set_cmd("test", "mvn test")
            set_cmd("build", "mvn package -DskipTests")
        else:
            gradle_cmd = "./gradlew" if (root / "gradlew").is_file() else "gradle"
            set_cmd("test", f"{gradle_cmd} test")
            set_cmd("build", f"{gradle_cmd} assemble")

    # 4. Makefile fallback commands
    makefile = root / "Makefile"
    if makefile.is_file() and not is_linked(makefile):
        mk_targets = _parse_makefile_targets(makefile)
        for target_name in ("test", "lint", "build", "check"):
            if target_name in mk_targets:
                set_cmd(target_name, f"make {target_name}")

    # 5. Submodules / monorepo directory topology
    subproject_manifests = ("package.json", "pyproject.toml", "go.mod", "Cargo.toml", "pom.xml", "requirements.txt")
    for rel in rel_files:
        parts = rel.split("/")
        if len(parts) >= 2 and parts[-1] in subproject_manifests:
            mod_dir = "/".join(parts[:-1])
            if mod_dir not in modules:
                modules.append(mod_dir)
    for top_dir in ("src", "core", "packs", "backend", "frontend", "api", "web", "apps", "packages", "services", "scripts", "tests"):
        p = root / top_dir
        if p.is_dir() and not is_linked(p) and top_dir not in modules:
            modules.append(top_dir)

    module_profiles = _module_profiles(root, rel_files)
    topology = "monorepo" if (is_workspace or len({item["cwd"] for item in module_profiles}) >= 2) else "single-repo"

    # 6. CI/CD, Containers, Deployment, and API Contract Capabilities
    for rel in rel_files:
        lower = rel.lower()
        base = lower.rsplit("/", 1)[-1]
        if lower.startswith(".github/workflows/") and lower.endswith((".yml", ".yaml")):
            add_cap("cicd:github-actions")
        elif base == ".gitlab-ci.yml":
            add_cap("cicd:gitlab-ci")
        elif base == "jenkinsfile":
            add_cap("cicd:jenkins")

        if base in ("dockerfile", "containerfile") or base.startswith("dockerfile."):
            add_cap("containers:oci-docker")
        if base in ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml") or (
            "compose" in base and base.endswith((".yml", ".yaml"))
        ):
            add_cap("containers:compose")
            add_cap("deployment:compose")
        if base == "chart.yaml" or lower.startswith(("k8s/", "kubernetes/", "helm/", "charts/")):
            add_cap("deployment:kubernetes-helm")

        if base in ("openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.json"):
            add_cap("api:rest-openapi")
            contracts.append(rel)
        elif lower.endswith((".graphql", ".gql")):
            add_cap("api:graphql")
            contracts.append(rel)
        elif lower.endswith(".proto"):
            add_cap("api:grpc")
            contracts.append(rel)
        elif lower.endswith(".schema.json"):
            contracts.append(rel)

    # 7. Existing authoritative documents mapping
    doc_candidates = {
        "readme": "README.md",
        "agents": "AGENTS.md",
        "design": "DESIGN.md",
        "tasks": "docs/TASKS.md",
        "summary": "docs/PROJECT-SUMMARY.md",
        "adoption": "docs/WORKFLOW-ADOPTION.md",
        "architecture": "docs/architecture/SYSTEM.md",
    }
    documents = {
        key: rel_path
        for key, rel_path in doc_candidates.items()
        if (root / rel_path).is_file() and not is_linked(root / rel_path)
    }

    recommended_packs: list[str] = ["delivery"]
    for cap in capabilities:
        pack = CAPABILITY_PACKS[cap]
        if pack not in recommended_packs:
            recommended_packs.append(pack)
    if topology == "monorepo" and "architecture" not in recommended_packs:
        recommended_packs.append("architecture")
    if contracts and "contracts" not in recommended_packs:
        recommended_packs.append("contracts")

    for item in module_profiles:
        for language in item["languages"]:
            add_lang(language)

    return {
        "moduleProfiles": module_profiles,
        "moduleCommands": _module_commands(module_profiles, rel_set),
        "schemaVersion": 1,
        "discoveredAt": utc_now_iso(),
        "projectName": root.name,
        "repository": str(root),
        "topology": topology,
        "languages": languages or ["Unknown"],
        "modules": sorted(modules),
        "commands": commands,
        "detectedCapabilities": capabilities,
        "contracts": sorted(contracts)[:25],
        "documents": documents,
        "recommendedPacks": sorted(recommended_packs),
    }


def render_project_summary_markdown(profile: dict[str, Any]) -> str:
    """Render a clean, factual `docs/PROJECT-SUMMARY.md` from discovered facts."""
    today = profile["discoveredAt"][:10]
    langs = ", ".join(profile["languages"])
    mods = ", ".join(f"`{m}`" for m in profile["modules"]) if profile["modules"] else "Unknown"
    caps = ", ".join(f"`{c}`" for c in profile["detectedCapabilities"]) if profile["detectedCapabilities"] else "None detected"
    contracts = ", ".join(f"`{c}`" for c in profile["contracts"]) if profile["contracts"] else "None detected"

    cmd_lines = [
        f"- **{name}**: `{spec['command']}` (cwd: `{spec.get('cwd', '.')}`)"
        if name not in profile.get("overriddenCommands", ())
        else f"- **{name}**：见 `workflow.config.json` 中的项目配置"
        for name, spec in profile["commands"].items()
    ]
    if not cmd_lines:
        cmd_lines = ["- Unknown（尚未检测到标准测试或构建入口，请按项目事实补充）"]

    doc_lines = [f"- **{k}**: `{v}`" for k, v in profile["documents"].items()]
    if not doc_lines:
        doc_lines = ["- `README.md`（若存在）"]

    return (
        "# 项目画像摘要（Project Summary）\n\n"
        f"- **项目名称**: `{profile['projectName']}`\n"
        f"- **最近静态扫描日期**: {today}\n"
        f"- **仓库拓扑**: `{profile['topology']}`\n"
        f"- **主要语言/技术栈**: {langs}\n"
        f"- **主要目录/模块**: {mods}\n"
        f"- **识别到的技术能力**: {caps}\n\n"
        "## 常用开发与验证命令\n\n"
        + "\n".join(cmd_lines)
        + _module_summary(profile)
        + "\n\n## 契约与 Schema 入口\n\n"
        f"- {contracts}\n\n"
        "## 既有关键文档映射\n\n"
        + "\n".join(doc_lines)
        + "\n\n## 待人工确认边界（Unknowns）\n\n"
        "- 生产环境地址、凭据与发布审批窗口：Unknown（需人工确认，禁止猜测）\n"
        "- 数据迁移与回滚特殊约束：Unknown\n"
    )


def apply_discovery(
    repo: Path,
    *,
    force_summary: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Generate/merge `workflow.config.json` and initialize `docs/PROJECT-SUMMARY.md` safely."""
    root = repo.resolve()
    profile = discover_project(root)
    commands = {**profile["moduleCommands"], **profile["commands"]}
    writes: list[str] = []
    skipped: list[str] = []

    # 1. Build or merge `workflow.config.json`
    cfg_path = resolve_safe_path(root, CONFIG_NAME)
    if cfg_path.exists():
        cfg_obj = load_json_object(cfg_path, label=CONFIG_NAME)
        errs = validate_config(cfg_obj)
        if errs:
            raise WorkflowError(ErrorCode.INVALID_CONFIG, "; ".join(errs))
        merged_cmds = {**commands, **cfg_obj.get("commands", {})}
        merged_docs = {**profile["documents"], **cfg_obj.get("documents", {})}
        new_cfg = {
            **cfg_obj,
            "commands": merged_cmds,
            "documents": merged_docs,
        }
    else:
        new_cfg = {
            "schemaVersion": 1,
            "enabledCapabilities": [],
            "commands": commands,
            "documents": dict(profile["documents"]),
            "extensions": {},
        }

    # The same apply pass also provisions this document on a fresh repository.
    new_cfg["documents"].setdefault("summary", "docs/PROJECT-SUMMARY.md")
    if not cfg_path.exists() or load_json_object(cfg_path, label=CONFIG_NAME) != new_cfg:
        writes.append(CONFIG_NAME)
        if not dry_run:
            atomic_write_bytes(cfg_path, dump_json_bytes(new_cfg))
    else:
        skipped.append(CONFIG_NAME)

    # 2. Populate `docs/PROJECT-SUMMARY.md` only for a missing or unchanged managed template
    summary_rel = "docs/PROJECT-SUMMARY.md"
    summary_path = resolve_safe_path(root, summary_rel)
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
        writes.append(summary_rel)
        if not dry_run:
            overrides = {k for k, spec in commands.items() if new_cfg["commands"][k] != spec}
            summary = render_project_summary_markdown({**profile, "commands": commands, "overriddenCommands": overrides})
            atomic_write_bytes(summary_path, summary.encode("utf-8"))
    else:
        skipped.append(summary_rel)

    return {
        "dryRun": dry_run,
        "writes": writes,
        "skipped": skipped,
        "profile": profile,
    }
