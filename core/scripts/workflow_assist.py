#!/usr/bin/env python3
"""Target-project conversational automation helper (`scripts/workflow_assist.py`).

Installed automatically with Core so AI agents in ANY target repository can
execute natural-language user requests without the user typing CLI commands:
- `discover`: 1-second static repo profiler & `PROJECT-SUMMARY.md` / `workflow.config.json` initializer
- `budget`: check AI context line/token budgets, expired `WORKING-CONTEXT.md`, and broken doc links
- `archive-tasks`: archive completed `- [x]` items from `docs/TASKS.md` into `docs/archive/`
- `hooks`: install/uninstall deterministic Git `pre-push` and Claude/Cursor/Copilot guardrails

Uses only the Python 3.10+ standard library and never writes `.pyc` bytecode.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

sys.dont_write_bytecode = True

from workflow_config import CAPABILITY_PACKS, CONFIG_NAME, safe_path, validate_config  # noqa: E402
from workflow_lock import linked  # noqa: E402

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

PLACEHOLDER_RE = re.compile(r"YYYY-MM-DD|待初始化|<!--\s*(?:填写|path|command|repo/path)")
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


def _iter_files(root: Path, *, max_depth: int = 3, max_files: int = 1500) -> list[Path]:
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
                if item.name not in SKIP_DIRS:
                    _walk(item, depth + 1)
            elif item.is_file():
                out.append(item)

    _walk(root, 0)
    return out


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
            deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
            add_lang("TypeScript" if ("typescript" in deps or (root / "tsconfig.json").is_file()) else "JavaScript")
            pm = (
                "pnpm"
                if (root / "pnpm-lock.yaml").is_file()
                else "bun"
                if (root / "bun.lockb").is_file()
                else "yarn"
                if (root / "yarn.lock").is_file()
                else "npm"
            )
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
        if len(parts) >= 2 and parts[-1] in ("package.json", "pyproject.toml", "go.mod", "Cargo.toml"):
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
    return {
        "schemaVersion": 1,
        "discoveredAt": _utc_now(),
        "projectName": root.name,
        "topology": "monorepo" if (is_workspace or len([m for m in modules if "/" in m]) >= 2) else "single-repo",
        "languages": languages or ["Unknown"],
        "modules": sorted(modules),
        "commands": commands,
        "detectedCapabilities": capabilities,
        "contracts": sorted(contracts)[:25],
        "documents": doc_map,
    }


def apply_discover(root: Path, *, force_summary: bool = False, dry_run: bool = False) -> dict[str, Any]:
    prof = discover(root)
    writes: list[str] = []
    cfg_path = safe_path(root, CONFIG_NAME)
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        if validate_config(cfg):
            raise ValueError("Existing workflow.config.json is invalid")
        new_cfg = {
            **cfg,
            "enabledCapabilities": list(dict.fromkeys([*cfg.get("enabledCapabilities", []), *prof["detectedCapabilities"]])),
            "commands": {**prof["commands"], **cfg.get("commands", {})},
            "documents": {**prof["documents"], **cfg.get("documents", {})},
        }
    else:
        new_cfg = {
            "schemaVersion": 1,
            "enabledCapabilities": prof["detectedCapabilities"],
            "commands": prof["commands"],
            "documents": prof["documents"],
            "extensions": {},
        }
    writes.append(CONFIG_NAME)
    if not dry_run:
        _atomic_write(cfg_path, (json.dumps(new_cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))

    summary_rel = "docs/PROJECT-SUMMARY.md"
    summary_path = safe_path(root, summary_rel)
    if not summary_path.exists() or force_summary or PLACEHOLDER_RE.search(summary_path.read_text(encoding="utf-8", errors="replace")):
        cmds_md = "\n".join(f"- **{k}**: `{v['command']}` (cwd: `{v.get('cwd', '.')}`)" for k, v in prof["commands"].items()) or "- Unknown"
        md = (
            f"# 项目画像摘要（Project Summary）\n\n"
            f"- **项目名称**: `{prof['projectName']}`\n"
            f"- **最近静态扫描日期**: {prof['discoveredAt'][:10]}\n"
            f"- **仓库拓扑**: `{prof['topology']}`\n"
            f"- **主要语言/技术栈**: {', '.join(prof['languages'])}\n"
            f"- **主要目录/模块**: {', '.join(f'`{m}`' for m in prof['modules']) or 'Unknown'}\n"
            f"- **识别到的技术能力**: {', '.join(f'`{c}`' for c in prof['detectedCapabilities']) or 'None'}\n\n"
            f"## 常用开发与验证命令\n\n{cmds_md}\n\n"
            "## 待人工确认边界（Unknowns）\n\n"
            "- 生产环境地址、凭据与发布审批窗口：Unknown\n"
        )
        writes.append(summary_rel)
        if not dry_run:
            _atomic_write(summary_path, md.encode("utf-8"))
    return {"dryRun": dry_run, "writes": writes, "profile": prof}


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
                    _atomic_write(mdc, f"---\ndescription: Follow AGENTS.md workflow rules\nalwaysApply: true\n---\n\n{CURSOR_OWNER_MARKER}\n\n{pointer_body}".encode("utf-8"))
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

    p_disc = sub.add_parser("discover")
    p_disc.add_argument("--repo", type=Path, default=Path.cwd())
    p_disc.add_argument("--apply", action="store_true")
    p_disc.add_argument("--force-summary", action="store_true")
    p_disc.add_argument("--dry-run", action="store_true")
    p_disc.add_argument("--json", action="store_true")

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
    root = args.repo.resolve()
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
