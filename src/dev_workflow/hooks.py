"""Multi-agent thin adapters and deterministic command guardrails (`dev-workflow hooks`).

Upgrades soft Markdown instructions in `AGENTS.md` into deterministic runtime
interception across:
- Native Git `pre-push` hook (blocks `codex/*` branches and force pushes)
- Claude Code (`.claude/settings.json` `PreToolUse` & `SessionStart` hooks + `CLAUDE.md` pointer)
- Cursor (`.cursor/rules/dev-workflow.mdc` thin rule pointer)
- GitHub Copilot (`.github/copilot-instructions.md` pointer block)
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import shlex
import stat
import subprocess
from typing import Any

from dev_workflow.errors import ErrorCode, WorkflowError
from dev_workflow.primitives import (
    atomic_write_bytes,
    dump_json_bytes,
    is_linked,
    load_json_object,
    resolve_safe_path,
)

SUPPORTED_HOOK_TARGETS = ("git", "claude", "cursor", "copilot")
POINTER_START = "<!-- dev-workflow:pointer:start -->"
POINTER_END = "<!-- dev-workflow:pointer:end -->"
GIT_HOOK_MARKER = "# managed-by: dev-workflow-pre-push-v1"
CURSOR_OWNER_MARKER = "<!-- managed-by: dev-workflow-cursor-v1 -->"
CLAUDE_HOOK_TAG = "# dev-workflow-managed-hook"


def evaluate_shell_command(command: str, *, repo: Path | None = None) -> dict[str, Any]:
    """Deterministically inspect a proposed shell command and block policy violations."""
    raw = command.strip()
    if not raw:
        return {"allowed": True, "reason": None}

    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()

    # Load local manifest gitPolicy if available (fail-closed to manual + user)
    policy: dict[str, Any] = {
        "pushMode": "manual",
        "pushActor": "user",
        "pullRequestMode": "manual",
        "pullRequestActor": "user",
        "mergeMode": "manual",
        "mergeActor": "user",
        "forcePushAllowed": False,
        "deleteAllowed": False,
    }
    if repo is not None:
        manifest_path = repo.resolve() / ".dev-workflow" / "manifest.json"
        if manifest_path.is_file() and not is_linked(manifest_path):
            try:
                manifest = load_json_object(manifest_path, label="manifest")
                gp = manifest.get("gitPolicy")
                if isinstance(gp, dict):
                    policy.update(gp)
            except WorkflowError:
                pass

    # Segment composite shell commands by `&&`, `||`, `;`, `|`
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in ("&&", "||", ";", "|"):
            segments.append([])
        else:
            segments[-1].append(tok)

    for seg in segments:
        if not seg:
            continue
        # Strip leading env var assignments (`FOO=bar git push ...`)
        idx = 0
        while idx < len(seg) and "=" in seg[idx] and not seg[idx].startswith("-"):
            idx += 1
        cmd = seg[idx:]
        if not cmd:
            continue
        exe = Path(cmd[0]).name

        # 1. Inspect `git` mutations
        if exe == "git":
            # Skip global git flags like `-C <dir>` or `-c k=v`
            sub_idx = 1
            while sub_idx < len(cmd) and cmd[sub_idx].startswith("-"):
                if cmd[sub_idx] in ("-C", "-c", "--git-dir", "--work-tree") and sub_idx + 1 < len(cmd):
                    sub_idx += 2
                else:
                    sub_idx += 1
            subcmd = cmd[sub_idx] if sub_idx < len(cmd) else ""
            sub_args = cmd[sub_idx + 1 :]

            if subcmd == "push":
                for arg in sub_args:
                    if arg in ("-f", "--force", "--force-with-lease", "--force-if-includes") or arg.startswith("--force"):
                        return {
                            "allowed": False,
                            "code": "guard.force_push_denied",
                            "reason": "禁止强制推送（forcePushAllowed=false）。请使用普通快进推送。",
                        }
                    if arg in ("-d", "--delete") or (arg.startswith(":") and len(arg) > 1):
                        return {
                            "allowed": False,
                            "code": "guard.remote_delete_denied",
                            "reason": "禁止删除远端分支或标签（deleteAllowed=false）。",
                        }
                    if "codex/" in arg:
                        return {
                            "allowed": False,
                            "code": "guard.codex_branch_denied",
                            "reason": "codex/* 临时分支严禁推送到远端；请切换到 feat/*、fix/*、docs/*、chore/* 分支。",
                        }
                # Also check current branch if `git push` has no explicit branch ref
                if repo is not None:
                    try:
                        cur_branch = subprocess.run(
                            ["git", "-C", str(repo), "symbolic-ref", "--quiet", "--short", "HEAD"],
                            capture_output=True,
                            text=True,
                            timeout=5,
                        ).stdout.strip()
                        if cur_branch.startswith("codex/"):
                            return {
                                "allowed": False,
                                "code": "guard.codex_branch_denied",
                                "reason": f"当前分支 `{cur_branch}` 为临时分支，禁止推送远端。",
                            }
                    except (OSError, subprocess.SubprocessError):
                        pass
                if policy.get("pushActor") == "user":
                    return {
                        "allowed": False,
                        "code": "guard.push_actor_user",
                        "reason": "当前项目策略规定 pushActor=user（仅限用户本人执行 git push）。AI 请准备命令与验证证据交由用户执行。",
                    }

        # 2. Inspect `gh` / `glab` PR creation & remote merge
        if exe in ("gh", "glab"):
            joined_sub = " ".join(cmd[1:3])
            if joined_sub in ("pr create", "mr create") and policy.get("pullRequestActor") == "user":
                return {
                    "allowed": False,
                    "code": "guard.pr_actor_user",
                    "reason": "当前项目策略规定 pullRequestActor=user（仅限用户创建 PR/MR）。AI 请提供标题、摘要与命令交由用户执行。",
                }
            if joined_sub in ("pr merge", "mr merge") and policy.get("mergeActor") == "user":
                return {
                    "allowed": False,
                    "code": "guard.merge_actor_user",
                    "reason": "当前项目策略规定 mergeActor=user（仅限用户合并远端 PR/MR）。",
                }

        # 3. Catastrophic rm guard
        if exe == "rm" and any(a in ("-rf", "-fr") for a in cmd[1:]):
            if any(a in ("/", "/*", "~", "$HOME") for a in cmd[1:]):
                return {
                    "allowed": False,
                    "code": "guard.catastrophic_rm",
                    "reason": "拦截到高危根目录/主目录批量删除命令。",
                }

    return {"allowed": True, "reason": None}


def verify_pre_push_lines(stdin_lines: list[str], *, repo: Path) -> tuple[bool, str | None]:
    """Validate Git `pre-push` hook stdin lines (`<local_ref> <local_sha> <remote_ref> <remote_sha>`)."""
    ZeroSha = "0" * 40
    for line in stdin_lines:
        parts = line.strip().split()
        if len(parts) != 4:
            continue
        local_ref, local_sha, remote_ref, _ = parts
        if local_ref.startswith("refs/heads/codex/") or remote_ref.startswith("refs/heads/codex/"):
            return False, f"dev-workflow pre-push 拦截：禁止推送临时分支 ({local_ref} -> {remote_ref})。"
        if local_sha == ZeroSha or local_ref == "(delete)":
            return False, f"dev-workflow pre-push 拦截：默认禁止删除远端引用 ({remote_ref})。"
    return True, None


def _upsert_pointer_block(existing_text: str, body: str) -> str:
    block = f"{POINTER_START}\n{body.rstrip()}\n{POINTER_END}\n"
    if POINTER_START in existing_text and POINTER_END in existing_text:
        pattern = re.compile(
            re.escape(POINTER_START) + r".*?" + re.escape(POINTER_END) + r"\n?",
            re.S,
        )
        return pattern.sub(block, existing_text, count=1)
    if not existing_text.strip():
        return block
    return existing_text.rstrip() + "\n\n" + block


def _remove_pointer_block(existing_text: str) -> str:
    if POINTER_START not in existing_text or POINTER_END not in existing_text:
        return existing_text
    pattern = re.compile(
        r"\n*" + re.escape(POINTER_START) + r".*?" + re.escape(POINTER_END) + r"\n?",
        re.S,
    )
    cleaned = pattern.sub("\n", existing_text, count=1).strip()
    return (cleaned + "\n") if cleaned else ""


def install_hooks(
    repo: Path,
    *,
    targets: list[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Install thin multi-agent pointers and deterministic runtime hooks."""
    root = repo.resolve()
    selected = list(targets or SUPPORTED_HOOK_TARGETS)
    for t in selected:
        if t not in SUPPORTED_HOOK_TARGETS:
            raise WorkflowError(
                ErrorCode.INVALID_ARGUMENTS,
                f"Unsupported hook target {t!r}; choose from {', '.join(SUPPORTED_HOOK_TARGETS)}",
            )

    pointer_markdown = (
        "## dev-workflow 协作协议入口\n\n"
        "本仓库遵循项目根目录 `AGENTS.md` 与 `docs/README.md` 定义的 AI 协作协议、任务推进闭环及 Git 交付权限门禁。\n"
        "请优先读取根 `AGENTS.md`（切勿在此文件复制整套规则），涉及远端操作前先检查 `.dev-workflow/manifest.json`。"
    )

    actions: list[str] = []

    if "git" in selected:
        code_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--git-path", "hooks/pre-push"],
            capture_output=True,
            text=True,
        )
        if code_proc.returncode == 0 and code_proc.stdout.strip():
            raw_hook = Path(code_proc.stdout.strip())
            hook_path = raw_hook if raw_hook.is_absolute() else (root / raw_hook).resolve()
            if hook_path.exists() and GIT_HOOK_MARKER not in hook_path.read_text(encoding="utf-8", errors="ignore"):
                actions.append(f"[skip] {hook_path}（已存在用户自定义 pre-push hook，不覆盖）")
            else:
                hook_script = (
                    "#!/usr/bin/env bash\n"
                    f"{GIT_HOOK_MARKER}\n"
                    "set -euo pipefail\n"
                    "while IFS= read -r line; do\n"
                    '  [[ -n "$line" ]] || continue\n'
                    "  set -- $line\n"
                    '  local_ref="${1:-}"; local_sha="${2:-}"; remote_ref="${3:-}"\n'
                    '  if [[ "$local_ref" == refs/heads/codex/* || "$remote_ref" == refs/heads/codex/* ]]; then\n'
                    '    echo "dev-workflow pre-push 拦截：禁止将 codex/* 临时分支推送到远端。" >&2\n'
                    "    exit 1\n"
                    "  fi\n"
                    '  if [[ "$local_ref" == "(delete)" || "$local_sha" =~ ^0+$ ]]; then\n'
                    '    echo "dev-workflow pre-push 拦截：默认禁止删除远端分支或标签（deleteAllowed=false）。" >&2\n'
                    "    exit 1\n"
                    "  fi\n"
                    "done\n"
                )
                actions.append(f"[install] {hook_path}")
                if not dry_run:
                    hook_path.parent.mkdir(parents=True, exist_ok=True)
                    atomic_write_bytes(hook_path, hook_script.encode("utf-8"), mode=0o755)
                    if hasattr(stat, "S_IXUSR"):
                        hook_path.chmod(0o755)
        else:
            actions.append("[skip] git pre-push（目标不在 Git 仓库中）")

    if "claude" in selected:
        # 1. Thin pointer in CLAUDE.md
        claude_md = resolve_safe_path(root, "CLAUDE.md")
        existing_claude = claude_md.read_text(encoding="utf-8") if claude_md.exists() else ""
        updated_claude = _upsert_pointer_block(existing_claude, pointer_markdown)
        actions.append("[install] CLAUDE.md")
        if not dry_run and updated_claude != existing_claude:
            atomic_write_bytes(claude_md, updated_claude.encode("utf-8"))

        # 2. Non-destructive merge into .claude/settings.json
        settings_path = resolve_safe_path(root, ".claude/settings.json")
        settings: dict[str, Any] = load_json_object(settings_path, label=".claude/settings.json") if settings_path.exists() else {}
        hooks_cfg = settings.setdefault("hooks", {})
        if not isinstance(hooks_cfg, dict):
            raise WorkflowError(ErrorCode.INSTALL_CONFLICT, ".claude/settings.json `hooks` must be an object")

        session_cmd = f"python3 -B scripts/workflow_check.py --repo . {CLAUDE_HOOK_TAG}"
        pre_tool_cmd = (
            "python3 -B -c 'import json,sys,shlex; d=json.load(sys.stdin); "
            'cmd=(d.get("tool_input") or {}).get("command",""); '
            'bad=("--force" in cmd or " -f " in f" {cmd} " or "codex/" in cmd and "git push" in cmd); '
            'sys.stderr.write("dev-workflow PreToolUse 拦截：检测到未授权的强推或 codex/* 远端推送\\n") if bad else None; '
            f"raise SystemExit(2 if bad else 0)' {CLAUDE_HOOK_TAG}"
        )

        session_list = hooks_cfg.setdefault("SessionStart", [])
        if isinstance(session_list, list) and not any(CLAUDE_HOOK_TAG in json.dumps(x) for x in session_list):
            session_list.append({"hooks": [{"type": "command", "command": session_cmd}]})

        pre_list = hooks_cfg.setdefault("PreToolUse", [])
        if isinstance(pre_list, list) and not any(CLAUDE_HOOK_TAG in json.dumps(x) for x in pre_list):
            pre_list.append({"matcher": "Bash", "hooks": [{"type": "command", "command": pre_tool_cmd}]})

        actions.append("[install] .claude/settings.json")
        if not dry_run:
            atomic_write_bytes(settings_path, dump_json_bytes(settings))

    if "cursor" in selected:
        mdc_path = resolve_safe_path(root, ".cursor/rules/dev-workflow.mdc")
        if mdc_path.exists() and CURSOR_OWNER_MARKER not in mdc_path.read_text(encoding="utf-8", errors="ignore"):
            actions.append("[skip] .cursor/rules/dev-workflow.mdc（已存在用户自定义文件）")
        else:
            mdc_content = (
                "---\n"
                "description: Follow repository AGENTS.md workflow governance and delivery guardrails\n"
                "alwaysApply: true\n"
                "---\n\n"
                f"{CURSOR_OWNER_MARKER}\n\n"
                f"{pointer_markdown}\n"
            )
            actions.append("[install] .cursor/rules/dev-workflow.mdc")
            if not dry_run:
                atomic_write_bytes(mdc_path, mdc_content.encode("utf-8"))

    if "copilot" in selected:
        cp_path = resolve_safe_path(root, ".github/copilot-instructions.md")
        existing_cp = cp_path.read_text(encoding="utf-8") if cp_path.exists() else ""
        updated_cp = _upsert_pointer_block(existing_cp, pointer_markdown)
        actions.append("[install] .github/copilot-instructions.md")
        if not dry_run and updated_cp != existing_cp:
            atomic_write_bytes(cp_path, updated_cp.encode("utf-8"))

    return {"dryRun": dry_run, "targets": selected, "actions": actions}


def uninstall_hooks(
    repo: Path,
    *,
    targets: list[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Safely remove dev-workflow managed hooks and thin pointers while preserving user customizations."""
    root = repo.resolve()
    selected = list(targets or SUPPORTED_HOOK_TARGETS)
    actions: list[str] = []

    if "git" in selected:
        code_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--git-path", "hooks/pre-push"],
            capture_output=True,
            text=True,
        )
        if code_proc.returncode == 0 and code_proc.stdout.strip():
            raw_hook = Path(code_proc.stdout.strip())
            hook_path = raw_hook if raw_hook.is_absolute() else (root / raw_hook).resolve()
            if hook_path.is_file() and GIT_HOOK_MARKER in hook_path.read_text(encoding="utf-8", errors="ignore"):
                actions.append(f"[remove] {hook_path}")
                if not dry_run:
                    hook_path.unlink(missing_ok=True)

    if "claude" in selected:
        claude_md = resolve_safe_path(root, "CLAUDE.md")
        if claude_md.is_file():
            cleaned = _remove_pointer_block(claude_md.read_text(encoding="utf-8"))
            actions.append("[clean] CLAUDE.md")
            if not dry_run:
                if cleaned:
                    atomic_write_bytes(claude_md, cleaned.encode("utf-8"))
                else:
                    claude_md.unlink(missing_ok=True)

        settings_path = resolve_safe_path(root, ".claude/settings.json")
        if settings_path.is_file():
            settings = load_json_object(settings_path, label=".claude/settings.json")
            hooks_cfg = settings.get("hooks")
            if isinstance(hooks_cfg, dict):
                for key in ("SessionStart", "PreToolUse"):
                    if isinstance(hooks_cfg.get(key), list):
                        hooks_cfg[key] = [x for x in hooks_cfg[key] if CLAUDE_HOOK_TAG not in json.dumps(x)]
                        if not hooks_cfg[key]:
                            hooks_cfg.pop(key, None)
                if not hooks_cfg:
                    settings.pop("hooks", None)
            actions.append("[clean] .claude/settings.json")
            if not dry_run:
                if settings:
                    atomic_write_bytes(settings_path, dump_json_bytes(settings))
                else:
                    settings_path.unlink(missing_ok=True)

    if "cursor" in selected:
        mdc_path = resolve_safe_path(root, ".cursor/rules/dev-workflow.mdc")
        if mdc_path.is_file() and CURSOR_OWNER_MARKER in mdc_path.read_text(encoding="utf-8", errors="ignore"):
            actions.append("[remove] .cursor/rules/dev-workflow.mdc")
            if not dry_run:
                mdc_path.unlink(missing_ok=True)

    if "copilot" in selected:
        cp_path = resolve_safe_path(root, ".github/copilot-instructions.md")
        if cp_path.is_file():
            cleaned_cp = _remove_pointer_block(cp_path.read_text(encoding="utf-8"))
            actions.append("[clean] .github/copilot-instructions.md")
            if not dry_run:
                if cleaned_cp:
                    atomic_write_bytes(cp_path, cleaned_cp.encode("utf-8"))
                else:
                    cp_path.unlink(missing_ok=True)

    return {"dryRun": dry_run, "targets": selected, "actions": actions}
