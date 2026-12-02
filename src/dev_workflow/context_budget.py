"""Context budget governance, doc-rot link linter, and one-click task archiver (`dev-workflow budget`).

Prevents AI context bloat ("Context Rot") by auditing line/token budgets across
always-read files (`AGENTS.md`, `docs/TASKS.md`, `docs/PROJECT-SUMMARY.md`),
detecting expired `WORKING-CONTEXT.md` sessions and broken Markdown file links,
and archiving completed `- [x]` tasks into `docs/archive/TASKS-YYYY-MM.md`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any

from dev_workflow.errors import ErrorCode, WorkflowError
from dev_workflow.primitives import (
    atomic_write_bytes,
    is_linked,
    parse_header_field,
    resolve_safe_path,
    utc_now_iso,
)

DEFAULT_BUDGETS: dict[str, dict[str, int]] = {
    "AGENTS.md": {"max_lines": 280, "max_tokens": 4200},
    "docs/TASKS.md": {"max_lines": 160, "max_tokens": 2800},
    "docs/PROJECT-SUMMARY.md": {"max_lines": 220, "max_tokens": 3200},
    "docs/WORKING-CONTEXT.md": {"max_lines": 120, "max_tokens": 1800},
}

MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
COMPLETED_TASK_RE = re.compile(r"^\s*-\s*\[[xX]\]\s+(.+)$")


def estimate_tokens(text: str) -> int:
    """Estimate LLM token count conservatively across mixed Chinese/English Markdown."""
    cjk_chars = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other_chars = len(text) - cjk_chars
    return int(cjk_chars * 0.7 + other_chars / 3.8)


def _strip_fenced_code_blocks(markdown_text: str) -> str:
    """Remove fenced code blocks so example links inside code snippets are ignored."""
    out: list[str] = []
    in_fence = False
    fence_marker = ""
    for line in markdown_text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif stripped.startswith(fence_marker):
                in_fence = False
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def check_context_budget(
    repo: Path,
    *,
    max_completed_tasks: int = 20,
) -> dict[str, Any]:
    """Audit workflow Markdown files for token/line bloat, expired context, and dead links."""
    if is_linked(repo) or not repo.is_dir():
        raise WorkflowError(ErrorCode.UNSAFE_PATH, f"Invalid repository path: {repo}")
    root = repo.resolve()

    files_report: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    total_active_tokens = 0

    for rel_path, limits in DEFAULT_BUDGETS.items():
        full_path = root / rel_path
        if not full_path.is_file() or is_linked(full_path):
            continue
        text = full_path.read_text(encoding="utf-8", errors="replace")
        line_count = len(text.splitlines())
        est_tokens = estimate_tokens(text)
        total_active_tokens += est_tokens
        over_lines = line_count > limits["max_lines"]
        over_tokens = est_tokens > limits["max_tokens"]

        files_report.append(
            {
                "path": rel_path,
                "lines": line_count,
                "maxLines": limits["max_lines"],
                "estimatedTokens": est_tokens,
                "maxTokens": limits["max_tokens"],
                "overBudget": over_lines or over_tokens,
            }
        )
        if over_lines or over_tokens:
            issues.append(
                {
                    "code": "budget.file_overweight",
                    "severity": "warning",
                    "path": rel_path,
                    "message": (
                        f"{rel_path} 超出推荐上下文预算（当前 {line_count} 行 / ~{est_tokens} tokens；"
                        f"上限 {limits['max_lines']} 行 / ~{limits['max_tokens']} tokens）。"
                    ),
                }
            )

    # Check completed task accumulation in docs/TASKS.md
    tasks_path = root / "docs" / "TASKS.md"
    completed_count = 0
    if tasks_path.is_file() and not is_linked(tasks_path):
        tasks_text = tasks_path.read_text(encoding="utf-8", errors="replace")
        completed_count = sum(1 for ln in tasks_text.splitlines() if COMPLETED_TASK_RE.match(ln))
        if completed_count > max_completed_tasks:
            issues.append(
                {
                    "code": "budget.completed_tasks_pileup",
                    "severity": "warning",
                    "path": "docs/TASKS.md",
                    "message": (
                        f"docs/TASKS.md 堆积了 {completed_count} 条已完成任务（上限 {max_completed_tasks} 条）；"
                        "建议运行 `dev-workflow budget archive-tasks --repo .` 一键归档。"
                    ),
                }
            )

    # Check WORKING-CONTEXT.md expiration
    ctx_path = root / "docs" / "WORKING-CONTEXT.md"
    if ctx_path.is_file() and not is_linked(ctx_path):
        ctx_text = ctx_path.read_text(encoding="utf-8", errors="replace")
        status = parse_header_field(ctx_text, "status", {"active", "inactive"})
        expires = parse_header_field(ctx_text, "expires")
        if status == "active" and expires and expires not in ("YYYY-MM-DD", "none", "null"):
            try:
                exp_str = expires[:-1] + "+00:00" if expires.endswith("Z") else expires
                exp_dt = (
                    datetime.fromisoformat(exp_str)
                    if "T" in exp_str
                    else datetime.fromisoformat(exp_str + "T23:59:59+00:00")
                )
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if exp_dt < datetime.now(timezone.utc):
                    issues.append(
                        {
                            "code": "budget.working_context_expired",
                            "severity": "warning",
                            "path": "docs/WORKING-CONTEXT.md",
                            "message": f"WORKING-CONTEXT.md 仍为 active，但已超过过期时间（{expires}）。",
                        }
                    )
            except ValueError:
                pass

    # Check relative Markdown links across AGENTS.md and top-level docs/*.md
    installed_packs: set[str] = set()
    manifest_file = root / ".dev-workflow" / "manifest.json"
    if manifest_file.is_file() and not is_linked(manifest_file):
        try:
            import json as _json

            m_data = _json.loads(manifest_file.read_text(encoding="utf-8"))
            if isinstance(m_data.get("installedPacks"), list):
                installed_packs = set(m_data["installedPacks"])
        except Exception:
            pass

    optional_pack_prefixes = {
        "docs/architecture/": "architecture",
        "docs/design/": "design",
        "DESIGN.md": "design",
        "docs/development/ai/": "feature-catalog",
        "docs/FEATURE-MATRIX.md": "feature-catalog",
        "docs/development/": "delivery",
        "docs/plans/": "delivery",
        "docs/testing/": "delivery",
        "docs/working-context/": "delivery",
        "docs/工作日志/": "delivery",
        "docs/contracts/": "contracts",
        "docs/operations/": "operations",
        "docs/release/": "release",
    }

    scan_docs = [root / "AGENTS.md"]
    if (root / "docs").is_dir() and not is_linked(root / "docs"):
        scan_docs.extend(
            p for p in sorted((root / "docs").glob("*.md")) if p.is_file() and not is_linked(p)
        )

    for doc_file in scan_docs:
        if not doc_file.is_file() or is_linked(doc_file):
            continue
        rel_doc = doc_file.relative_to(root).as_posix()
        prose = _strip_fenced_code_blocks(doc_file.read_text(encoding="utf-8", errors="replace"))
        for raw_target in MD_LINK_RE.findall(prose):
            target = raw_target.strip().split()[0]
            if not target or target.startswith(("#", "http://", "https://", "mailto:", "file://", "conversation://")):
                continue
            clean_target = target.split("#", 1)[0]
            if not clean_target or any(tok in clean_target for tok in ("<", ">", "{", "}", "YYYY")):
                continue
            resolved_link = (doc_file.parent / clean_target).resolve()
            if not resolved_link.is_relative_to(root):
                continue
            rel_link = resolved_link.relative_to(root).as_posix()
            # Skip optional pack links when that pack isn't installed
            required_pack = next(
                (pk for pref, pk in optional_pack_prefixes.items() if rel_link.startswith(pref.rstrip("/"))),
                None,
            )
            if required_pack and required_pack not in installed_packs:
                continue
            if not resolved_link.exists():
                issues.append(
                    {
                        "code": "budget.broken_doc_link",
                        "severity": "warning",
                        "path": rel_doc,
                        "target": rel_link,
                        "message": f"{rel_doc} 引用了不存在的本地文档路径：{clean_target}",
                    }
                )

    result_status = "warning" if issues else "healthy"
    return {
        "schemaVersion": 1,
        "result": result_status,
        "totalActiveEstimatedTokens": total_active_tokens,
        "completedTasksInBoard": completed_count,
        "files": files_report,
        "issues": issues,
    }


def archive_completed_tasks(
    repo: Path,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Move completed `- [x]` items out of `docs/TASKS.md` into `docs/archive/TASKS-YYYY-MM.md`."""
    root = repo.resolve()
    tasks_path = resolve_safe_path(root, "docs/TASKS.md")
    if not tasks_path.is_file():
        raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "未找到 docs/TASKS.md，无法归档任务。")

    lines = tasks_path.read_text(encoding="utf-8").splitlines()
    kept_lines: list[str] = []
    archived_items: list[str] = []
    in_fence = False

    for line in lines:
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            kept_lines.append(line)
            continue
        if not in_fence and COMPLETED_TASK_RE.match(line):
            archived_items.append(line)
        else:
            kept_lines.append(line)

    month_tag = utc_now_iso()[:7]
    today_tag = utc_now_iso()[:10]
    archive_rel = f"docs/archive/TASKS-{month_tag}.md"
    archive_path = resolve_safe_path(root, archive_rel)

    if archived_items and not dry_run:
        existing_archive = (
            archive_path.read_text(encoding="utf-8")
            if archive_path.exists()
            else f"# 任务归档（{month_tag}）\n"
        )
        section = f"\n## 归档于 {today_tag}\n\n" + "\n".join(archived_items) + "\n"
        atomic_write_bytes(archive_path, (existing_archive.rstrip() + "\n" + section).encode("utf-8"))
        atomic_write_bytes(tasks_path, ("\n".join(kept_lines).rstrip() + "\n").encode("utf-8"))

    return {
        "dryRun": dry_run,
        "archivedCount": len(archived_items),
        "archivePath": archive_rel if archived_items else None,
        "remainingLines": len(kept_lines),
    }
