"""Read-only handoff evidence for the installed workflow_assist entry point."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from workflow_check import git
from workflow_config import resolve_configuration, safe_path
from workflow_lock import linked

LIMIT = 32
MAX_BYTES = 1024 * 1024
TASK_ID = re.compile(r"[\w][\w.-]{0,79}")
PRIVATE = re.compile(r"secret|credential|password|token|private|id_rsa|\.env|\.pem|\.key", re.I)
SOURCE = re.compile(
    r"\.(py|go|rs|java|kt|swift|[cm]?[jt]sx?|vue|svelte|c|cpp|h|cs|rb|php|css|html|sql|"
    r"proto|graphql|gql|json|toml|ya?ml|lock|mod|sum)$",
    re.I,
)


def read(root: Path, name: str, limit: int) -> bytes:
    if any(p.startswith(".") for p in name.split("/")) or PRIVATE.search(name) or ":" in name:
        raise ValueError("restricted path")
    path = safe_path(root, name)
    if not path.is_file() or path.stat().st_nlink != 1 or path.stat().st_size > limit:
        raise ValueError("not a bounded regular file")
    if any(linked(p) for p in (path, *path.parents) if p.is_relative_to(root)):
        raise ValueError("linked path")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file grew")
    return data


def digest(root: Path, name: str) -> str:
    if not SOURCE.search(name):
        raise ValueError("unsupported file type")
    return hashlib.sha256(read(root, name, MAX_BYTES)).hexdigest()


def revision(root: Path) -> dict:
    return {
        "head": git(root, "rev-parse", "--verify", "HEAD"),
        "branch": git(root, "symbolic-ref", "--quiet", "--short", "HEAD"),
    }


def checkpoint(root: Path, task: str, paths: list[str]) -> dict:
    if not TASK_ID.fullmatch(task):
        raise ValueError("invalid task ID")
    files = {}
    incomplete = len(paths) > LIMIT
    for name in paths[:LIMIT]:
        try:
            files[name] = digest(root, name)
        except (ValueError, OSError):
            incomplete = True
    return {"task": task, **revision(root), "files": files, "incomplete": incomplete or not files}


def tasks(board: str) -> dict[str, str]:
    """Recognize the shipped active table only. Custom formats require human/AI interpretation."""
    rows = {}
    active = False
    for line in re.sub(r"<!--.*?-->", "", board, flags=re.S).splitlines():
        if line.startswith("## "):
            active = line.startswith(("## 进行中", "## In Progress"))
        if not active or not line.startswith("|"):
            continue
        fields = [s.strip() for s in line.strip().removeprefix("|").removesuffix("|").split("|")]
        key = fields[0].strip("`")
        if not key or key == "ID" or key.startswith("---"):
            continue
        if len(fields) < 4 or not TASK_ID.fullmatch(key) or key in rows:
            raise ValueError("unrecognized task row")
        link = re.fullmatch(r"\[.*?\]\(([^)]+)\)", fields[3])
        rows[key] = (link[1] if link else fields[3]).strip("`")
    return rows


def context_path(board: str, link: str) -> str:
    if link in ("", "-", "docs/WORKING-CONTEXT.md"):
        return "docs/WORKING-CONTEXT.md"
    if link.startswith("docs/working-context/"):
        return link
    return (Path(board).parent / link).as_posix()


def header(text: str) -> dict[str, str]:
    match = re.match(r"---\n(.*?)\n---(?:\n|$)", text, re.S)
    if not match:
        raise ValueError("missing header")
    info = {}
    for line in match[1].splitlines():
        key, sep, value = line.partition(":")
        if sep:
            if key.strip() in info:
                raise ValueError("duplicate field")
            info[key.strip()] = value.strip()
    return info


def compare(root: Path, snap: dict, report: dict) -> None:
    files = snap.get("files")
    if snap.get("task") != report["task"] or not isinstance(files, dict) or len(files) > LIMIT:
        raise ValueError("invalid checkpoint")
    if not files or snap.get("incomplete") is not False:
        report["issues"].append("checkpoint.incomplete")
    for key in ("head", "branch"):
        if snap.get(key) != report["git"][key]:
            report["issues"].append("git." + key + "_changed")
    for name, old in files.items():
        try:
            current = digest(root, name)
        except (ValueError, OSError):
            current = None
        if not current or current != old:
            report["changed"].append(name)


def resume(root: Path, task: str | None) -> dict:
    report: dict = {"status": "unknown", "issues": [], "changed": [], "git": revision(root)}
    issues = report["issues"]
    if not report["git"]["head"]:
        issues.append("git.unverified")
    config = resolve_configuration(root)
    issues.extend(item["code"] for item in config["warnings"])
    if config["errors"]:
        issues.extend(item["code"] for item in config["errors"])
        if config["source"] != "unadopted":
            return report
    docs = config["config"].get("documents", {}) if config["source"] == "project" else {}
    board = report["board"] = docs.get("tasks", "docs/TASKS.md")
    try:
        if not board.endswith(".md"):
            raise ValueError("expected markdown")
        rows = tasks(read(root, board, 262144).decode("utf-8-sig"))
        report["candidates"] = list(rows)
        if not task and len(rows) > 1:
            report["status"] = "ambiguous"
            return report
        task = task or next(iter(rows), "")
        if task not in rows:
            issues.append("task.unverified")
            return report
        report["task"] = task
        name = report["context"] = context_path(board, rows[task])
        if not name.endswith(".md"):
            raise ValueError("expected markdown")
        text = read(root, name, 131072).decode("utf-8-sig").replace("\r\n", "\n")
        info = header(text)
        if info.get("status") != "active" or info.get("task_id") != task:
            issues.append("context.mismatch")
            return report
        expiry = info.get("expires", "")
        if len(expiry) == 10:
            expiry += "T23:59:59+00:00"
        end = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        if not end.tzinfo or end < datetime.now(timezone.utc):
            issues.append("context.expired")
            return report
        if "checkpoint" in info:
            snap = json.loads(info["checkpoint"])
            if not isinstance(snap, dict):
                raise ValueError("invalid checkpoint")
            compare(root, snap, report)
        else:
            issues.append("checkpoint.missing")
        step = re.search(r"^## 下一步[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
        if step and (value := re.sub(r"<!--.*?-->", "", step[1], flags=re.S).strip()):
            report["nextStep"] = value[:500]
        else:
            issues.append("context.next_missing")
        report["status"] = "review" if issues or report["changed"] else "matched"
    except (ValueError, OSError, RecursionError):
        issues.append("handoff.unverified")
    return report
