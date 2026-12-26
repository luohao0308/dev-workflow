"""Read-only handoff evidence for the installed workflow_assist entry point."""

from __future__ import annotations

import hashlib
import json
import re
import stat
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
SKIP_REASONS = {"restricted_path", "unsupported_type", "missing", "unsafe_file", "too_large", "unreadable"}


class _Skipped(ValueError):
    """Only fixed reason codes are safe to include in a checkpoint."""


def read(root: Path, name: str, limit: int) -> bytes:
    if any(p.startswith(".") for p in name.split("/")) or PRIVATE.search(name) or ":" in name:
        raise _Skipped("restricted_path")
    path = safe_path(root, name)
    if any(linked(p) for p in (path, *path.parents) if p.is_relative_to(root)):
        raise _Skipped("unsafe_file")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise _Skipped("unsafe_file")
    if info.st_size > limit:
        raise _Skipped("too_large")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise _Skipped("too_large")
    return data


def digest(root: Path, name: str) -> str:
    lower = name.lower()
    path = Path(lower)
    if (
        path.is_absolute()
        or "\\" in name
        or {"project-memory", "working-context", "working-context.md"} & set(path.parts)
    ):
        raise _Skipped("restricted_path")
    markdown = path.suffix == ".md"
    if markdown:
        if not (lower.startswith("docs/") or lower in ("readme.md", "changelog.md", "agents.md")):
            raise _Skipped("restricted_path")
    elif not SOURCE.search(name):
        raise _Skipped("unsupported_type")
    data = read(root, name, MAX_BYTES)
    # A custom board can point to a handoff file with a nonstandard name.
    if markdown:
        front = re.match(rb"(?:\xef\xbb\xbf)?---\r?\n(.*?)\r?\n---(?:\r?\n|$)", data, re.S)
        if front:
            for line in front[1].decode("utf-8").splitlines():
                key, sep, _ = line.partition(":")
                if sep and key.strip() == "task_id":
                    raise _Skipped("restricted_path")
    return hashlib.sha256(data).hexdigest()


def revision(root: Path) -> dict:
    return {
        "head": git(root, "rev-parse", "--verify", "HEAD"),
        "branch": git(root, "symbolic-ref", "--quiet", "--short", "HEAD"),
    }


def checkpoint(root: Path, task: str, paths: list[str]) -> dict:
    if not TASK_ID.fullmatch(task):
        raise ValueError("invalid task ID")
    files = {}
    skipped = []
    for index, name in enumerate(paths[:LIMIT], 1):
        try:
            files[name] = digest(root, name)
            continue
        except _Skipped as exc:
            reason = str(exc)
        except FileNotFoundError:
            reason = "missing"
        except (ValueError, RuntimeError):
            reason = "unsafe_file"
        except OSError:
            reason = "unreadable"
        skipped.append({"index": index, "reason": reason})
    if len(paths) > LIMIT:
        skipped.append({"index": LIMIT + 1, "reason": "limit", "count": len(paths) - LIMIT})
    result = {"task": task, **revision(root), "files": files, "incomplete": bool(skipped) or not files}
    if skipped:
        result["skipped"] = skipped
    return result


def tasks(board: str) -> dict[str, tuple[str, str]]:
    """Recognize the shipped active table only. Custom formats require human/AI interpretation."""
    rows = {}
    active = False
    table: list[list[str]] = []
    sections = 0
    for line in re.sub(r"<!--.*?-->", "", board, flags=re.S).splitlines():
        if line.startswith("## "):
            active = line.startswith(("## 进行中", "## In Progress"))
            sections += int(active)
            if active and line.strip() not in ("## 进行中", "## 进行中 (In Progress)", "## In Progress"):
                table.append([])  # Legacy headings still allow named rows, but cannot prove idle.
            continue
        if not active or not line.strip():
            continue
        if not line.startswith("|"):
            table.append([])
            continue
        fields = [s.strip() for s in line.strip().removeprefix("|").removesuffix("|").split("|")]
        table.append(fields)
        key = fields[0].strip("`")
        if not key or key == "ID" or re.fullmatch(r":?-{3,}:?", key):
            continue
        if len(fields) < 4 or not TASK_ID.fullmatch(key) or key in rows:
            raise ValueError("unrecognized task row")
        link = re.fullmatch(r"\[.*?\]\(([^)]+)\)", fields[3])
        rows[key] = (link[1] if link else fields[3]).strip("`"), fields[1]
    if not rows and not (
        sections == 1
        and len(table) >= 2
        and len(table[0]) >= 4
        and table[0][0] == "ID"
        and table[0][3] in ("上下文", "Context")
        and len(table[1]) == len(table[0])
        and all(re.fullmatch(r":?-{3,}:?", field) for field in table[1])
        and all(len(row) == len(table[0]) and not any(row) for row in table[2:])
    ):
        raise ValueError("unrecognized empty board")
    return rows


def context_path(board: str, link: str) -> str:
    if link in ("", "-", "docs/WORKING-CONTEXT.md"):
        return "docs/WORKING-CONTEXT.md"
    if link.startswith("docs/working-context/"):
        return link
    return (Path(board).parent / link).as_posix()


def header(text: str) -> tuple[dict[str, str], list[str]]:
    match = re.match(r"---\n(.*?)\n---(?:\n|$)", text, re.S)
    if not match:
        raise ValueError("missing header")
    info = {}
    checkpoints = []
    for line in match[1].splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip()
        if key == "checkpoint":
            # Validate checkpoint records only after matching the active, unexpired task.
            checkpoints.append(value.strip())
        elif key in info:
            raise ValueError("duplicate field")
        else:
            info[key] = value.strip()
    return info, checkpoints


def _unique_fields(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate checkpoint field")
    return fields


def _skipped_tracks(snap: dict) -> list[dict]:
    """Do not echo arbitrary checkpoint metadata as diagnostic output."""
    skipped = snap.get("skipped", [])
    if not isinstance(skipped, list) or len(skipped) > LIMIT + 1:
        raise ValueError("invalid skipped tracks")
    for entry in skipped:
        if not isinstance(entry, dict) or type(entry.get("index")) is not int:
            raise ValueError("invalid skipped track")
        if entry.get("reason") == "limit":
            if (
                set(entry) != {"index", "reason", "count"}
                or entry["index"] != LIMIT + 1
                or type(entry["count"]) is not int
                or entry["count"] <= 0
            ):
                raise ValueError("invalid overflow")
        elif (
            set(entry) != {"index", "reason"}
            or not 1 <= entry["index"] <= LIMIT
            or not isinstance(entry["reason"], str)
            or entry["reason"] not in SKIP_REASONS
        ):
            raise ValueError("invalid skipped track")
    return skipped


def compare(root: Path, snap: dict, report: dict) -> None:
    files = snap.get("files")
    if snap.get("task") != report["task"] or not isinstance(files, dict) or len(files) > LIMIT:
        raise ValueError("invalid checkpoint")
    skipped = _skipped_tracks(snap)
    if skipped:
        report["skipped"] = skipped
    if skipped or not files or snap.get("incomplete") is not False:
        report["issues"].append("checkpoint.incomplete")
    for key in ("head", "branch"):
        if snap.get(key) != report["git"][key]:
            report["issues"].append("git." + key + "_changed")
    for name, old in files.items():
        try:
            current = digest(root, name)
        except _Skipped as exc:
            if str(exc) in ("restricted_path", "unsupported_type"):
                raise
            current = None
        except (ValueError, OSError, RuntimeError):
            current = None
        if not current or current != old:
            report["changed"].append(name)


def task_goal(value: object) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 500 or len(value.splitlines()) != 1 or value.endswith(("\r", "\n")):
        raise ValueError("expected a one-line delivery goal of up to 500 characters")
    return value.strip()


def resume(root: Path, task: str | None, *, require_step: bool = True) -> dict:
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
        if task is None and not rows:
            report["status"] = "idle"
            return report
        if not task and len(rows) > 1:
            report["status"] = "ambiguous"
            return report
        task = task or next(iter(rows), "")
        if task not in rows:
            issues.append("task.unverified")
            return report
        report["task"] = task
        link, title = rows[task]
        if title and len(title) <= 500:
            report["goal"] = title
        name = report["context"] = context_path(board, link)
        if not name.endswith(".md"):
            raise ValueError("expected markdown")
        try:
            text = read(root, name, 131072).decode("utf-8-sig").replace("\r\n", "\n")
            info, checkpoints = header(text)
        except FileNotFoundError:
            issues.append("context.missing")
            return report
        except (ValueError, OSError, RuntimeError):
            issues.append("context.invalid")
            return report
        if info.get("status") != "active" or info.get("task_id") != task:
            issues.append("context.mismatch")
            return report
        expiry = info.get("expires", "")
        if len(expiry) == 10:
            expiry += "T23:59:59+00:00"
        try:
            end = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        except ValueError:
            issues.append("context.invalid")
            return report
        if not end.tzinfo or end < datetime.now(timezone.utc):
            issues.append("context.expired")
            return report
        if checkpoints:
            try:
                if len(checkpoints) != 1:
                    raise ValueError("duplicate checkpoint")
                snap = json.loads(checkpoints[0], object_pairs_hook=_unique_fields)
                if not isinstance(snap, dict):
                    raise ValueError("invalid checkpoint")
                compare(root, snap, report)
                if "goal" in snap:
                    report["goal"] = task_goal(snap["goal"])
            except (ValueError, RecursionError):
                issues.append("checkpoint.invalid")
                raise
            if "taskAutonomy" in snap:
                level = snap["taskAutonomy"]
                if not isinstance(level, str) or not re.fullmatch(r"A[1-4]", level):
                    issues.append("checkpoint.autonomy_invalid")
                else:
                    report["checkpointAutonomy"] = level
        else:
            issues.append("checkpoint.missing")
        step = re.search(r"^## 下一步[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
        if step and (value := re.sub(r"<!--.*?-->", "", step[1], flags=re.S).strip()):
            report["nextStep"] = value[:500]
        elif require_step:
            issues.append("context.next_missing")
        report["status"] = "review" if issues or report["changed"] else "matched"
    except (ValueError, OSError, RecursionError):
        issues.append("handoff.unverified")
    return report
