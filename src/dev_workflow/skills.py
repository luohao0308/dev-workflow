"""Optional Skills lifecycle manager (`install` / `uninstall`)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

from dev_workflow import find_distribution_root
from dev_workflow.primitives import is_linked

SKILL_NAMES = (
    "workflow-doctor",
    "workflow-closeout",
    "workflow-release",
    "workflow-upgrade",
    "workflow-deploy",
)
MARKER = ".dev-workflow-skill.json"
OWNER = "dev-workflow/optional-skills/v1"


def _safe_skill_path(path: Path) -> Path:
    resolved = Path(os.path.abspath(path))
    for item in (resolved, *resolved.parents):
        if is_linked(item):
            raise ValueError(f"symlink path refused: {item}")
    return resolved


def _inventory(directory: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in sorted(directory.rglob("*")):
        if is_linked(item):
            raise ValueError(f"symlink content refused: {item}")
        rel = item.relative_to(directory).as_posix()
        if item.is_file() and rel != MARKER:
            result[rel] = hashlib.sha256(item.read_bytes()).hexdigest()
        elif item.is_dir():
            result[rel + "/"] = "directory"
        elif not item.is_file():
            raise ValueError(f"unsupported content: {item}")
    return result


def _is_owned(directory: Path, name: str, source_root: Path) -> bool:
    marker = directory / MARKER
    if is_linked(marker) or not marker.is_file():
        return False
    record = json.loads(marker.read_text(encoding="utf-8"))
    return (
        record.get("owner") == OWNER
        and record.get("skill") == name
        and bool(record.get("files"))
        and record["files"] == _inventory(directory)
        and record["files"] == _inventory(_safe_skill_path(source_root / name))
    )


def run_manage_skills(argv: list[str] | None = None, *, dist_root: Path | None = None) -> int:
    """Install or uninstall dev-workflow optional Skills."""
    source_skills = find_distribution_root(dist_root) / "extensions" / "skills"
    parser = argparse.ArgumentParser(description="Manage dev-workflow optional Skills.")
    parser.add_argument("action", choices=("install", "uninstall"))
    parser.add_argument("--skills", nargs="+", required=True, help="Explicit skill names (space or comma separated)")
    parser.add_argument("--scope", choices=("project", "user"), default="project")
    parser.add_argument("--target", type=Path, help="Project root; defaults to current directory")
    parser.add_argument("--skills-dir", type=Path, help="Explicit destination directory")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        names = list(dict.fromkeys(n.strip() for v in args.skills for n in v.split(",") if n.strip()))
        if not names or any(n not in SKILL_NAMES for n in names):
            raise ValueError("unknown skill name; choose " + ", ".join(SKILL_NAMES))
        if args.scope == "user" and args.target:
            raise ValueError("--target applies only to project scope")
        destination = _safe_skill_path(
            args.skills_dir
            or (
                Path.home() / ".agents" / "skills"
                if args.scope == "user"
                else (args.target or Path.cwd()) / ".agents" / "skills"
            )
        )
        plans: list[tuple[str, Path, dict[str, str] | None]] = []
        for name in names:
            target = _safe_skill_path(destination / name)
            if args.action == "install":
                if target.exists():
                    raise ValueError(f"conflict: refusing to overwrite {target}")
                source = _safe_skill_path(source_skills / name)
                files = _inventory(source)
                if not (source / "SKILL.md").is_file():
                    raise ValueError(f"missing Skill source: {name}")
                plans.append((name, target, files))
            else:
                if not target.exists():
                    continue
                if not target.is_dir() or not _is_owned(target, name, source_skills):
                    raise ValueError(f"preserved: ownership unknown or content modified: {target}")
                plans.append((name, target, None))
        for name, target, files in plans:
            if not args.dry_run:
                if args.action == "install":
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(source_skills / name, target)
                    (target / MARKER).write_text(
                        json.dumps({"owner": OWNER, "skill": name, "files": files}, indent=2) + "\n",
                        encoding="utf-8",
                    )
                else:
                    shutil.rmtree(target)
            prefix = "would " if args.dry_run else ""
            print(f"{prefix}{args.action}: {target}")
        return 0
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


inventory = _inventory

__all__ = ["MARKER", "OWNER", "SKILL_NAMES", "inventory", "run_manage_skills"]
