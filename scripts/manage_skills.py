#!/usr/bin/env python3
"""Explicit, independent lifecycle CLI wrapper for dev-workflow's optional Skills."""

from __future__ import annotations

from pathlib import Path
import sys

sys.dont_write_bytecode = True
_DIST_ROOT = Path(__file__).resolve().parents[1]
if str(_DIST_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_DIST_ROOT / "src"))

from dev_workflow.skills import (  # noqa: E402
    MARKER,
    OWNER,
    SKILL_NAMES as NAMES,
    inventory,
    run_manage_skills,
)


def main(argv: list[str] | None = None) -> int:
    return run_manage_skills(argv, dist_root=_DIST_ROOT)


__all__ = ["MARKER", "NAMES", "OWNER", "inventory", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
