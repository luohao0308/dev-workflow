#!/usr/bin/env python3
"""Zero-install distribution CLI entrypoint (`python3 scripts/dev_workflow.py <subcommand>`)."""

from __future__ import annotations

from pathlib import Path
import sys

sys.dont_write_bytecode = True
_DIST_ROOT = Path(__file__).resolve().parents[1]
if str(_DIST_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_DIST_ROOT / "src"))

from dev_workflow.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(dist_root=_DIST_ROOT))
