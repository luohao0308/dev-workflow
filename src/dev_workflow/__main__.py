"""Allow `python3 -m dev_workflow` execution."""

from __future__ import annotations

from dev_workflow.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
