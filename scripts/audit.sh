#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source_root="$(CDPATH= cd -- "$script_dir/.." && pwd)"

if command -v python3 >/dev/null 2>&1; then
  py_bin="python3"
elif command -v python >/dev/null 2>&1; then
  py_bin="python"
else
  echo "dev-workflow 接入审计需要 Python 3.10+。" >&2
  exit 1
fi

PYTHONPATH="$source_root/src${PYTHONPATH:+:$PYTHONPATH}" exec "$py_bin" -B -c \
  'import sys; from pathlib import Path; from dev_workflow.installer import main_audit; raise SystemExit(main_audit(sys.argv[2:], dist_root=Path(sys.argv[1])))' \
  "$source_root" "$@"
