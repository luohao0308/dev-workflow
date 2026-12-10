#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repo_root="$(CDPATH= cd -- "$script_dir/.." && pwd)"
export LC_ALL=C
export LANG=C
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}"

printf '== Bash syntax ==\n'
for script in "$repo_root/scripts/install.sh" "$repo_root/scripts/audit.sh" "$repo_root/scripts/uninstall.sh" "$repo_root/scripts/check.sh" "$repo_root/tests/integration.sh"; do
  bash -n "$script"
done

printf '== Python AST ==\n'
python3 - "$repo_root" <<'PYTHON'
import ast
from pathlib import Path
import sys
root = Path(sys.argv[1])
for directory in ('src', 'core/scripts', 'packs', 'scripts', 'tests'):
    for path in (root / directory).rglob('*.py'):
        ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
PYTHON

printf '== Core context budget ==\n'
python3 -m dev_workflow budget check --repo "$repo_root/core" --strict

printf '== Python unit tests ==\n'
time python3 -m unittest discover -s "$repo_root/tests" -p 'test_*.py'

printf '== Bash integration ==\n'
time bash "$repo_root/tests/integration.sh" >/dev/null
printf 'All dev-workflow checks passed.\n'
