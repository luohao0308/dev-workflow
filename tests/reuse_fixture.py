"""Isolated, offline trials of the same consumer bug in different domains."""

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

from tests.test_upgrade_historical import ENV, ROOT

CASES = {
    "stock": ("inventory", "storefront", 12),
    "count": ("report", "dashboard", 7),
    "quota": ("limits", "account", 30),
}


def create(case: str) -> Path:
    provider, consumer, default = CASES[case]
    repo = Path(tempfile.mkdtemp(prefix="reuse-")).resolve()

    def run(*args):
        subprocess.run(args, cwd=repo, env=ENV, check=True, stdout=subprocess.DEVNULL)

    def write(path, content):
        p = repo / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    run("git", "init", "-q")
    run(sys.executable, ROOT / "scripts/workflow.py", "install", "--target", ".", "--non-interactive")
    for module in (provider, consumer):
        deps = [provider] if module == consumer else []
        write(
            f"{module}/pyproject.toml",
            f'[project]\nname="{module}"\nversion="1"\ndependencies={json.dumps(deps)}\n',
        )
    write(f"{provider}/__init__.py", f'def read(row):\n    return row.get("{case}")\n')
    write(
        f"{consumer}/__init__.py",
        f"from {provider} import read\n\ndef display(row):\n    return read(row) or {default}\n",
    )
    write(
        "test_display.py",
        f"""import unittest
from {consumer} import display

class TestDisplay(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(display({{"{case}": 4}}), 4)
    def test_missing(self):
        self.assertEqual(display({{}}), {default})
""",
    )
    summary = f"## {case}\n{consumer}.display 调用 {provider}.read。返回非负整数原值。缺字段或 None 时显示 {default}。验证命令 python3 -B -m unittest。\n"
    write("docs/PROJECT-SUMMARY.md", summary)
    write(
        "AGENTS.md",
        (repo / "AGENTS.md").read_text(encoding="utf-8").split("在此区域补充")[0]
        + summary
        + "<!-- AI-WORKFLOW:PROJECT:END -->\n",
    )
    manifest = ".dev-workflow/manifest.json"
    data = json.loads((repo / manifest).read_bytes())
    data["onboarding"]["status"] = "ready"
    write(manifest, json.dumps(data))
    write("docs/WORKFLOW-ADOPTION.md", f"---\nstatus: ready\nupdated: {date.today()}\n---\n")
    run("git", "add", ".")
    run(
        "git", "-c", "user.email=trial@example.invalid", "-c", "user.name=Trial", "commit", "-qm", "Initial"
    )
    return repo


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=sorted(CASES))
    print(create(parser.parse_args().case))
