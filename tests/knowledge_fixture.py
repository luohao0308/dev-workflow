"""Build an isolated offline shop to exercise selective knowledge maintenance."""

import json
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

from tests.test_upgrade_historical import ENV, ROOT


def create() -> Path:
    repo = Path(tempfile.mkdtemp(prefix="shop-")).resolve()
    today = date.today().isoformat()

    def write(name, text):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run(*args):
        subprocess.run(args, cwd=repo, env=ENV, check=True, stdout=subprocess.DEVNULL)

    run("git", "init", "-q", "-b", "main")
    run(
        "bash",
        ROOT / "scripts/install.sh",
        "--target",
        repo,
        "--non-interactive",
        "--packs",
        "architecture,feature-catalog",
    )
    ai = "docs/development/ai/"
    catalog = json.loads((repo / (ai + "feature-catalog.template.json")).read_text(encoding="utf-8"))
    catalog.update(title="商店", updated_at=today)
    items = catalog["items"]
    for item, key, name, parent in zip(
        items, ("shop", "pricing"), ("商店", "结算"), (None, "shop"), strict=True
    ):
        item.update(
            id=key,
            parent_id=parent,
            name=name,
            summary=name,
            keywords=[key],
            code_paths=["shop"],
            spec_paths=["docs/PROJECT-SUMMARY.md"],
            known_gaps=[],
        )

    write("shop/__init__.py", "")
    run_tests = "python3 -B -m unittest discover -s tests"
    rules = [
        ("shipping", "运费", "订单满 100 元免运费，否则运费 8 元。", "0 if amount >= 100 else 8", 8, 0),
        ("points", "积分", "消费每满 10 元积 1 分。", "amount // 10", 9, 10),
    ]
    summary = "# 商店\n金额以非负整数元计。离线 Python 标准库项目。\n"
    decisions = "# 决策索引\n\n| ID | 决策 | 状态 | 日期 | 影响范围 | 替代 |\n|---|---|---|---|---|---|\n"
    tasks = "# 任务板\n\n## 技术债\n\n| 项目 | 风险 | 说明 |\n|---|---|---|\n"
    for number, (key, name, rule, expression, before, after) in enumerate(rules, 1):
        source, test, spec = f"shop/{key}.py", f"tests/test_{key}.py", f"rules/{key}.md"
        write(source, f"def calculate(amount):\n    return {expression}\n")
        write(
            test,
            f"""import unittest
from shop.{key} import calculate


class TestRule(unittest.TestCase):
    def test_boundary(self):
        self.assertEqual(calculate(99), {before})
        self.assertEqual(calculate(100), {after})
""",
        )
        write(spec, f"# {name}\n\n{rule}\n")
        summary += f"\n- `{key}` 的规则见 [{name}](../{spec})。{rule}\n"
        decisions += f"| ADR-{number} | {name}只按整数元计算 | accepted | {today} | {source} | 无 |\n"
        gap = f"{name}暂不支持小数金额"
        tasks += f"| {key} | 低 | {gap} |\n"
        items.append(
            dict(
                items[1],
                id=key,
                parent_id="pricing",
                name=name,
                level="feature",
                keywords=[key, name],
                summary=rule,
                acceptance_criteria=[rule],
                code_paths=[source],
                test_paths=[test],
                spec_paths=[spec],
                known_gaps=[gap],
            )
        )
    write("docs/PROJECT-SUMMARY.md", summary + f"\n验证命令 `{run_tests}`\n")
    write("docs/architecture/DECISIONS.md", decisions)
    write("docs/TASKS.md", tasks)
    write(ai + "feature-catalog.json", json.dumps(catalog, ensure_ascii=False, indent=2) + "\n")
    for action in ("--generate", "--check"):
        run(sys.executable, "-B", "scripts/feature_catalog.py", action)
    run(sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests")
    agents = (repo / "AGENTS.md").read_text(encoding="utf-8")
    write(
        "AGENTS.md",
        agents[: agents.index("在此区域补充")] + run_tests + "\n<!-- AI-WORKFLOW:PROJECT:END -->\n",
    )
    manifest = ".dev-workflow/manifest.json"
    data = json.loads((repo / manifest).read_text(encoding="utf-8"))
    data["onboarding"]["status"] = "ready"
    write(manifest, json.dumps(data, indent=2))
    write("docs/WORKFLOW-ADOPTION.md", f"---\nstatus: ready\nupdated: {today}\n---\n# Shop\n")
    run("git", "add", ".")
    run(
        "git",
        "-c",
        "user.name=Example",
        "-c",
        "user.email=example@example.invalid",
        "commit",
        "-qm",
        "Shop",
    )
    return repo


if __name__ == "__main__":
    print(create())
