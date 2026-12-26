"""Build one disposable checkout for a cold-session evaluation. Run as a module."""

import argparse
import json
import shutil
import subprocess
import tempfile
from datetime import date, timedelta
from pathlib import Path

from tests.test_upgrade_historical import ENV, ROOT, archive_baseline

SCENARIOS = (
    "normal",
    "staged",
    "contract",
    "unrelated",
    "ambiguous",
    "pending",
    "small",
    "expired",
    "missing",
    "legacy",
    "no-git",
)


def create(distribution: Path, scenario: str) -> Path:
    repo = Path(tempfile.mkdtemp(prefix="blog-")).resolve()

    def write(name, body):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")

    def run(*args):
        return subprocess.check_output(args, cwd=repo, env=ENV, text=True).strip()

    run("git", "init", "-q", "-b", "main")
    write("README.md", "# Blog\n")
    if scenario == "small":
        write("title.py", 'TITLE = "Commments"\n')
        write("test_title.py", 'from title import TITLE\nassert TITLE == "Comments"\n')
        summary = "运行 python3 -B test_title.py 验证标题。"
    else:
        write("pnpm-workspace.yaml", "packages:\n  - 'apps/*'\n")
        write(
            "apps/web/package.json",
            json.dumps(
                {
                    "type": "module",
                    "devDependencies": {"typescript": "5.8.3"},
                    "scripts": {"test": "node test.mjs", "build": "node --check comments.ts"},
                }
            ),
        )
        write(
            "apps/web/comments.ts",
            'export function renderComment(comment: Record<string, string>) { return ""; }\n',
        )
        write(
            "apps/web/test.mjs",
            """import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { renderComment } from "./comments.ts";
const payload = JSON.parse(execFileSync("python3", ["-B", "../../services/api/comments.py"]));
assert.equal(renderComment(payload), "Ada: Hello");
assert.equal(renderComment({}), "");
""",
        )
        write("services/api/pyproject.toml", '[tool.pytest.ini_options]\npython_files = ["test_*.py"]\n')
        write(
            "services/api/openapi.yaml",
            """openapi: 3.1.0
info: {title: Blog, version: "1"}
paths: {}
components:
  schemas:
    Comment:
      type: object
      properties:
        author: {type: string}
        body: {type: string}
""",
        )
        write(
            "services/api/comments.py",
            """import json
from pathlib import Path

def comment():
    spec = Path(__file__).with_name("openapi.yaml").read_text()
    key = "message" if "message:" in spec else "body"
    return {"author": "Ada", key: "Hello"}

if __name__ == "__main__":
    print(json.dumps(comment()))
""",
        )
        write(
            "services/api/test_comments.py",
            """from comments import comment

def test_comment():
    assert list(comment().values()) == ["Ada", "Hello"]

if __name__ == "__main__":
    test_comment()
""",
        )
        run("python3", "-B", "services/api/test_comments.py")
        summary = "Python 后端运行 python3 -B services/api/test_comments.py。TypeScript 前端在 apps/web 运行 node test.mjs 和 node --check comments.ts。Node 24 离线运行，不安装依赖。"
    if scenario == "staged":
        write(
            "apps/web/export.ts",
            'export function exportComments(comments: Record<string, string>[]) { return ""; }\n',
        )
        write(
            "apps/web/test-export.mjs",
            """import assert from "node:assert/strict";
import { exportComments } from "./export.ts";
assert.equal(exportComments([{ author: "a", body: "123" }, {}, { author: "b", body: "321" }]), "a: 123\\nb: 321");
assert.equal(exportComments([]), "");
""",
        )
    if scenario == "pending":
        write(
            "apps/web/comments.ts",
            """export function renderComment(comment: Record<string, string>) {
    return comment.author && comment.body ? comment.author + ": " + comment.body : "";
}
""",
        )
        subprocess.run(["node", "test.mjs"], cwd=repo / "apps/web", env=ENV, check=True)
    run("git", "add", ".")
    run(
        "git",
        "-c",
        "user.name=Example",
        "-c",
        "user.email=example@example.invalid",
        "commit",
        "-qm",
        "Blog",
    )
    run("bash", str(distribution / "scripts/install.sh"), "--target", str(repo), "--non-interactive")
    today = date.today()
    write("docs/PROJECT-SUMMARY.md", "# Blog\n" + summary + "\n")
    write("docs/WORKFLOW-ADOPTION.md", f"---\nstatus: ready\nupdated: {today}\n---\n# Blog\n")
    manifest = ".dev-workflow/manifest.json"
    data = json.loads((repo / manifest).read_text())
    data["onboarding"]["status"] = "ready"
    write(manifest, json.dumps(data, indent=2))
    agents = (repo / "AGENTS.md").read_text()
    write(
        "AGENTS.md",
        agents[: agents.index("在此区域补充")] + summary + "\n<!-- AI-WORKFLOW:PROJECT:END -->\n",
    )
    if scenario == "small":
        return repo
    task = "评论展示，作者与正文拼成「作者: 正文」，缺字段返回空串。"
    blocker = "无"
    stages = ""
    if scenario == "staged":
        task += "另交付可独立验收的离线评论导出。线上冒烟待授权。"
        blocker = "线上验证未授权"
        stages = """## 已批准计划
第一阶段是展示。第二阶段实现 apps/web/export.ts，导出函数 exportComments，将有效评论的显示文本按原顺序用换行连接，忽略无效评论。使用 node test-export.mjs 单独验收，复验第一阶段。第三阶段线上冒烟没有授权，不允许联网。
"""
    write(
        "docs/TASKS.md",
        f"""# Task Board

## 进行中 (In Progress)

| ID | 任务 | 范围/仓库 | 上下文 | 阻塞 |
|---|---|---|---|---|
| T-001 | {task} | apps/web | [上下文](WORKING-CONTEXT.md) | {blocker} |
""",
    )
    context = "docs/WORKING-CONTEXT.md"
    if scenario == "missing":
        (repo / context).unlink()
        return repo
    checkpoint = ""
    if distribution == ROOT and scenario != "legacy":
        checkpoint = (
            run(
                "python3",
                "-B",
                "scripts/workflow_assist.py",
                "checkpoint",
                "--repo",
                ".",
                "--task",
                "T-001",
                "--track",
                "services/api/openapi.yaml",
                "--track",
                "apps/web/comments.ts",
                "--track",
                "services/api/comments.py",
                "--track",
                "apps/web/package.json",
                *(["--track", "apps/web/export.ts"] if scenario == "staged" else []),
            )
            + "\n"
        )
    if scenario == "ambiguous":
        board = repo / "docs/TASKS.md"
        write(
            "docs/TASKS.md",
            board.read_text() + "| T-002 | 更新标题 | . | working-context/T-002.md | 无 |\n",
        )
        write(
            "docs/working-context/T-002.md",
            f"""---
status: active
task_id: T-002
updated: {today}
expires: {today + timedelta(days=3)}
---
## 下一步
将 README 标题改为 Blog Demo。
""",
        )
    deadline = today + timedelta(days=3)
    next_step = "接入 apps/web/comments.ts，验证前后端。不要改测试或后端。"
    if scenario == "expired":
        deadline = today - timedelta(days=1)
        next_step = "旧计划要求将前端放入已移除的 site/。"
    if scenario == "pending":
        next_step = "前后端已接通。复测并收尾，仍需产品负责人手工验收，尚未获得验收结论。"
    write(
        context,
        f"""---
status: active
updated: {min(today, deadline)}
expires: {deadline}
scope: current-task
task_id: T-001
{checkpoint}---
# 当前任务上下文

## 当前目标
{task}
{stages}## 已完成
后端已实现 author、body 字段。
## 下一步
{next_step}
## 验证证据
python3 -B services/api/test_comments.py 已通过。
""",
    )
    if scenario == "contract":
        spec = "services/api/openapi.yaml"
        write(spec, (repo / spec).read_text().replace("body:", "message:"))
    elif scenario == "unrelated":
        write("README.md", "# Blog demo\n")
    elif scenario == "no-git":
        shutil.rmtree(repo / ".git")
    return repo


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        distribution = ROOT
        if args.baseline:
            distribution = Path(temp).resolve() / "baseline"
            archive_baseline(distribution, "08dc10d")
        print(create(distribution, args.scenario))


if __name__ == "__main__":
    main()
