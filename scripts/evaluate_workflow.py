#!/usr/bin/env python3
"""Run deterministic, offline checks against a fresh Core installation."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
SUITE = "core-offline-v1"


def report(rows: dict, baseline: dict | None = None) -> dict:
    passed = sum(row["status"] == "pass" for row in rows.values())
    result = dict(suite=SUITE, version=VERSION, scenarios=rows, passed=passed, failed=len(rows) - passed)
    if baseline:
        old = baseline["scenarios"]
        changed = {k for k in old.keys() & rows.keys() if old[k]["status"] != rows[k]["status"]}
        result["comparison"] = dict(
            version=baseline["version"],
            added=sorted(rows.keys() - old.keys()),
            missing=sorted(old.keys() - rows.keys()),
            recovered=sorted(k for k in changed if rows[k]["status"] == "pass"),
            regressed=sorted(k for k in changed if rows[k]["status"] == "fail"),
        )
    return result


def load_baseline(path: Path) -> dict:
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate JSON key")
        return obj

    if not path.is_file() or path.stat().st_size > 1048576:
        raise ValueError("expected a regular JSON file up to 1 MiB")
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(data, dict) or data.get("suite") != SUITE:
        raise ValueError("incompatible suite")
    rows = data.get("scenarios")
    if (
        not isinstance(rows, dict)
        or not rows
        or not isinstance(data.get("version"), str)
        or not data["version"].strip()
    ):
        raise ValueError("missing scenarios or version")
    for name, row in rows.items():
        if not name.strip() or not isinstance(row, dict) or row.get("status") not in ("pass", "fail"):
            raise ValueError("invalid scenario")
        if row["status"] == "fail" and not all(
            isinstance(row.get(k), str) and row[k].strip() for k in ("reason", "hint")
        ):
            raise ValueError("failure without diagnostics")
    expected = report(rows)
    if any(type(data.get(k)) is not int or data[k] != expected[k] for k in ("passed", "failed")):
        raise ValueError("inconsistent counts")
    return data


def exercise(repo: Path) -> dict:
    # Never inherit a caller's Git worktree, index, hooks or global configuration.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "PYTHON", "DEV_WORKFLOW_"))}
    env.update(
        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1"
    )

    def run(*args: str, stdin: str = "") -> str:
        return subprocess.run(
            args,
            cwd=repo,
            env=env,
            input=stdin,
            capture_output=True,
            check=True,
            timeout=30,
            encoding="utf-8",
        ).stdout

    def write(name: str, text: str):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    spec = "api/openapi.yaml"
    run("git", "init", "-q")
    write(spec, "openapi: 3.1.0\n")
    write("api/pyproject.toml", "[tool.pytest.ini_options]\n")
    write("web/package.json", '{"scripts":{"test":"ignored"},"devDependencies":{"typescript":"5"}}')
    run("git", "add", "api", "web")
    run("git", "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", "commit", "-qm", "base")
    run(sys.executable, str(ROOT / "scripts/workflow.py"), "install", "--target", ".", "--non-interactive")
    assist = (sys.executable, "scripts/workflow_assist.py")
    board = "## 进行中\n| T-1 | API | api | WORKING-CONTEXT.md | 无 |\n"
    write("docs/TASKS.md", board)
    write(
        "docs/development/ai/feature-catalog.json",
        json.dumps(
            {
                "schema_version": 1,
                "items": [
                    dict(level="feature", id=k, name=name, code_paths=[k], test_paths=[f"tests/{k}.py"])
                    for k, name in (("api", "报告下载"), ("web", "发票下载"))
                ],
            }
        ),
    )
    rows: dict = {}

    def check(key, hint, action, expected, *args, stdin=""):
        try:
            actual = json.loads(run(*assist, action, *args, stdin=stdin))
            if expected(actual):
                rows[key] = {"status": "pass"}
                return
            reason = f"{action} output did not meet the scenario contract"
        except (KeyError, TypeError, ValueError, IndexError, subprocess.SubprocessError) as exc:
            reason = f"{action}: {type(exc).__name__}"
        rows[key] = dict(status="fail", reason=reason, hint=hint)

    write("docs/reports.md", "Version 1\n")
    checkpoint = run(
        *assist,
        "checkpoint",
        "--task",
        "T-1",
        "--track",
        spec,
        "--track",
        "docs/reports.md",
        "--autonomy",
        "A2",
    )
    write(
        "docs/WORKING-CONTEXT.md",
        "---\nstatus: active\ntask_id: T-1\nexpires: 2099-12-31\n"
        + checkpoint
        + "---\n## 下一步\nConnect web\n",
    )
    check(
        "resume",
        "Check task selection, checkpoint and next-step parsing",
        "resume",
        lambda r: r["status"] == "matched" and r["task"] == "T-1" and r["nextStep"] == "Connect web",
    )
    check(
        "autonomy-resume",
        "A stricter checkpoint should restore plan confirmation for this task",
        "resume",
        lambda r: (
            r["autonomy"]["source"] == "checkpoint"
            and r["autonomy"]["level"] == "A2"
            and r["autonomy"]["confirmPlan"]
        ),
    )
    check(
        "task-plan",
        "The named task should retain A2 without having to repeat the level",
        "plan",
        lambda r: (
            r["autonomy"]["source"] == "checkpoint"
            and r["autonomy"]["level"] == "A2"
            and r["handoff"]["status"] == "matched"
        ),
        "--task",
        "T-1",
        "--path",
        spec,
        "--criterion",
        "compatible",
    )
    write("docs/reports.md", "Version 2\n")
    check(
        "document-change",
        "Detect a tracked Markdown change without a commit",
        "resume",
        lambda r: r["status"] == "review" and r["changed"] == ["docs/reports.md"],
    )
    write("docs/reports.md", "Version 1\n")
    write(spec, "openapi: 3.1.1\n")
    check(
        "contract-change",
        "Compare working file digests, even at the same HEAD",
        "resume",
        lambda r: r["status"] == "review" and r["changed"] == [spec],
    )
    write("docs/TASKS.md", board + "| T-2 | UI | web | working-context/T-2.md | 无 |\n")
    check(
        "ambiguous",
        "Do not auto-select between active tasks",
        "resume",
        lambda r: r["status"] == "ambiguous" and "nextStep" not in r and r["autonomy"]["level"] == "A3",
    )
    check(
        "modules",
        "Check test command discovery and module cwd",
        "discover",
        lambda r: (
            {m["commands"]["test"]["cwd"] for m in r["moduleProfiles"]} == {"api", "web"}
            and set(r["languages"]) == {"Python", "TypeScript"}
        ),
        "--json",
    )
    check(
        "knowledge",
        "Match only the feature owning the changed file and its tests",
        "knowledge",
        lambda r: (
            [f["id"] for f in r["features"]] == ["api"]
            and "tests/api.py" in r["review"]
            and "tests/web.py" not in r["review"]
        ),
        "--path",
        spec,
    )
    check(
        "chinese-word-order",
        "Match the complete reordered feature without including other downloads",
        "plan",
        lambda r: (
            [f["id"] for f in r["impact"]["features"]] == ["api"]
            and "tests/api.py" in r["impact"]["review"]
            and r["nextAction"] == "verify"
        ),
        "--query",
        "下载报告",
        "--criterion",
        "可识别报告归属",
    )
    task = ("--path", "title.py", "--criterion", "title")
    check(
        "light",
        "Check L0 routing for a one-file change",
        "plan",
        lambda r: (
            r["level"] == "L0"
            and r["nextAction"] == "verify"
            and r["breakdown"] == {"mode": "direct", "outcomes": []}
            and len(r["checks"]) == 1
            and r["lessons"] == []
        ),
        *task,
    )
    outcomes = [f"region {number}" for number in range(9)]
    check(
        "independent-outcomes",
        "Preserve independent deliveries without deriving their number from the checks",
        "plan",
        lambda r: r["breakdown"] == {"mode": "staged", "outcomes": outcomes},
        *task,
        *(part for item in outcomes for part in ("--outcome", item)),
    )
    run(*assist, "autonomy", "--set", "A1")
    check(
        "autonomy-override",
        "A4 should allow exploration but still require a missing product decision",
        "plan",
        lambda r: (
            r["autonomy"]["source"] == "task"
            and "goalExploration" in r["autonomy"]["continueWhen"]
            and r["nextAction"] == "clarify"
        ),
        *task,
        "--autonomy",
        "A4",
        "--question",
        "public or private?",
    )
    check(
        "autonomy-boundary",
        "Temporary A4 must not carry over to other tasks",
        "autonomy",
        lambda r: r["source"] == "project" and r["level"] == "A1" and r["continueWhen"] == [],
    )
    check(
        "repair",
        "Check treatment of failed evidence before review",
        "plan",
        lambda r: r["nextAction"] == "repair" and r["failed"] == ["accept:title"],
        *task,
        "--results",
        stdin='{"accept:title":{"status":"failed","evidence":"title mismatch"}}',
    )
    check(
        "lessons",
        "Check that cross-module fixes recall the zero-value lesson",
        "plan",
        lambda r: "zero-is-a-value" in {lesson["id"] for lesson in r["lessons"]},
        "--path",
        "lib/counter.py",
        "--touch",
        "bug",
        "--touch",
        "cross-module",
        "--criterion",
        "value",
    )
    write("docs/TASKS.md", "## 进行中\n| ID | 任务 | 范围 | 上下文 | 阻塞 |\n|---|---|---|---|---|\n")
    check(
        "idle",
        "A valid board with no active task should not signal a failed lookup",
        "resume",
        lambda r: r["status"] == "idle" and not r["candidates"] and "task.unverified" not in r["issues"],
    )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="previous JSON report")
    args = parser.parse_args()
    try:
        baseline = load_baseline(args.baseline) if args.baseline else None
    except (OSError, ValueError, RecursionError) as exc:
        parser.error(f"invalid baseline: {exc}")
    try:
        with tempfile.TemporaryDirectory() as folder:
            rows = exercise(Path(folder).resolve())
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        rows = {
            "setup": dict(
                status="fail", reason=type(exc).__name__, hint="Check Git, Core install and checkpoint"
            )
        }
    result = report(rows, baseline)
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(bool(result["failed"] or result.get("comparison", {}).get("missing")))


if __name__ == "__main__":
    raise SystemExit(main())
