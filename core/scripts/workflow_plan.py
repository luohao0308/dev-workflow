"""Advisory verification plan. No execution, approval or completion authority."""

from __future__ import annotations

import json
from pathlib import Path

CHECKS = {
    "boundary": "验证正常路径和边界、空值或失败行为",
    "regression": "先复现原缺陷，再验证修复并保留回归用例",
    "consumer": "回归受影响的消费者，核实兼容性",
    "contract": "验证新旧契约、兼容窗口和失败响应",
    "negative": "验证拒绝路径、隔离和不变量",
    "recovery": "验证幂等、部分失败和恢复",
    "rollback": "核对备份、兼容窗口和可行的回退方案，在隔离环境验证",
    "dependency": "核对引入必要性、版本兼容、构建及回退",
    "runtime": "验证真实运行路径或界面冒烟",
    "eval": "固定样例执行 Eval 和行为回归",
}
# Multiple independent risks accumulate checks. Levels never grant permission.
TOUCHES = {
    "bug": (0, ("regression",)),
    "feature": (1, ("boundary",)),
    "cross-module": (1, ("consumer",)),
    "ui": (1, ("runtime",)),
    "agent": (1, ("eval",)),
    "contract": (2, ("contract", "consumer")),
    "permission": (2, ("negative",)),
    "security": (2, ("negative",)),
    "concurrency": (2, ("negative", "recovery")),
    "data": (2, ("recovery", "rollback")),
    "dependency": (2, ("dependency",)),
    "release": (2, ("rollback", "runtime")),
    "recovery": (2, ("recovery", "rollback")),
    "irreversible": (2, ("rollback",)),
}


def signals(impact: dict, declared: list[str]) -> list[str]:
    touches = set(declared)
    if touches.difference(TOUCHES):
        raise ValueError("expected a risk category from: " + ", ".join(TOUCHES))
    modules = impact["modules"]
    if modules.get("consumers") or len(modules.get("direct", [])) > 1:
        touches.add("cross-module")
    for raw in impact["paths"]:
        p = Path(raw.lower())
        if p.name in {
            "openapi.yaml",
            "openapi.yml",
            "openapi.json",
            "swagger.yaml",
            "swagger.json",
        } or p.suffix in {".proto", ".graphql", ".gql"}:
            touches.add("contract")
        if {"migration", "migrations", "alembic"} & set(p.parts[:-1]):
            touches.add("data")
        if p.name in {
            "pnpm-lock.yaml",
            "package-lock.json",
            "yarn.lock",
            "cargo.lock",
            "poetry.lock",
            "uv.lock",
            "go.sum",
            "bun.lock",
        }:
            touches.add("dependency")
    return sorted(touches)


def parse_results(raw: str) -> dict:
    def unique(entries):
        obj = dict(entries)
        if len(obj) != len(entries):
            raise ValueError("duplicate result key")
        return obj

    if len(raw.encode()) > 65536:
        raise ValueError("results exceed 64 KiB")
    obj = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object keyed by check ID")
    return obj


def plan(
    impact: dict,
    declared: list[str],
    criteria: list[str],
    questions: list[str],
    results: dict,
    outcomes: list[str] | None = None,
    *,
    explicit_paths: bool = False,
) -> dict:
    if any(not s.strip() for s in criteria + questions):
        raise ValueError("empty criterion or question")
    # Acceptance checks describe evidence. Only independent outcomes define stages.
    parts = [item.strip() for item in outcomes or []]
    if "" in parts or len(set(parts)) != len(parts):
        raise ValueError("expected distinct, non-empty outcomes")
    mode = "staged" if len(parts) > 1 else "single" if parts else "direct"
    touches = signals(impact, declared)
    level = max((TOUCHES[t][0] for t in touches), default=0)
    checks = {"accept:" + c.strip(): c.strip() for c in criteria}
    if len(checks) != len(criteria):
        raise ValueError("duplicate criterion: give each acceptance check a distinct description")
    for touch in touches:
        checks.update({key: CHECKS[key] for key in TOUCHES[touch][1]})
    modules = impact["modules"]
    if modules.get("direct") and modules.get("issues"):
        checks["dependency-review"] = "依赖声明未完全解析，按当前任务查证实际消费者和回归范围"
        level = max(level, 1)
    for key, row in results.items():
        if (
            key not in checks
            or not isinstance(row, dict)
            or row.get("status") not in ("passed", "failed", "blocked")
            or not isinstance(row.get("evidence"), str)
            or not row["evidence"].strip()
        ):
            raise ValueError("unknown check or invalid status/evidence")
    pending = [key for key in checks if key not in results]
    failed = [k for k, v in results.items() if v["status"] == "failed"]
    blocked = [k for k, v in results.items() if v["status"] == "blocked"]
    gaps = [
        i
        for i in impact["issues"]
        if i.startswith(("paths.", "manifest.", "config.", "git.", "modules.")) and i != "config.unadopted"
    ]
    incomplete = bool(gaps) or not (impact["paths"] or impact["features"])
    if questions:
        action = "clarify"
    elif not criteria:
        action = "define"
    elif failed and explicit_paths and impact["paths"] and gaps == ["modules.scan_limit"]:
        action = "repair"
    elif incomplete:
        action = "inspect"
    elif failed:
        action = "repair"
    elif pending:
        action = "verify"
    elif blocked:
        action = "blocked"
    else:
        action = "review"
    return {
        "level": f"L{level}" if not incomplete or level else "unknown",
        "breakdown": {"mode": mode, "outcomes": parts},
        "touches": touches,
        "questions": questions,
        "checks": checks,
        "pending": pending,
        "failed": failed,
        "blocked": blocked,
        "nextAction": action,
        "impact": impact,
    }
