"""Small distribution-owned lessons. No target file, user directory or network access."""

from __future__ import annotations

import hashlib
import json
import re

from workflow_plan import TOUCHES, parse_results

# A change here travels through the same review and versioning as Core.
LESSONS: tuple[dict, ...] = (
    {
        "id": "zero-is-a-value",
        "touches": ["bug", "cross-module"],
        "when": "消费者为上游返回值设置默认值，零或假值有业务含义",
        "symptom": "上游单测通过，调用方仍将合法值替换为默认值",
        "practice": "按契约显式区分缺失值与合法零值，检查每个消费点",
        "verify": "分别输入缺失、零和普通值，验证最终用户可见结果",
    },
    {
        "id": "boundary-order",
        "touches": ["feature"],
        "when": "阈值判断和数值变换同时存在",
        "symptom": "在不同步骤判定阈值会产生不同结果",
        "practice": "查证先后顺序和等号归属，缺少依据时用一个会改变结果的例子确认",
        "verify": "覆盖恰好等于阈值、两侧相邻值和变换后跨过阈值的输入",
    },
    {
        "id": "consumer-compatibility",
        "touches": ["contract"],
        "when": "变更字段或默认语义，且生产者与消费者可独立升级",
        "symptom": "同版本联测通过，混合版本下字段丢失或读取错误",
        "practice": "核对兼容窗口和升级顺序，区分字段缺失与显式空值",
        "verify": "在允许的版本组合上用固定样例回归消费者，验证不兼容输入的失败方式",
    },
)
FIELDS = {"id", "touches", "when", "symptom", "practice", "verify"}
# Reject common identifiers and command-like text. Editorial review is still required.
PRIVATE = re.compile(
    r"[/\\@:`$=<>]|(?:password|secret|token|cookie|bearer|api[_-]?key)|"
    r"(?:[a-z0-9-]+\.)+[a-z]{2,}\b|(?:\d{1,3}\.){3}\d{1,3}|[a-z0-9_]{24}",
    re.I,
)


def validate(card: dict) -> None:
    if (
        set(card) != FIELDS
        or not isinstance(card["id"], str)
        or not re.fullmatch("[a-z][a-z0-9-]{2,47}", card["id"])
    ):
        raise ValueError("invalid fields or lesson ID")
    tags = card["touches"]
    if (
        not isinstance(tags, list)
        or not tags
        or not all(isinstance(t, str) and t in TOUCHES for t in tags)
        or len(set(tags)) != len(tags)
    ):
        raise ValueError("invalid or duplicate touch")
    for k in FIELDS - {"touches"}:
        value = card[k]
        if (
            not isinstance(value, str)
            or not value.strip()
            or not value.isprintable()
            or len(value) > 160
            or PRIVATE.search(value)
        ):
            raise ValueError("remove identifying details or invalid text")


def candidate(raw: str) -> dict:
    if len(raw.encode()) > 16384:
        raise ValueError("candidate too large")
    try:
        card = parse_results(raw)
    except (ValueError, RecursionError):
        raise ValueError("expected a single JSON object with unique fields") from None
    validate(card)
    if any(row["id"] == card["id"] for row in LESSONS):
        raise ValueError("lesson ID already registered")
    canonical = json.dumps(card, sort_keys=True, separators=(",", ":")).encode()
    return {"status": "needs_review", "sha256": hashlib.sha256(canonical).hexdigest()}


def select(touches: list[str]) -> list[dict]:
    if set(touches).difference(TOUCHES):
        raise ValueError("unknown touch")
    return [row for row in LESSONS if set(row["touches"]).issubset(touches)][:3]
