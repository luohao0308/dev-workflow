"""Bounded Chinese phrase matching for catalog and impact queries."""

from __future__ import annotations

import re
from collections.abc import Iterable


def query_phrases(query: str) -> tuple[str, tuple[str, ...]]:
    """Return the literal query and optional two-part swaps of intact Han phrases."""
    words = query.split()
    text = "".join(words)
    if not re.fullmatch(r"[\u3400-\u4dbf\u4e00-\u9fff]{4,24}", text):
        return query, ()
    if len(words) == 2 and min(map(len, words)) >= 2:
        return text, (words[1] + words[0],)
    if len(words) != 1:
        return query, ()
    return text, tuple(text[i:] + text[:i] for i in range(2, len(text) - 1))


def matches_variant(variants: tuple[str, ...], labels: Iterable[str]) -> bool:
    """Require the entire variant in a single name or alias, never across fields."""
    return bool(variants) and any(phrase in label for label in labels for phrase in variants)
