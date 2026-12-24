"""Local, advisory lookup. Never treat a reference as proof of current behaviour."""

from __future__ import annotations

import json
import re
import subprocess
from itertools import zip_longest
from pathlib import Path

from workflow_config import resolve_configuration, safe_path
from workflow_dependencies import dependency_impact
from workflow_resume import PRIVATE, read
from workflow_search import matches_variant, query_phrases

CATALOG = "docs/development/ai/feature-catalog.json"
DOCUMENTS = {
    "summary": "docs/PROJECT-SUMMARY.md",
    "modules": "docs/architecture/MODULES.md",
    "decisions": "docs/architecture/DECISIONS.md",
    "tasks": "docs/TASKS.md",
}
FIELDS = ("code_paths", "spec_paths", "test_paths")
LIMIT = 128
FEATURE_LIMIT = 16


def changes(root: Path, issues: list[str]) -> list[str]:
    # -z avoids parsing quoted paths. Show both ends of a rename as deletion/addition.
    try:
        result = subprocess.check_output(
            [
                "git",
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "status",
                "--porcelain=v1",
                "--no-renames",
                "-z",
                "-uall",
                "--ignore-submodules=all",
                "--",
                ".",
            ],
            cwd=root,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        prefix = (
            subprocess.check_output(
                ["git", "rev-parse", "--show-prefix"], cwd=root, stderr=subprocess.DEVNULL, timeout=5
            )
            .decode()
            .rstrip("\n")
        )
        return [item[3:].removeprefix(prefix) for item in result.decode().split("\0") if item]
    except (OSError, subprocess.SubprocessError, UnicodeError):
        issues.append("git.unavailable")
        return []


def valid_path(root: Path, name: str) -> bool:
    if not name or PRIVATE.search(name) or ":" in name or any(p.startswith(".") for p in name.split("/")):
        return False
    try:
        return safe_path(root, name) != root
    except (ValueError, OSError, RuntimeError):
        return False


def catalog(root: Path, issues: list[str]) -> list[dict]:
    try:
        obj = json.loads(read(root, CATALOG, 2**21))
        if (
            not isinstance(obj, dict)
            or obj.get("schema_version") != 1
            or not isinstance(obj.get("items"), list)
        ):
            raise ValueError
        items = []
        for item in obj["items"]:
            if not isinstance(item, dict) or item.get("level") not in ("domain", "capability", "feature"):
                raise ValueError
            if item["level"] != "feature":
                continue
            if not all(isinstance(item.get(k), str) and item[k] for k in ("id", "name")):
                raise ValueError
            for key in (*FIELDS, "keywords", "known_gaps", "task_ids", "acceptance_criteria"):
                values = item.get(key, [])
                if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                    raise ValueError
                if key in FIELDS:
                    allowed = [v for v in values if valid_path(root, v)]
                    if len(allowed) != len(values):
                        issues.append("catalog.excluded_paths")
                    item[key] = allowed
            items.append(item)
        return items
    except (ValueError, OSError, RecursionError):
        issues.append("catalog.invalid" if (root / CATALOG).exists() else "catalog.missing")
        return []


def references(root: Path, docs: dict, terms: set[str], issues: list[str]) -> list[dict]:
    if not terms:
        return []
    pattern = re.compile(
        r"(?<![\w./-])(?:" + "|".join(re.escape(t) for t in sorted(terms)) + r")(?![\w.-])", re.I | re.ASCII
    )
    sources: list[list[dict]] = []
    for key, default in DOCUMENTS.items():
        name = docs.get(key, default)
        try:
            if not name.endswith(".md"):
                raise ValueError
            lines = read(root, name, 262144).decode("utf-8-sig").splitlines()
        except (ValueError, OSError):
            if key in docs or (root / name).exists():
                issues.append(key + ".unreadable")
            continue
        found: list[dict] = []
        sources.append(found)
        kind = key
        for number, line in enumerate(lines, 1):
            if key == "tasks" and line.startswith("## "):
                kind = "debt" if line.startswith(("## 技术债", "## Technical Debt")) else key
            if "<!--" not in line and pattern.search(line):
                if len(found) >= 24:
                    issues.append("references.truncated")
                    break
                found.append({"kind": kind, "path": name, "line": number, "excerpt": line[:240]})
    # Give each authoritative document a chance before spending the 24-line budget.
    rows = [row for group in zip_longest(*sources) for row in group if row]
    if len(rows) > 24:
        issues.append("references.truncated")
    return rows[:24]


def scope_hints(root: Path, paths: set[str], issues: list[str]) -> list[dict]:
    """Surface project-owned path constraints before heuristic test matches."""
    if not paths:
        return []
    try:
        lines = read(root, "AGENTS.md", 262144).decode("utf-8-sig").splitlines()
    except (ValueError, OSError):
        issues.append("project.rules_unavailable")
        return []
    prefixes = {str(parent) + "/" for item in paths for parent in Path(item).parents if parent.parts}
    hints: list[dict] = []
    in_core = False
    for number, line in enumerate(lines, 1):
        if "<!-- AI-WORKFLOW:CORE:START -->" in line:
            in_core = True
        if "<!-- AI-WORKFLOW:CORE:END -->" in line:
            in_core = False
        if in_core or "<!--" in line:
            continue
        if any(ref in paths or ref in prefixes for ref in re.findall(r"`([^`]+)`", line)):
            if len(hints) >= 6:
                issues.append("project.rules_truncated")
                break
            hints.append({"path": "AGENTS.md", "line": number, "excerpt": line[:240]})
    return hints


def test_candidates(root: Path, paths: list[str], files: list[str]) -> list[str]:
    names: set[str] = set()
    for name in paths:
        path = Path(name)
        if path.suffix == ".py":
            names.update((f"test_{path.name}", f"{path.stem}_test.py"))
        elif path.suffix == ".go":
            names.add(f"{path.stem}_test.go")
        elif path.suffix in (".ts", ".tsx", ".js", ".jsx"):
            names.update(f"{path.stem}.{kind}{path.suffix}" for kind in ("test", "spec"))
    return [f for f in files if Path(f).name in names and valid_path(root, f)][:12]


def knowledge(
    root: Path, modules: list[dict], paths: list[str], query: str, files: list[str] | None = None
) -> dict:
    issues: list[str] = []
    if not paths and not query:
        paths = changes(root, issues)
    if len(paths) > LIMIT:
        issues.append("paths.truncated")
    scoped = sorted({p for p in paths[:LIMIT] if valid_path(root, p)})
    if len(scoped) != len(set(paths[:LIMIT])):
        issues.append("paths.excluded")
    config = resolve_configuration(root)
    issues.extend(i["code"] for i in config["errors"] + config["warnings"])
    if config["errors"] and config["source"] != "unadopted":
        return {
            "paths": scoped,
            "query": query,
            "features": [],
            "modules": {},
            "references": [],
            "review": [],
            "issues": issues,
        }
    docs = config["config"].get("documents", {}) if config["source"] == "project" else {}
    terms = {query} if query else set()
    features: list[dict] = []
    review = set()
    seeds = set(scoped)
    literal, variants = query_phrases(query)
    folded = query.casefold()
    direct: list[tuple[dict, set[str]]] = []
    related: list[tuple[dict, set[str]]] = []
    for item in catalog(root, issues):
        labels = (item["name"], *item.get("keywords", []))
        by_name = folded and (
            folded in {v.casefold() for v in (item["id"], *item.get("task_ids", []))}
            or any(folded in v.casefold() for v in labels)
            or (literal != query and any(literal in v for v in labels))
        )
        matches = {
            p
            for key in FIELDS
            for p in item.get(key, [])
            if any(path == p or path.startswith(p.rstrip("/") + "/") for path in scoped)
        }
        if by_name or matches:
            direct.append((item, matches))
            if len(direct) > FEATURE_LIMIT:
                break
        elif len(related) <= FEATURE_LIMIT and matches_variant(variants, labels):
            related.append((item, matches))
    # Literal and path matches have first claim on the limited feature budget.
    for item, matches in direct + related:
        if len(features) >= FEATURE_LIMIT:
            issues.append("features.truncated")
            break
        terms.add(item["id"])
        terms.update(item.get("task_ids", [])[:8])
        seeds.update(item.get("code_paths", [])[:16])
        review.add(CATALOG)
        for key in ("spec_paths", "test_paths"):
            review.update(item.get(key, [])[:16])
        features.append(
            {
                **{k: item[k] for k in ("id", "name", "implementation_status", "maturity") if k in item},
                **{k: item.get(k, [])[:8] for k in (*FIELDS, "known_gaps", "acceptance_criteria")},
                "matchedPaths": sorted(matches)[:8],
            }
        )
    impact = dependency_impact(root, modules, sorted(seeds))
    # A documented module may have no language manifest of its own.
    terms.update(str(parent) for path in seeds for parent in Path(path).parents if len(parent.parts) >= 2)
    terms.update(seeds)
    terms.update(impact["direct"])
    terms.update(impact["consumers"])
    refs = references(root, docs, {t for t in terms if 0 < len(t) <= 256 and t != "."}, issues)
    review.update(r["path"] for r in refs)
    if any(
        Path(p).name in ("package.json", "pyproject.toml", "go.mod", "Cargo.toml", "pom.xml")
        for p in scoped
    ):
        review.add(docs.get("summary", DOCUMENTS["summary"]))
    candidates = test_candidates(root, scoped, files or []) if not features else []
    review.update(candidates)
    if not features and (scoped or query):
        issues.append("features.unmapped")
    if len(review) > LIMIT:
        issues.append("review.truncated")
    return {
        "paths": scoped,
        "query": query,
        "scopeHints": scope_hints(root, seeds, issues),
        "features": features,
        "testCandidates": candidates,
        "modules": impact,
        "references": refs,
        "review": sorted(review)[:LIMIT],
        "issues": sorted(set(issues)),
    }
