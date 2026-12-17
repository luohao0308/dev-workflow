"""Local dependency candidates from declared package names, without running project tools."""

from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from pathlib import Path

from workflow_resume import MAX_BYTES, read

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    tomllib = None  # type: ignore[assignment]


def _python_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _declarations(raw: str, manifest: str) -> tuple[str, set[str]]:
    refs: set[str] = set()
    if manifest == "package.json":
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            table = data.get(key, {})
            if not isinstance(table, dict):
                raise ValueError
            refs.update(k for k, v in table.items() if isinstance(v, str) and not v.startswith("npm:"))
        name = data.get("name", "")
        if not isinstance(name, str):
            raise ValueError
        return name, refs

    if tomllib is None:
        raise ImportError
    project = tomllib.loads(raw).get("project", {})
    if not isinstance(project, dict):
        raise ValueError
    name = project.get("name", "")
    dependencies = project.get("dependencies", [])
    if not isinstance(name, str) or not isinstance(dependencies, list):
        raise ValueError
    for spec in dependencies:
        match = re.match(r"^\s*([a-zA-Z0-9][a-zA-Z0-9._-]*)(?=\s|$|[\[<>=!~@;(])", spec)
        if not match:
            raise ValueError
        refs.add(_python_name(match[1]))
    return _python_name(name), refs


def dependency_impact(root: Path, modules: list[dict], paths: list[str]) -> dict:
    """Match the nearest owning module, then walk reverse edges once per affected directory."""
    owners = {m["cwd"] for m in modules}
    direct = set()
    for path in paths:
        for directory in (Path(path), *Path(path).parents):
            if directory.as_posix() in owners:
                direct.add(directory.as_posix())
                break
    issues: set[str] = set()
    providers: dict[tuple[str, str], set[str]] = defaultdict(set)
    references = []
    for module in modules:
        cwd, source = module["cwd"], module["source"]
        manifest = Path(source).name
        if manifest not in ("package.json", "pyproject.toml"):
            issues.add(f"dependency.unsupported:{source}")
            continue
        try:
            raw = read(root, source, MAX_BYTES).decode("utf-8-sig")
            name, refs = _declarations(raw, manifest)
        except ImportError:
            issues.add("dependency.tomllib_missing")
            continue
        except (OSError, ValueError, TypeError, RecursionError):
            issues.add(f"dependency.unverified:{source}")
            continue
        if name:
            providers[manifest, name].add(cwd)
        references.append((cwd, source, manifest, refs))

    reverse: dict[str, list[dict]] = defaultdict(list)
    for cwd, source, manifest, refs in references:
        for ref in sorted(refs):
            matches = providers.get((manifest, ref))
            if not matches:
                continue
            if len(matches) > 1:
                issues.add(f"dependency.duplicate:{manifest}:{ref}")
                continue
            provider = next(iter(matches))
            if provider != cwd:
                reverse[provider].append(
                    dict(consumer=cwd, provider=provider, source=source, dependency=ref)
                )

    queue = deque(sorted(direct))
    seen = direct.copy()
    edges = []
    while queue:
        for edge in reverse.get(queue.popleft(), []):
            edges.append(edge)
            consumer = edge["consumer"]
            if consumer not in seen:
                seen.add(consumer)
                queue.append(consumer)
    return dict(direct=sorted(direct), consumers=sorted(seen - direct), edges=edges, issues=sorted(issues))
