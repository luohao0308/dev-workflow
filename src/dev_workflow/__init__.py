"""dev-workflow: Universal AI collaboration governance and delivery guardrails."""

from __future__ import annotations

from pathlib import Path

from dev_workflow.errors import ErrorCode, WorkflowError
from dev_workflow.primitives import SEMVER_RE, is_linked


def find_distribution_root(override: Path | None = None) -> Path:
    """Return the validated dev-workflow distribution root directory."""
    package = Path(__file__).resolve().parent
    bundled = package / "_assets"
    root = (override or (bundled if bundled.is_dir() else package.parents[1])).resolve()
    if not (root / "VERSION").is_file() or not (root / "core").is_dir():
        raise WorkflowError(
            ErrorCode.INVALID_DISTRIBUTION,
            f"Not a valid dev-workflow distribution root: {root}",
        )
    return root


def read_distribution_version(dist_root: Path | None = None) -> str:
    """Read and validate the SemVer string in VERSION."""
    root = find_distribution_root(dist_root)
    version_path = root / "VERSION"
    if is_linked(version_path) or not version_path.is_file():
        raise WorkflowError(
            ErrorCode.INVALID_DISTRIBUTION,
            f"VERSION file is missing or linked: {version_path}",
        )
    value = version_path.read_text(encoding="utf-8").strip()
    if not SEMVER_RE.fullmatch(value):
        raise WorkflowError(
            ErrorCode.INVALID_VERSION,
            f"Invalid distribution VERSION: {value!r}",
            field="VERSION",
        )
    return value


__all__ = [
    "ErrorCode",
    "WorkflowError",
    "find_distribution_root",
    "read_distribution_version",
]
