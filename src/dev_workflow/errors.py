"""Structured domain exceptions and error codes.

Follows Google Python engineering conventions:
- Preserve exception chains internally (`raise WorkflowError(...) from exc`) so root
  causes and stack traces are never swallowed during debugging or testing.
- Expose stable, machine-readable `ErrorCode` identifiers for CLI JSON outputs and
  cross-boundary diagnostics without leaking sensitive runtime payloads.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
from typing import Any


class ErrorCode(str, Enum):
    """Machine-readable error codes across dev-workflow components."""

    INVALID_ARGUMENTS = "workflow.invalid_arguments"
    INVALID_DISTRIBUTION = "workflow.invalid_distribution"
    INVALID_VERSION = "workflow.invalid_version"
    UNSAFE_PATH = "workflow.unsafe_path"
    INVALID_JSON = "workflow.invalid_json"
    INVALID_MANIFEST = "workflow.invalid_manifest"
    INVALID_CONFIG = "workflow.invalid_config"
    POLICY_VIOLATION = "workflow.policy_violation"
    GUARD_REJECTED = "workflow.guard_rejected"
    LOCK_CONFLICT = "workflow.lock_conflict"
    UPGRADE_CONFLICT = "workflow.upgrade_conflict"
    INSTALL_CONFLICT = "workflow.install_conflict"
    UNINSTALL_CONFLICT = "workflow.uninstall_conflict"
    CATALOG_INVALID = "workflow.catalog_invalid"
    EXECUTION_REFUSED = "workflow.execution_refused"


class WorkflowError(Exception):
    """Base structured error with stable code, human message, and exit status."""

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        *,
        field: str | None = None,
        exit_code: int = 1,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field
        self.exit_code = exit_code
        self.details: dict[str, Any] = dict(details) if details else {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code.value,
            "message": self.message,
        }
        if self.field is not None:
            payload["field"] = self.field
        if self.details:
            payload["details"] = self.details
        return payload
