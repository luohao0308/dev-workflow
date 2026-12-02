"""Lightweight, fail-closed security guardrails over official standard CLIs.

Replaces bespoke container/HTTP/SSH control-plane code with a clean, universal
"Plan -> User Approval Ticket -> Single-Use Atomic Ledger -> Official CLI" wrapper
supporting standard ecosystem tools (`git`, `gh`, `glab`, `docker compose`, `kubectl`, `helm`).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

from dev_workflow.config import resolve_configuration
from dev_workflow.errors import ErrorCode, WorkflowError
from dev_workflow.primitives import (
    PORTABLE_ID_RE,
    SHA256_RE,
    atomic_write_bytes,
    dump_json_bytes,
    is_linked,
    load_json_object,
    parse_rfc3339,
    resolve_safe_path,
    sha256_file,
    utc_now_iso,
)

GRANT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}\Z")
FULL_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
FORBIDDEN_FLAGS = {
    "--force",
    "--force-with-lease",
    "--privileged",
    "--no-verify",
    "--insecure",
    "--insecure-skip-tls-verify",
}

SUPPORTED_ADAPTERS: dict[str, dict[str, Any]] = {
    "git-tag": {
        "domain": "release",
        "binary": "git",
        "description": "Create an immutable local annotated or lightweight tag on an exact verified commit SHA.",
    },
    "gh-release": {
        "domain": "release",
        "binary": "gh",
        "description": "Create a GitHub Release bound to an existing tag and exact target SHA via official GitHub CLI.",
    },
    "glab-release": {
        "domain": "release",
        "binary": "glab",
        "description": "Create a GitLab Release bound to an exact ref via official GitLab CLI.",
    },
    "docker-compose": {
        "domain": "deployment",
        "binary": "docker",
        "description": "Apply or roll back services using official `docker compose` with immutable artifact digests.",
    },
    "kubectl": {
        "domain": "deployment",
        "binary": "kubectl",
        "description": "Update or roll back Kubernetes workloads with explicit `--context` and `--namespace`.",
    },
    "helm": {
        "domain": "deployment",
        "binary": "helm",
        "description": "Run atomic Helm release upgrades or rollbacks with explicit `--kube-context` and `--namespace`.",
    },
}


def guardrail_status() -> dict[str, Any]:
    """Return machine-readable status of standard CLI guardrail adapters."""
    return {
        "schemaVersion": 2,
        "mode": "standard-cli-guardrail",
        "defaultExecutionAvailable": False,
        "requiresExplicitUserTicket": True,
        "adapters": {
            name: {
                "domain": meta["domain"],
                "binary": meta["binary"],
                "description": meta["description"],
            }
            for name, meta in SUPPORTED_ADAPTERS.items()
        },
    }


def _verify_clean_git_head(repo_root: Path, expected_sha: str | None) -> str:
    try:
        top = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()
        if Path(top).resolve() != repo_root.resolve():
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "--repo must be the exact Git top-level directory")
        branch = subprocess.run(
            ["git", "-C", str(repo_root), "symbolic-ref", "--quiet", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        if branch.startswith("codex/"):
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "codex/* temporary branches cannot be used for release/deploy")
        head_sha = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()
        status_out = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--",
                ".",
                ":(exclude).dev-workflow",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()
    except WorkflowError:
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkflowError(ErrorCode.GUARD_REJECTED, "Git repository state could not be verified") from exc

    if status_out:
        raise WorkflowError(ErrorCode.GUARD_REJECTED, "Working tree is dirty; commit or stash changes before release/deploy")
    if expected_sha is not None and head_sha != expected_sha:
        raise WorkflowError(
            ErrorCode.GUARD_REJECTED,
            f"Repository HEAD ({head_sha[:12]}) does not match planned SHA ({expected_sha[:12]})",
        )
    return head_sha


def _validate_command_tokens(tokens: list[str]) -> None:
    if not tokens:
        raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "Command token list cannot be empty")
    for token in tokens:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in token):
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "Command arguments cannot contain control characters")
        flag_name = token.split("=", 1)[0]
        if flag_name in FORBIDDEN_FLAGS or token in ("-f",):
            raise WorkflowError(ErrorCode.GUARD_REJECTED, f"Destructive or unsafe CLI flag refused: {token}")


def build_guarded_command(
    *,
    repo: Path,
    adapter: str,
    plan_path: Path,
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    """Validate plan, configuration, and repository state, returning the verified CLI spec."""
    root = repo.resolve()
    if adapter not in SUPPORTED_ADAPTERS:
        raise WorkflowError(
            ErrorCode.INVALID_ARGUMENTS,
            f"Unsupported adapter: {adapter!r}. Choose from {', '.join(SUPPORTED_ADAPTERS)}",
        )
    meta = SUPPORTED_ADAPTERS[adapter]
    resolved_cfg = resolve_configuration(root)
    if resolved_cfg["errors"]:
        raise WorkflowError(
            ErrorCode.INVALID_CONFIG,
            "Adopted workflow.config.json is required before guarded release/deploy",
        )
    if any(w["code"] == "config.drift" for w in resolved_cfg["warnings"]):
        raise WorkflowError(
            ErrorCode.INVALID_CONFIG,
            "workflow.config.json has unsynced drift; run `workflow_config.py sync` first",
        )

    rel_plan = plan_path if not plan_path.is_absolute() else plan_path.resolve().relative_to(root)
    safe_plan = resolve_safe_path(root, rel_plan.as_posix(), field="plan")
    plan_obj = load_json_object(safe_plan, label="plan")
    plan_sha256 = sha256_file(safe_plan)
    extra = list(extra_args or [])
    _validate_command_tokens(["placeholder", *extra])

    if meta["domain"] == "release":
        if "release" not in resolved_cfg["capabilities"]:
            raise WorkflowError(ErrorCode.POLICY_VIOLATION, "Capability `release` is not enabled in workflow.config.json")
        if plan_obj.get("kind") != "release-preparation" or plan_obj.get("schemaVersion") != 1:
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "Release adapter requires a valid `release-preparation` plan")
        target_sha = plan_obj.get("targetSha")
        tag = plan_obj.get("tag")
        if not isinstance(target_sha, str) or not FULL_SHA_RE.fullmatch(target_sha):
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "Release plan is missing a full targetSha")
        if not isinstance(tag, str) or not tag:
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "Release plan has no tag (strategy may be `none` or `commit-sha`)")
        _verify_clean_git_head(root, plan_obj.get("headSha"))

        if adapter == "git-tag":
            cmd = ["git", "-C", str(root), "tag", tag, target_sha, *extra]
        elif adapter == "gh-release":
            cmd = ["gh", "release", "create", tag, "--target", target_sha, "--verify-tag", "--latest=false", *extra]
        else:
            cmd = ["glab", "release", "create", tag, "--ref", target_sha, *extra]
        environment = None
    else:
        deploy_caps = [c for c in resolved_cfg["capabilities"] if c.startswith("deployment:")]
        if not deploy_caps:
            raise WorkflowError(
                ErrorCode.POLICY_VIOLATION,
                "At least one `deployment:*` capability must be enabled in workflow.config.json",
            )
        if plan_obj.get("kind") != "deployment-plan" or plan_obj.get("schemaVersion") != 1:
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "Deployment adapter requires a valid `deployment-plan` JSON")
        if plan_obj.get("blocked") is True or plan_obj.get("blockers"):
            raise WorkflowError(
                ErrorCode.GUARD_REJECTED,
                f"Deployment plan has unresolved blockers: {plan_obj.get('blockers')}",
            )
        environment = plan_obj.get("environment")
        target_name = plan_obj.get("target")
        if not isinstance(environment, str) or not PORTABLE_ID_RE.fullmatch(environment):
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "Deployment plan has invalid environment")
        if not isinstance(target_name, str) or not PORTABLE_ID_RE.fullmatch(target_name):
            raise WorkflowError(ErrorCode.GUARD_REJECTED, "Deployment plan has invalid target")
        _verify_clean_git_head(root, plan_obj.get("headSha"))

        if adapter == "docker-compose":
            for arg in extra:
                if ":latest" in arg.lower():
                    raise WorkflowError(ErrorCode.GUARD_REJECTED, "Mutable `:latest` image tags are refused")
            cmd = ["docker", "compose", "--project-name", target_name, "up", "-d", "--remove-orphans", *extra]
        elif adapter == "kubectl":
            if not extra:
                raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "kubectl adapter requires explicit rollout/apply subcommand args")
            cmd = ["kubectl", f"--context={target_name}", *extra]
        else:
            if not extra:
                raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "helm adapter requires explicit release/chart args")
            cmd = ["helm", f"--kube-context={target_name}", "upgrade", "--install", "--atomic", *extra]

    _validate_command_tokens(cmd)
    return {
        "schemaVersion": 2,
        "adapter": adapter,
        "domain": meta["domain"],
        "repository": str(root),
        "planPath": safe_plan.relative_to(root).as_posix(),
        "planSha256": plan_sha256,
        "environment": environment,
        "command": cmd,
    }


def _consume_approval_ticket(
    root: Path,
    approval_path: Path,
    verified_spec: dict[str, Any],
) -> str:
    """Validate and atomically burn a single-use user approval ticket."""
    if is_linked(approval_path) or not approval_path.is_file():
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, f"Approval ticket missing or linked: {approval_path}")
    ticket = load_json_object(approval_path, label="approval ticket")
    grant_id = ticket.get("grantId")
    if not isinstance(grant_id, str) or not GRANT_ID_RE.fullmatch(grant_id):
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval.grantId is missing or invalid")
    if ticket.get("approvedBy") != "user":
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval.approvedBy must be 'user'")
    if ticket.get("repository") != verified_spec["repository"]:
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval.repository does not match target repository")
    if ticket.get("adapter") != verified_spec["adapter"]:
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval.adapter does not match requested adapter")
    if ticket.get("planSha256") != verified_spec["planSha256"]:
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval.planSha256 does not match verified plan digest")
    if verified_spec["environment"] is not None and ticket.get("environment") != verified_spec["environment"]:
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval.environment does not match deployment plan")
    if ticket.get("command") != verified_spec["command"]:
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval.command does not match exact verified CLI argv")

    expires_at = parse_rfc3339(ticket.get("expiresAt"), label="approval.expiresAt")
    now = datetime.now(timezone.utc)
    if expires_at <= now:
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval ticket has expired")
    if expires_at - now > timedelta(hours=24):
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "approval ticket expiry window cannot exceed 24 hours")

    approvals_dir = resolve_safe_path(root, ".dev-workflow/approvals")
    approvals_dir.mkdir(parents=True, exist_ok=True)
    lock_file = approvals_dir / "ledger.lock"
    ledger_file = approvals_dir / "consumed.json"
    try:
        fd = os.open(lock_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise WorkflowError(ErrorCode.LOCK_CONFLICT, "Approval ledger is locked by another process") from exc
    try:
        os.close(fd)
        consumed: dict[str, Any] = {"schemaVersion": 1, "grants": {}}
        if ledger_file.exists():
            consumed = load_json_object(ledger_file, label="consumed approvals ledger")
            if not isinstance(consumed.get("grants"), dict):
                raise WorkflowError(ErrorCode.EXECUTION_REFUSED, "Corrupted consumed approvals ledger")
        if grant_id in consumed["grants"]:
            raise WorkflowError(
                ErrorCode.EXECUTION_REFUSED,
                f"Single-use approval ticket {grant_id!r} has already been consumed",
            )
        consumed["grants"][grant_id] = {
            "consumedAt": utc_now_iso(),
            "adapter": verified_spec["adapter"],
            "planSha256": verified_spec["planSha256"],
        }
        atomic_write_bytes(ledger_file, dump_json_bytes(consumed))
    finally:
        lock_file.unlink(missing_ok=True)
    return grant_id


def _invoke_external_cli(command: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    """Execute verified official CLI command (`shell=False`) with bounded timeout."""
    return subprocess.run(
        command,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        shell=False,
        timeout=600,
    )


def execute_guarded_command(
    *,
    repo: Path,
    adapter: str,
    plan_path: Path,
    extra_args: list[str] | None = None,
    execute: bool = False,
    approval_path: Path | None = None,
) -> dict[str, Any]:
    """Preview (default) or execute an official CLI command after burning a single-use approval ticket."""
    spec = build_guarded_command(repo=repo, adapter=adapter, plan_path=plan_path, extra_args=extra_args)
    if not execute:
        return {
            **spec,
            "executed": False,
            "executionAvailable": False,
            "nextStep": "Review `command` and supply `--execute --approval <ticket.json>` approved by user.",
        }
    if approval_path is None:
        raise WorkflowError(
            ErrorCode.EXECUTION_REFUSED,
            "--execute requires an explicit single-use user `--approval <ticket.json>`",
        )
    root = repo.resolve()
    grant_id = _consume_approval_ticket(root, approval_path, spec)
    started_at = utc_now_iso()
    try:
        proc = _invoke_external_cli(spec["command"], cwd=root)
        exit_code = proc.returncode
        stdout_tail = proc.stdout[-4096:]
        stderr_tail = proc.stderr[-4096:]
    except (OSError, subprocess.SubprocessError) as exc:
        receipt = {
            **spec,
            "executed": True,
            "grantId": grant_id,
            "startedAt": started_at,
            "completedAt": utc_now_iso(),
            "status": "failed_to_invoke",
            "error": str(exc),
        }
        receipt_path = resolve_safe_path(root, f".dev-workflow/releases/receipts/{grant_id}.json")
        atomic_write_bytes(receipt_path, dump_json_bytes(receipt))
        raise WorkflowError(ErrorCode.EXECUTION_REFUSED, f"Official CLI invocation failed: {exc}") from exc

    receipt = {
        **spec,
        "executed": True,
        "grantId": grant_id,
        "startedAt": started_at,
        "completedAt": utc_now_iso(),
        "exitCode": exit_code,
        "status": "succeeded" if exit_code == 0 else "failed",
        "stdout": stdout_tail,
        "stderr": stderr_tail,
    }
    receipt_path = resolve_safe_path(root, f".dev-workflow/releases/receipts/{grant_id}.json")
    atomic_write_bytes(receipt_path, dump_json_bytes(receipt))
    if exit_code != 0:
        raise WorkflowError(
            ErrorCode.EXECUTION_REFUSED,
            f"Official CLI exited with code {exit_code}; grant {grant_id!r} is consumed and not refunded.",
            details={"receipt": receipt_path.relative_to(root).as_posix(), "exitCode": exit_code},
        )
    return {
        **receipt,
        "receiptPath": receipt_path.relative_to(root).as_posix(),
    }
