"""Unified cross-platform engine for workflow installation, auditing, and uninstallation.

Replaces over 5,600 lines of duplicated Bash (`install.sh`, `audit.sh`, `uninstall.sh`)
and PowerShell (`install.ps1`, `audit.ps1`, `uninstall.ps1`) scripts with one typed,
single-source-of-truth Python module while preserving 100% CLI and manifest compatibility.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dev_workflow import find_distribution_root, read_distribution_version
from dev_workflow.config import CAPABILITY_PACKS, run_config_action
from dev_workflow.context_budget import check_context_budget
from dev_workflow.errors import ErrorCode, WorkflowError
from dev_workflow.lock import LifecycleLock, pending_upgrades
from dev_workflow.primitives import (
    CORE_BLOCK_END,
    CORE_BLOCK_START,
    EXCLUDE_BLOCK_END,
    EXCLUDE_BLOCK_START,
    PACK_NAME_RE,
    SEMVER_RE,
    SHA256_RE,
    UTC_TIMESTAMP_RE,
    atomic_write_bytes,
    ensure_utf8_stdio,
    escape_git_exclude_path,
    extract_core_block,
    is_linked,
    load_json_object,
    normalize_relpath,
    parse_header_field,
    remove_core_block,
    resolve_safe_path,
    sha256_bytes,
    sha256_file,
    update_managed_exclude_block,
    utc_now_iso,
    validate_managed_exclude_block,
    walk_overlay_files,
)

VALID_ACTIONS = {"created", "preserved", "legacy", "appended", "managed-block"}
VALID_MODES = {"manual", "auto"}
VALID_ACTORS = {"user", "ai"}
VALID_ONBOARDING = {"pending", "ready", "blocked"}
VALID_POLICY_ORIGINS = {"default", "user", "migration", "codex", "legacy"}
PLACEHOLDER_RE = re.compile(r"YYYY-MM-DD|待初始化|<!--\s*(?:填写|path|command|repo/path)")
CORE_REFERENCE = "docs/WORKFLOW-CORE-REFERENCE.md"
SHARED_AUDIT_PATHS = {
    "AGENTS.md": "core",
    "docs/TASKS.md": "core",
    "docs/working-context/TEMPLATE.md": "delivery",
    "docs/工作日志/TEMPLATE.md": "delivery",
}


@dataclass(frozen=True)
class GitExcludeContext:
    available: bool
    repo_root: Path | None = None
    exclude_path: Path | None = None
    target_prefix: str = ""


def _git_query(cwd: Path, *args: str) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        return proc.returncode, proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def detect_git_exclude(target_root: Path) -> GitExcludeContext:
    """Resolve Git repository root, `info/exclude` path (worktree-aware), and target prefix."""
    code, repo_str = _git_query(target_root, "rev-parse", "--show-toplevel")
    if code != 0 or not repo_str:
        return GitExcludeContext(available=False)
    code, git_path = _git_query(target_root, "rev-parse", "--git-path", "info/exclude")
    if code != 0 or not git_path:
        return GitExcludeContext(available=False)
    raw_exclude = Path(git_path)
    exclude_path = raw_exclude if raw_exclude.is_absolute() else (target_root / raw_exclude).resolve()
    _, prefix = _git_query(target_root, "rev-parse", "--show-prefix")
    return GitExcludeContext(
        available=True,
        repo_root=Path(repo_str).resolve(),
        exclude_path=exclude_path,
        target_prefix=prefix.rstrip("/"),
    )


def _exclude_pattern_for(ctx: GitExcludeContext, rel_path: str) -> str:
    trailing = "/" if rel_path.endswith("/") else ""
    body = rel_path.rstrip("/")
    escaped_rel = escape_git_exclude_path(body) + trailing
    if ctx.target_prefix:
        escaped_prefix = escape_git_exclude_path(ctx.target_prefix)
        return f"/{escaped_prefix}/{escaped_rel}"
    return f"/{escaped_rel}"


def build_managed_exclude_patterns(
    ctx: GitExcludeContext,
    installed_packs: list[str],
    inventory: list[dict[str, Any]],
) -> list[str]:
    """Build deterministic Git `info/exclude` patterns for local workflow files."""
    patterns: list[str] = [
        _exclude_pattern_for(ctx, ".dev-workflow/"),
        _exclude_pattern_for(ctx, "docs/project-memory/"),
    ]
    if "delivery" in installed_packs:
        patterns.append(_exclude_pattern_for(ctx, "docs/working-context/"))
        patterns.append(_exclude_pattern_for(ctx, "docs/工作日志/"))
    for entry in sorted(inventory, key=lambda item: item["path"]):
        if entry["action"] != "created":
            continue
        rel = entry["path"]
        if rel.startswith("docs/operations/runbooks/"):
            continue
        pattern = _exclude_pattern_for(ctx, rel)
        if pattern not in patterns:
            patterns.append(pattern)
    return patterns


def list_available_packs(dist_root: Path) -> list[str]:
    """Return sorted pack directory names under `packs/`."""
    packs_dir = dist_root / "packs"
    if is_linked(packs_dir) or not packs_dir.is_dir():
        raise WorkflowError(ErrorCode.INVALID_DISTRIBUTION, f"Packs directory missing: {packs_dir}")
    names: list[str] = []
    for child in sorted(packs_dir.iterdir(), key=lambda p: p.name):
        if child.name == ".DS_Store":
            continue
        if is_linked(child):
            raise WorkflowError(ErrorCode.UNSAFE_PATH, f"Linked pack directory refused: {child}")
        if child.is_dir():
            names.append(child.name)
    return names


def render_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Format `manifest.json` cleanly while keeping file inventory rows compact on single lines."""
    def nested_json(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, indent=2).replace("\n", "\n  ")

    lines: list[str] = ["{"]
    lines.append(f'  "schemaVersion": {json.dumps(manifest["schemaVersion"])},')
    if "upgradeState" in manifest and manifest["upgradeState"] is not None:
        lines.append(f'  "upgradeState": {nested_json(manifest["upgradeState"])},')
    lines.append(f'  "managedBy": {json.dumps(manifest["managedBy"])},')
    lines.append(f'  "workflowVersion": {json.dumps(manifest["workflowVersion"])},')

    packs = manifest["installedPacks"]
    if packs:
        packs_inner = ",\n".join(f"    {json.dumps(p)}" for p in packs)
        lines.append(f'  "installedPacks": [\n{packs_inner}\n  ],')
    else:
        lines.append('  "installedPacks": [],')

    caps = manifest["enabledCapabilities"]
    if caps:
        caps_inner = ",\n".join(f"    {json.dumps(c)}" for c in caps)
        lines.append(f'  "enabledCapabilities": [\n{caps_inner}\n  ],')
    else:
        lines.append('  "enabledCapabilities": [],')

    if "projectConfiguration" in manifest and manifest["projectConfiguration"] is not None:
        lines.append(f'  "projectConfiguration": {nested_json(manifest["projectConfiguration"])},')

    lines.append(f'  "gitPolicy": {nested_json(manifest["gitPolicy"])},')

    files = sorted(manifest["files"], key=lambda item: item["path"])
    lines.append('  "files": [')
    for idx, item in enumerate(files):
        comma = "," if idx + 1 < len(files) else ""
        compact_obj = (
            "{"
            f'"path":{json.dumps(item["path"], ensure_ascii=False)},'
            f'"source":{json.dumps(item["source"], ensure_ascii=False)},'
            f'"action":{json.dumps(item["action"], ensure_ascii=False)},'
            f'"installedSha256":{json.dumps(item.get("installedSha256"), ensure_ascii=False)}'
            "}"
        )
        lines.append(f"    {compact_obj}{comma}")
    lines.append("  ],")
    lines.append(f'  "installedAt": {json.dumps(manifest["installedAt"])},')
    lines.append(f'  "updatedAt": {json.dumps(manifest["updatedAt"])},')
    ob = manifest["onboarding"]
    lines.append('  "onboarding": {')
    lines.append(f'    "status": {json.dumps(ob["status"])},')
    lines.append(f'    "lastAuditAt": {json.dumps(ob.get("lastAuditAt"))}')
    lines.append("  }")
    lines.append("}")
    return ("\n".join(lines) + "\n").encode("utf-8", errors="backslashreplace")


def _parse_csv_packs(raw_values: list[str], flag_label: str) -> list[str]:
    joined = ",".join(raw_values)
    items = [part.strip() for part in joined.split(",") if part.strip()]
    if not items:
        raise WorkflowError(
            ErrorCode.INVALID_ARGUMENTS,
            f"{flag_label} 需要至少一个流程包名称",
            exit_code=2,
        )
    return list(dict.fromkeys(items))


def _validate_policy_struct(policy: Any, *, schema_version: int) -> list[str]:
    errors: list[str] = []
    if not isinstance(policy, dict):
        return ["manifest 缺少有效的 gitPolicy 对象。"]
    ops = [("push", "pushMode", "pushActor"), ("merge", "mergeMode", "mergeActor")]
    if schema_version >= 4:
        ops.append(("pullRequest", "pullRequestMode", "pullRequestActor"))
    for label, m_key, a_key in ops:
        mode = policy.get(m_key)
        actor = policy.get(a_key)
        if mode not in VALID_MODES:
            errors.append(f"manifest gitPolicy.{m_key} 无效：{mode!r}")
        if actor not in VALID_ACTORS:
            errors.append(f"manifest gitPolicy.{a_key} 无效：{actor!r}")
        if mode == "auto" and actor != "ai":
            errors.append(f"manifest gitPolicy 中 {label} 的 auto 模式必须搭配 ai 角色。")
    if schema_version >= 4:
        for t_field in ("pullRequestRequired", "ciRequired"):
            if policy.get(t_field) is not True:
                errors.append(f"manifest gitPolicy.{t_field} 必须为 true。")
        for f_field in ("forcePushAllowed", "deleteAllowed"):
            if policy.get(f_field) is not False:
                errors.append(f"manifest gitPolicy.{f_field} 必须为 false。")
        if policy.get("privilegedOperationsDefault") != "deny":
            errors.append("manifest gitPolicy.privilegedOperationsDefault 必须为 deny。")
        changed_at = policy.get("policyChangedAt")
        if not isinstance(changed_at, str) or not UTC_TIMESTAMP_RE.fullmatch(changed_at):
            errors.append("manifest gitPolicy.policyChangedAt 格式无效。")
        changed_by = policy.get("policyChangedBy")
        if not isinstance(changed_by, str) or changed_by not in VALID_POLICY_ORIGINS:
            errors.append("manifest gitPolicy.policyChangedBy 无效。")
    return errors


def _run_upgrade_check_if_present(
    source_root: Path,
    target_root: Path,
    manifest: dict[str, Any] | None,
    operation: str,
    *,
    strict: bool = False,
) -> list[str]:
    """Invoke `scripts/upgrade.py check` when `.dev-workflow/upgrades` or `upgradeState` exists."""
    has_upgrades_dir = (target_root / ".dev-workflow" / "upgrades").exists()
    has_state = manifest is not None and "upgradeState" in manifest and manifest["upgradeState"] is not None
    if not has_upgrades_dir and not has_state:
        return []
    import shutil

    upgrade_script = source_root / "scripts" / "upgrade.py"
    if not upgrade_script.is_file():
        if pending_upgrades(target_root):
            raise WorkflowError(
                ErrorCode.UPGRADE_CONFLICT,
                f"Incomplete transaction blocks {operation}; inspect or roll back first.",
            )
        return []
    py_exe = shutil.which("python3") or sys.executable
    cmd = [py_exe, str(upgrade_script), "check", "--target", str(target_root), "--operation", operation]
    if strict:
        cmd.append("--strict")
    proc = subprocess.run(
        cmd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "PYTHONUTF8": "1"},
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"upgrade check failed for {operation}"
        raise WorkflowError(ErrorCode.UPGRADE_CONFLICT, detail, exit_code=1)
    try:
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
        return [str(w) for w in parsed.get("warnings", [])]
    except ValueError:
        return []


def _validate_upgrade_state_for_mutation(
    source_root: Path,
    target_root: Path,
    manifest: dict[str, Any] | None,
    operation: str,
) -> tuple[list[str], dict[str, str] | None]:
    """Validate `.dev-workflow/upgrades` and `manifest.upgradeState` before install/uninstall."""
    _run_upgrade_check_if_present(source_root, target_root, manifest, operation)
    if pending_upgrades(target_root):
        raise WorkflowError(
            ErrorCode.UPGRADE_CONFLICT,
            f"Incomplete transaction blocks {operation}; inspect or roll back first.",
        )
    if not manifest or "upgradeState" not in manifest or manifest["upgradeState"] is None:
        return [], None
    ug = manifest["upgradeState"]
    if not isinstance(ug, dict):
        raise WorkflowError(ErrorCode.INVALID_MANIFEST, "Invalid manifest.upgradeState")
    project_owned = ug.get("projectOwned", ug.get("projectOwnedPaths", []))
    if not isinstance(project_owned, list) or any(not isinstance(p, str) for p in project_owned):
        raise WorkflowError(ErrorCode.INVALID_MANIFEST, "Invalid upgradeState.projectOwned")
    normalized_owned = [normalize_relpath(p) for p in project_owned]
    retained = ug.get("reviewedRetainedGuard")
    if retained is not None:
        if (
            not isinstance(retained, dict)
            or retained.get("path") != "scripts/delivery_guard.py"
            or not isinstance(retained.get("installedSha256"), str)
            or not SHA256_RE.fullmatch(retained["installedSha256"])
            or not isinstance(retained.get("distributionSha256"), str)
            or not SHA256_RE.fullmatch(retained["distributionSha256"])
        ):
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "Invalid upgradeState.reviewedRetainedGuard")
    return normalized_owned, retained


def _check_git_tracked_paths(
    ctx: GitExcludeContext,
    target_root: Path,
    inventory: list[dict[str, Any]],
    *,
    prefix_text: str,
    shared_paths: frozenset[str] = frozenset(),
) -> list[str]:
    """Return warning messages for dev-workflow metadata or files already tracked by Git."""
    if not ctx.available:
        return []
    warnings: list[str] = []
    code, tracked_meta = _git_query(target_root, "ls-files", "--", ".dev-workflow")
    if code == 0 and tracked_meta:
        warnings.append(f"{prefix_text}.dev-workflow/")
    for entry in sorted(inventory, key=lambda item: item["path"]):
        rel = entry["path"]
        if rel in shared_paths or rel.startswith("docs/operations/runbooks/"):
            continue
        if entry["action"] not in ("created", "appended", "managed-block"):
            continue
        code, tracked_out = _git_query(target_root, "ls-files", "--error-unmatch", "--", rel)
        if code == 0 and tracked_out is not None:
            warnings.append(f"{prefix_text}{rel}")
    return warnings


def _verify_shared_path(
    source_root: Path, target_root: Path, rel: str, inventory: dict[str, dict[str, Any]]
) -> None:
    owner = SHARED_AUDIT_PATHS.get(rel)
    if owner is None or inventory.get(rel, {}).get("source") != owner:
        raise ValueError("路径不支持声明共享或缺少有效归属")
    target = resolve_safe_path(target_root, rel)
    if not target.is_file():
        raise ValueError("工作区文件缺失")
    code, staged = _git_query(target_root, "ls-files", "--stage", "--", rel)
    entries = staged.splitlines()
    header = entries[0].partition("\t")[0].split() if len(entries) == 1 else []
    if code or len(header) != 3 or header[0] not in {"100644", "100755"} or header[2] != "0":
        raise ValueError("Git 索引中缺少已跟踪且无冲突的普通文件")
    if rel == "docs/TASKS.md":
        return

    base = source_root / ("core" if owner == "core" else f"packs/{owner}")
    distributed = (base / rel).read_bytes()
    working = target.read_bytes()
    index = subprocess.run(
        ["git", "-C", str(target_root), "cat-file", "blob", header[1]],
        capture_output=True,
        timeout=15,
        check=True,
    ).stdout
    if rel == "AGENTS.md":
        distributed, working, index = (
            extract_core_block(data.replace(b"\r\n", b"\n"))[0] for data in (distributed, working, index)
        )
    else:
        distributed, working, index = (data.replace(b"\r\n", b"\n") for data in (distributed, working, index))
    if working != distributed or index != distributed:
        raise ValueError("工作区或 Git 索引中的受管内容与分发不一致")


def _check_git_ignore_effective(ctx: GitExcludeContext, target_root: Path) -> list[str]:
    """Check whether `.gitignore` overrides the local `info/exclude` metadata protection."""
    if not ctx.available:
        return []
    code, _ = _git_query(target_root, "check-ignore", "--no-index", "-q", "--", ".dev-workflow/manifest.json")
    if code != 0:
        return [
            "最终 ignore 规则未排除 dev-workflow 元数据 "
            "(final ignore rules do not exclude dev-workflow metadata)：.dev-workflow/manifest.json"
        ]
    return []


def _prompt_choice(prompt_text: str, allowed: tuple[str, ...], default: str) -> str:
    while True:
        sys.stderr.write(f"{prompt_text} [{'/'.join(allowed)}] (默认 {default}): ")
        sys.stderr.flush()
        answer = sys.stdin.readline()
        if answer == "":
            raise WorkflowError(ErrorCode.POLICY_VIOLATION, "交互式输入中断；安装已取消。")
        clean = answer.strip().lower() or default
        if clean in allowed:
            return clean
        sys.stderr.write(f"请输入有效选项：{' / '.join(allowed)}\n")


def _same_core_block(local: bytes, distributed: bytes) -> bool:
    def normalized(data: bytes) -> bytes:
        return extract_core_block(data.replace(b"\r\n", b"\n"))[0].rstrip(b"\n")

    return normalized(local) == normalized(distributed)


def install_workflow(
    *,
    target: Path,
    packs: list[str] | None = None,
    all_packs: bool = False,
    enable_capabilities_csv: str = "",
    disable_capabilities_csv: str = "",
    push_mode: str | None = None,
    push_actor: str | None = None,
    merge_mode: str | None = None,
    merge_actor: str | None = None,
    pull_request_mode: str | None = None,
    pull_request_actor: str | None = None,
    non_interactive: bool = False,
    dry_run: bool = False,
    dist_root: Path | None = None,
) -> tuple[int, list[str], list[str]]:
    """Install or idempotently update dev-workflow Core and selected packs."""
    source_root = find_distribution_root(dist_root)
    workflow_version = read_distribution_version(source_root)
    available_packs = list_available_packs(source_root)

    if is_linked(target):
        raise WorkflowError(ErrorCode.UNSAFE_PATH, f"目标目录不能是符号链接：{target}", exit_code=1)
    if not target.exists() or not target.is_dir():
        raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"目标目录不存在：{target}", exit_code=1)
    target_root = target.resolve()
    if target_root == source_root or target_root.is_relative_to(source_root):
        raise WorkflowError(
            ErrorCode.INVALID_ARGUMENTS,
            "目标目录不能是 dev-workflow 发布仓库或其子目录。",
            exit_code=1,
        )

    # Validate capabilities arguments early (normalize case for PowerShell compatibility)
    enable_caps = [c.strip().lower() for c in enable_capabilities_csv.split(",") if c.strip()]
    disable_caps = [c.strip().lower() for c in disable_capabilities_csv.split(",") if c.strip()]
    enable_capabilities_csv = ",".join(enable_caps)
    disable_capabilities_csv = ",".join(disable_caps)
    for cap in enable_caps + disable_caps:
        if cap not in CAPABILITY_PACKS:
            raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"未知项目能力 ID：{cap}", exit_code=1)

    if all_packs:
        requested_packs = list(available_packs)
    elif packs is not None:
        for pack in packs:
            if pack not in available_packs:
                raise WorkflowError(
                    ErrorCode.INVALID_ARGUMENTS,
                    f"未知流程包：{pack}。可用流程包：{' '.join(available_packs) or 'none'}",
                    exit_code=1,
                )
        requested_packs = list(packs)
    else:
        requested_packs = []

    # Preflight Git exclude block before any mutation
    git_ctx = detect_git_exclude(target_root)
    if git_ctx.available and git_ctx.exclude_path and git_ctx.exclude_path.is_file():
        validate_managed_exclude_block(
            git_ctx.exclude_path.read_text(encoding="utf-8", errors="replace"),
            label=str(git_ctx.exclude_path),
        )

    # Preflight metadata & lock paths
    metadata_root = target_root / ".dev-workflow"
    manifest_path = metadata_root / "manifest.json"
    for check_p in (
        metadata_root,
        metadata_root / "lifecycle.lock",
        metadata_root / "lifecycle.lock" / "owner.json",
        manifest_path,
    ):
        if is_linked(check_p):
            raise WorkflowError(ErrorCode.UNSAFE_PATH, f"Lifecycle metadata path must not be a symlink: {check_p}")
    cfg_lock_path = metadata_root / "configuration.lock"
    if cfg_lock_path.exists() or is_linked(cfg_lock_path):
        raise WorkflowError(ErrorCode.LOCK_CONFLICT, "Configuration lock is busy; no changes made.")

    if (metadata_root / "lifecycle.lock" / "owner.json").exists():
        raise WorkflowError(ErrorCode.LOCK_CONFLICT, "dev-workflow lifecycle lock is busy; no changes made.")

    # Load and validate existing manifest if present
    existing_manifest: dict[str, Any] | None = None
    existing_schema = 0
    manifest_fingerprint = "missing"
    if manifest_path.exists():
        manifest_fingerprint = sha256_file(manifest_path)
        existing_manifest = load_json_object(manifest_path, label="manifest")
        if existing_manifest.get("managedBy") != "dev-workflow":
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "目标已有非 dev-workflow 管理的 manifest.json")
        sv = existing_manifest.get("schemaVersion")
        if type(sv) is not int or sv not in (1, 2, 3, 4, 5):
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"不支持的 manifest schemaVersion：{sv!r}")
        existing_schema = sv

    project_owned_paths, retained_guard = _validate_upgrade_state_for_mutation(
        source_root, target_root, existing_manifest, "install"
    )

    now = utc_now_iso()
    old_version = ""
    existing_installed_packs: list[str] = []
    existing_inventory: dict[str, dict[str, Any]] = {}
    existing_caps: list[str] = []
    existing_onboarding_status = "pending"
    existing_last_audit_at: str | None = None
    installed_at = now
    existing_updated_at = ""

    if existing_manifest is not None:
        ov = existing_manifest.get("workflowVersion")
        if not isinstance(ov, str) or not SEMVER_RE.fullmatch(ov):
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "现有 manifest workflowVersion 无效")
        old_version = ov
        if existing_schema == 5 and old_version != workflow_version:
            raise WorkflowError(
                ErrorCode.UPGRADE_CONFLICT,
                f"项目已安装 {old_version}，当前分发为 {workflow_version}。请先用 upgrade.py plan "
                f"--baseline <{old_version} 的完整分发目录> 规划并用 upgrade.py apply 完成升级，再运行安装器。",
            )
        raw_packs = existing_manifest.get("installedPacks")
        if (
            not isinstance(raw_packs, list)
            or any(not isinstance(p, str) or not PACK_NAME_RE.fullmatch(p) for p in raw_packs)
            or len(raw_packs) != len(set(raw_packs))
            or any(p not in available_packs for p in raw_packs)
        ):
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "现有 manifest installedPacks 无效")
        existing_installed_packs = list(raw_packs)

        if existing_schema == 5:
            raw_caps = existing_manifest.get("enabledCapabilities", [])
            if (
                not isinstance(raw_caps, list)
                or any(not isinstance(c, str) or c not in CAPABILITY_PACKS for c in raw_caps)
                or len(raw_caps) != len(set(raw_caps))
            ):
                raise WorkflowError(ErrorCode.INVALID_MANIFEST, "现有 manifest enabledCapabilities 无效")
            existing_caps = list(raw_caps)

        ob = existing_manifest.get("onboarding")
        if not isinstance(ob, dict) or ob.get("status") not in VALID_ONBOARDING:
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "现有 manifest onboarding.status 无效")
        existing_onboarding_status = ob["status"]
        la = ob.get("lastAuditAt")
        if la is not None and not isinstance(la, str):
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "现有 manifest onboarding.lastAuditAt 无效")
        existing_last_audit_at = la

        ia = existing_manifest.get("installedAt")
        if isinstance(ia, str) and ia:
            installed_at = ia
        ua = existing_manifest.get("updatedAt")
        if isinstance(ua, str) and ua:
            existing_updated_at = ua

        if existing_schema >= 2:
            raw_files = existing_manifest.get("files")
            if not isinstance(raw_files, list) or not raw_files:
                raise WorkflowError(ErrorCode.INVALID_MANIFEST, "现有 manifest files 清单无效")
            allowed_owners = {"core", *existing_installed_packs}
            for entry in raw_files:
                if not isinstance(entry, dict):
                    raise WorkflowError(ErrorCode.INVALID_MANIFEST, "manifest 文件条目格式无效")
                epath = normalize_relpath(entry.get("path"))
                esource = entry.get("source")
                eaction = entry.get("action")
                ehash = entry.get("installedSha256")
                if esource not in allowed_owners or eaction not in VALID_ACTIONS:
                    raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"manifest 文件归属无效：{epath}")
                if epath in existing_inventory:
                    raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"manifest 文件重复：{epath}")
                owner_dir = source_root / "core" if esource == "core" else source_root / "packs" / esource
                source_file = owner_dir / epath
                if not source_file.is_file():
                    raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"manifest 路径不在流程包内：{epath}")
                if eaction == "created":
                    if not isinstance(ehash, str) or not SHA256_RE.fullmatch(ehash):
                        raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"created 文件缺少有效哈希：{epath}")
                    current_source_hash = sha256_file(source_file)
                    if old_version == workflow_version:
                        if (
                            epath == "scripts/delivery_guard.py"
                            and retained_guard is not None
                            and ehash == retained_guard["installedSha256"]
                            and current_source_hash == retained_guard["distributionSha256"]
                        ):
                            pass
                        elif ehash != current_source_hash:
                            raise WorkflowError(
                                ErrorCode.INVALID_MANIFEST,
                                f"伪造或损坏的 created 文件归属：{epath}",
                            )
                    elif ehash != current_source_hash and epath != "scripts/delivery_guard.py":
                        # Template changed across versions: demote to conservative `legacy` ownership.
                        eaction = "legacy"
                        ehash = None
                elif ehash is not None:
                    raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"非 created 文件不应携带哈希：{epath}")
                existing_inventory[epath] = {
                    "path": epath,
                    "source": esource,
                    "action": eaction,
                    "installedSha256": ehash,
                }
        else:
            # Schema 1 conservative migration (delivery_guard.py is verified by hash below)
            for owner in ["core", *existing_installed_packs]:
                owner_dir = source_root / "core" if owner == "core" else source_root / "packs" / owner
                for rel_posix, _ in walk_overlay_files(owner_dir):
                    if rel_posix == "scripts/delivery_guard.py":
                        continue
                    if (target_root / rel_posix).exists():
                        act = "managed-block" if rel_posix == "AGENTS.md" else "legacy"
                        existing_inventory[rel_posix] = {
                            "path": rel_posix,
                            "source": owner,
                            "action": act,
                            "installedSha256": None,
                        }

    # Check after the version gate so an old managed helper directs users to upgrade.
    for runtime in sorted((source_root / "core/scripts").glob("workflow_*.py")):
        rel = f"scripts/{runtime.name}"
        local = resolve_safe_path(target_root, rel)
        if local.exists() and (not local.is_file() or local.read_bytes() != runtime.read_bytes()):
            raise WorkflowError(
                ErrorCode.INSTALL_CONFLICT,
                f"Required workflow runtime helper conflicts with {rel}; no files replaced.",
            )

    # Resolve project configuration capabilities if workflow.config.json is present/adopted
    pc_marker = existing_manifest.get("projectConfiguration") if existing_manifest else None
    configuration_active = bool(isinstance(pc_marker, dict) and pc_marker.get("adopted") is True)
    config_file = target_root / "workflow.config.json"
    if configuration_active or (existing_manifest is None and config_file.exists()) or (
        existing_manifest is not None and pc_marker is not None
    ):
        rc, out, err = run_config_action(
            "installer-capabilities",
            repo=target_root,
            enable_csv=enable_capabilities_csv,
            disable_csv=disable_capabilities_csv,
        )
        if rc != 0:
            raise WorkflowError(ErrorCode.INVALID_CONFIG, err or "项目配置校验失败")
        if configuration_active:
            resolved_caps = [line.strip() for line in out.splitlines() if line.strip()]
        else:
            resolved_caps = [c for c in dict.fromkeys(existing_caps + enable_caps) if c not in disable_caps]
    else:
        if config_file.exists() or is_linked(config_file):
            # Unadopted existing config on an existing install: must still be valid JSON/config!
            rc, _, err = run_config_action(
                "installer-capabilities",
                repo=target_root,
                enable_csv=enable_capabilities_csv,
                disable_csv=disable_capabilities_csv,
            )
            if rc != 0:
                raise WorkflowError(ErrorCode.INVALID_CONFIG, err or "项目配置无效")
        resolved_caps = [c for c in dict.fromkeys(existing_caps + enable_caps) if c not in disable_caps]

    # Merge selected packs with already installed packs
    if all_packs:
        selected_packs = list(available_packs)
    else:
        selected_packs = list(dict.fromkeys([*existing_installed_packs, *requested_packs]))

    # Resolve & validate Git policy
    explicit_policy_args = any(
        opt is not None
        for opt in (
            push_mode,
            push_actor,
            merge_mode,
            merge_actor,
            pull_request_mode,
            pull_request_actor,
        )
    )
    for val, name, valid_set in (
        (push_mode, "push-mode", VALID_MODES),
        (merge_mode, "merge-mode", VALID_MODES),
        (pull_request_mode, "pull-request-mode", VALID_MODES),
        (push_actor, "push-actor", VALID_ACTORS),
        (merge_actor, "merge-actor", VALID_ACTORS),
        (pull_request_actor, "pull-request-actor", VALID_ACTORS),
    ):
        if val is not None and val not in valid_set:
            raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"--{name} 参数无效：{val}", exit_code=2)

    base_policy: dict[str, Any]
    if existing_manifest is not None and existing_schema == 2 and existing_manifest.get("gitPolicy") is None:
        base_policy = {
            "pushMode": "manual",
            "pushActor": "user",
            "mergeMode": "manual",
            "mergeActor": "user",
            "pullRequestMode": "manual",
            "pullRequestActor": "user",
            "pullRequestRequired": True,
            "ciRequired": True,
            "forcePushAllowed": False,
            "privilegedOperationsDefault": "deny",
            "deleteAllowed": False,
            "policyChangedAt": now,
            "policyChangedBy": "migration",
        }
    elif existing_manifest is not None and existing_schema >= 2:
        raw_gp = existing_manifest.get("gitPolicy")
        policy_errs = _validate_policy_struct(raw_gp, schema_version=existing_schema)
        if policy_errs:
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "; ".join(policy_errs))
        assert isinstance(raw_gp, dict)
        if existing_schema in (2, 3):
            base_policy = {
                **raw_gp,
                "pushMode": raw_gp["pushMode"],
                "pushActor": raw_gp["pushActor"],
                "mergeMode": raw_gp["mergeMode"],
                "mergeActor": raw_gp["mergeActor"],
                "pullRequestMode": "manual",
                "pullRequestActor": "user",
                "pullRequestRequired": True,
                "ciRequired": True,
                "forcePushAllowed": False,
                "privilegedOperationsDefault": "deny",
                "deleteAllowed": False,
                "policyChangedAt": now,
                "policyChangedBy": "migration",
            }
        else:
            base_policy = dict(raw_gp)
    elif existing_manifest is not None and existing_schema == 1:
        base_policy = {
            "pushMode": "manual",
            "pushActor": "user",
            "mergeMode": "manual",
            "mergeActor": "user",
            "pullRequestMode": "manual",
            "pullRequestActor": "user",
            "pullRequestRequired": True,
            "ciRequired": True,
            "forcePushAllowed": False,
            "privilegedOperationsDefault": "deny",
            "deleteAllowed": False,
            "policyChangedAt": now,
            "policyChangedBy": "migration",
        }
    else:
        base_policy = {
            "pushMode": "manual",
            "pushActor": "user",
            "mergeMode": "manual",
            "mergeActor": "user",
            "pullRequestMode": "manual",
            "pullRequestActor": "user",
            "pullRequestRequired": True,
            "ciRequired": True,
            "forcePushAllowed": False,
            "privilegedOperationsDefault": "deny",
            "deleteAllowed": False,
            "policyChangedAt": now,
            "policyChangedBy": "default",
        }

    candidate_policy = dict(base_policy)
    if push_mode is not None:
        candidate_policy["pushMode"] = push_mode
    if push_actor is not None:
        candidate_policy["pushActor"] = push_actor
    if merge_mode is not None:
        candidate_policy["mergeMode"] = merge_mode
    if merge_actor is not None:
        candidate_policy["mergeActor"] = merge_actor
    if pull_request_mode is not None:
        candidate_policy["pullRequestMode"] = pull_request_mode
    if pull_request_actor is not None:
        candidate_policy["pullRequestActor"] = pull_request_actor

    # Check mode+actor pairing immediately
    for op_label, m_key, a_key in (
        ("push", "pushMode", "pushActor"),
        ("merge", "mergeMode", "mergeActor"),
        ("pullRequest", "pullRequestMode", "pullRequestActor"),
    ):
        if candidate_policy[m_key] == "auto" and candidate_policy[a_key] != "ai":
            raise WorkflowError(
                ErrorCode.POLICY_VIOLATION,
                f"{op_label} 的 auto 模式只能与 ai 执行角色组合。",
            )

    policy_fields = (
        "pushMode",
        "pushActor",
        "mergeMode",
        "mergeActor",
        "pullRequestMode",
        "pullRequestActor",
    )
    policy_differs_from_base = any(candidate_policy[k] != base_policy[k] for k in policy_fields)
    is_tty = sys.stdin.isatty()

    if non_interactive:
        if explicit_policy_args and (
            existing_manifest is not None
            or any(candidate_policy[k] != base_policy[k] for k in policy_fields)
        ):
            raise WorkflowError(
                ErrorCode.POLICY_VIOLATION,
                "非交互模式不允许创建自定义权限策略或修改现有 gitPolicy。",
            )
    else:
        if existing_manifest is None or policy_differs_from_base or explicit_policy_args:
            if not is_tty:
                raise WorkflowError(
                    ErrorCode.POLICY_VIOLATION,
                    "当前不是交互式终端；请使用交互式终端确认 Git 权限策略，或在 CI 中显式使用 --non-interactive（仅限安全默认值）。",
                )
            if not explicit_policy_args and existing_manifest is None:
                candidate_policy["pushMode"] = _prompt_choice("确认 push 审批模式", ("manual", "auto"), "manual")
                default_pa = "ai" if candidate_policy["pushMode"] == "auto" else "user"
                candidate_policy["pushActor"] = _prompt_choice("确认 push 执行角色", ("user", "ai"), default_pa)
                candidate_policy["pullRequestMode"] = _prompt_choice(
                    "确认 pull request 审批模式", ("manual", "auto"), "manual"
                )
                default_pra = "ai" if candidate_policy["pullRequestMode"] == "auto" else "user"
                candidate_policy["pullRequestActor"] = _prompt_choice(
                    "确认 pull request 执行角色", ("user", "ai"), default_pra
                )
                candidate_policy["mergeMode"] = _prompt_choice("确认 merge 审批模式", ("manual", "auto"), "manual")
                default_ma = "ai" if candidate_policy["mergeMode"] == "auto" else "user"
                candidate_policy["mergeActor"] = _prompt_choice("确认 merge 执行角色", ("user", "ai"), default_ma)
                for op_label, m_key, a_key in (
                    ("push", "pushMode", "pushActor"),
                    ("merge", "mergeMode", "mergeActor"),
                    ("pullRequest", "pullRequestMode", "pullRequestActor"),
                ):
                    if candidate_policy[m_key] == "auto" and candidate_policy[a_key] != "ai":
                        raise WorkflowError(
                            ErrorCode.POLICY_VIOLATION,
                            f"{op_label} 的 auto 模式只能与 ai 执行角色组合。",
                        )
            else:
                sys.stderr.write(
                    "确认应用上述 Git 权限策略？输入 YES 确认: "
                )
                sys.stderr.flush()
                if sys.stdin.readline().strip() != "YES":
                    raise WorkflowError(ErrorCode.POLICY_VIOLATION, "未确认 Git 权限策略；安装已取消。")
            if existing_manifest is None or any(candidate_policy[k] != base_policy[k] for k in policy_fields):
                candidate_policy["policyChangedAt"] = now
                candidate_policy["policyChangedBy"] = "user"

    # Extract core block from distribution `core/AGENTS.md`
    dist_agents_bytes = (source_root / "core" / "AGENTS.md").read_bytes()
    core_block_bytes, _, _ = extract_core_block(dist_agents_bytes)

    # Plan all overlay operations BEFORE writing any files (fail-closed preflight!)
    overlays: list[tuple[str, Path]] = [("core", source_root / "core")] + [
        (pack, source_root / "packs" / pack) for pack in selected_packs
    ]
    seen_overlay_paths: dict[str, str] = {}
    new_inventory: dict[str, dict[str, Any]] = dict(existing_inventory)
    planned_writes: list[tuple[Path, bytes, int]] = []
    action_lines: list[str] = []
    stderr_warnings: list[str] = []

    for owner_name, overlay_dir in overlays:
        for rel_posix, src_file in walk_overlay_files(overlay_dir):
            if rel_posix in seen_overlay_paths:
                raise WorkflowError(
                    ErrorCode.INSTALL_CONFLICT,
                    f"Overlay 路径冲突：{rel_posix} ({seen_overlay_paths[rel_posix]} / {owner_name})",
                )
            seen_overlay_paths[rel_posix] = owner_name

            prev_entry = existing_inventory.get(rel_posix)
            if prev_entry is not None and prev_entry["source"] != owner_name:
                raise WorkflowError(
                    ErrorCode.INSTALL_CONFLICT,
                    f"manifest 文件归属冲突：{rel_posix}（{prev_entry['source']} / {owner_name}）",
                )

            if rel_posix in project_owned_paths:
                new_inventory[rel_posix] = {
                    "path": rel_posix,
                    "source": owner_name,
                    "action": "preserved",
                    "installedSha256": None,
                }
                action_lines.append(f"[skip] {rel_posix} (project-owned)")
                continue

            dest_path = resolve_safe_path(target_root, rel_posix)
            if dest_path.exists() and not dest_path.is_file():
                raise WorkflowError(ErrorCode.INSTALL_CONFLICT, f"目标路径存在但不是普通文件：{dest_path}")

            src_bytes = src_file.read_bytes()
            src_mode = src_file.stat().st_mode & 0o777
            src_hash = sha256_bytes(src_bytes)

            if rel_posix == CORE_REFERENCE and dest_path.is_file():
                if dest_path.read_bytes().replace(b"\r\n", b"\n") != src_bytes.replace(b"\r\n", b"\n"):
                    raise WorkflowError(
                        ErrorCode.INSTALL_CONFLICT,
                        f"Core 参考与分发不一致：{rel_posix}。请检查同名文件，旧安装请使用 upgrade.py plan。",
                    )

            if rel_posix == "AGENTS.md" and dest_path.is_file():
                dest_bytes = dest_path.read_bytes()
                start_cnt = dest_bytes.count(CORE_BLOCK_START)
                end_cnt = dest_bytes.count(CORE_BLOCK_END)
                if start_cnt == 1 and end_cnt == 1:
                    if not _same_core_block(dest_bytes, core_block_bytes):
                        stderr_warnings.append(
                            "警告：AGENTS.md 已保留旧版或定制核心区块。请先核对并迁移受管区块，"
                            "保留区块外项目规则，再运行严格审计。"
                        )
                    action_lines.append(f"[skip] {rel_posix}（已存在受管控核心区块）")
                    if prev_entry is None:
                        new_inventory[rel_posix] = {
                            "path": rel_posix,
                            "source": owner_name,
                            "action": "managed-block",
                            "installedSha256": None,
                        }
                elif start_cnt > 0 or end_cnt > 0:
                    raise WorkflowError(
                        ErrorCode.INSTALL_CONFLICT,
                        f"现有 AGENTS.md 包含不完整或重复的 AI-WORKFLOW 核心标记：{dest_path}",
                    )
                else:
                    appended_bytes = dest_bytes + b"\n\n" + core_block_bytes.rstrip(b"\r\n") + b"\n"
                    planned_writes.append((dest_path, appended_bytes, dest_path.stat().st_mode & 0o777))
                    action_lines.append(f"[append] {rel_posix}（保留现有内容，追加通用核心区块）")
                    new_inventory[rel_posix] = {
                        "path": rel_posix,
                        "source": owner_name,
                        "action": "appended",
                        "installedSha256": None,
                    }
                continue

            if rel_posix == "scripts/delivery_guard.py" and dest_path.is_file():
                dest_hash = sha256_file(dest_path)
                if (
                    retained_guard is not None
                    and prev_entry is not None
                    and prev_entry["action"] == "created"
                    and dest_hash == retained_guard["installedSha256"]
                    and prev_entry["installedSha256"] == retained_guard["installedSha256"]
                ):
                    action_lines.append(f"[skip] {rel_posix}（保留已审阅的定制安全脚本）")
                    new_inventory[rel_posix] = dict(prev_entry)
                    continue
                if prev_entry is None:
                    if dest_hash != src_hash:
                        raise WorkflowError(
                            ErrorCode.INSTALL_CONFLICT,
                            f"安全关键文件已存在且来源无法验证：{rel_posix}",
                        )
                elif prev_entry["action"] != "created" or dest_hash != prev_entry["installedSha256"]:
                    raise WorkflowError(
                        ErrorCode.INSTALL_CONFLICT,
                        f"安全关键文件已被修改或所有权无法验证：{rel_posix}",
                    )
                if dest_hash == src_hash:
                    action_lines.append(f"[skip] {rel_posix}（安全关键文件已是当前版本）")
                else:
                    planned_writes.append((dest_path, src_bytes, src_mode))
                    action_lines.append(f"[update] {rel_posix}（安全关键文件升级）")
                new_inventory[rel_posix] = {
                    "path": rel_posix,
                    "source": owner_name,
                    "action": "created",
                    "installedSha256": src_hash,
                }
                continue

            if dest_path.is_file():
                action_lines.append(f"[skip] {rel_posix}（目标项目已有文件，不覆盖）")
                if prev_entry is None:
                    own_act = "legacy" if existing_schema == 1 else "preserved"
                    new_inventory[rel_posix] = {
                        "path": rel_posix,
                        "source": owner_name,
                        "action": own_act,
                        "installedSha256": None,
                    }
                continue

            planned_writes.append((dest_path, src_bytes, src_mode))
            action_lines.append(f"[create] {rel_posix} [{owner_name}]")
            new_inventory[rel_posix] = {
                "path": rel_posix,
                "source": owner_name,
                "action": "created",
                "installedSha256": src_hash,
            }

    sorted_files = sorted(new_inventory.values(), key=lambda item: item["path"])
    old_files = (
        sorted(existing_manifest.get("files", []), key=lambda item: item.get("path", ""))
        if existing_manifest and existing_schema == 5
        else None
    )
    manifest_changed = (
        existing_manifest is None
        or existing_schema != 5
        or old_version != workflow_version
        or existing_installed_packs != selected_packs
        or existing_caps != resolved_caps
        or (existing_manifest.get("gitPolicy") if existing_manifest else None) != candidate_policy
        or old_files != sorted_files
    )
    updated_at = now if (manifest_changed or not existing_updated_at) else existing_updated_at

    new_manifest: dict[str, Any] = {
        "schemaVersion": 5,
        "managedBy": "dev-workflow",
        "workflowVersion": workflow_version,
        "installedPacks": selected_packs,
        "enabledCapabilities": resolved_caps,
        "gitPolicy": candidate_policy,
        "files": sorted_files,
        "installedAt": installed_at,
        "updatedAt": updated_at,
        "onboarding": {
            "status": existing_onboarding_status,
            "lastAuditAt": existing_last_audit_at,
        },
    }
    if existing_manifest and "upgradeState" in existing_manifest and existing_manifest["upgradeState"] is not None:
        new_manifest["upgradeState"] = existing_manifest["upgradeState"]
    if existing_manifest and "projectConfiguration" in existing_manifest and existing_manifest["projectConfiguration"] is not None:
        new_manifest["projectConfiguration"] = existing_manifest["projectConfiguration"]

    manifest_verb = "[create] .dev-workflow/manifest.json" if existing_manifest is None else "[update] .dev-workflow/manifest.json"
    if not dry_run:
        with LifecycleLock(target_root, "install"):
            current_fp = sha256_file(manifest_path) if manifest_path.exists() else "missing"
            if current_fp != manifest_fingerprint:
                raise WorkflowError(ErrorCode.LOCK_CONFLICT, "manifest changed during lifecycle preflight; retry.")
            _validate_upgrade_state_for_mutation(source_root, target_root, existing_manifest, "install")
            if cfg_lock_path.exists() or is_linked(cfg_lock_path):
                raise WorkflowError(ErrorCode.LOCK_CONFLICT, "Configuration lock is busy; no changes made.")

            for dest_path, content_bytes, mode_bits in planned_writes:
                atomic_write_bytes(dest_path, content_bytes, mode=mode_bits)

            if manifest_changed:
                atomic_write_bytes(manifest_path, render_manifest_bytes(new_manifest))
                action_lines.append(f"{manifest_verb}（version {workflow_version}）")
            else:
                action_lines.append("[skip] .dev-workflow/manifest.json（已是当前版本）")

            if git_ctx.available and git_ctx.exclude_path is not None:
                patterns = build_managed_exclude_patterns(git_ctx, selected_packs, sorted_files)
                stderr_warnings.extend(
                    f"警告：文件已被 Git 跟踪，info/exclude 不会阻止上传：{item} (info/exclude cannot prevent upload: {item})"
                    for item in _check_git_tracked_paths(git_ctx, target_root, sorted_files, prefix_text="")
                )
                existing_ex_text = (
                    git_ctx.exclude_path.read_text(encoding="utf-8", errors="replace")
                    if git_ctx.exclude_path.exists()
                    else ""
                )
                updated_ex_text = update_managed_exclude_block(
                    existing_ex_text, patterns, label=str(git_ctx.exclude_path)
                )
                if updated_ex_text != existing_ex_text or not git_ctx.exclude_path.exists():
                    atomic_write_bytes(git_ctx.exclude_path, updated_ex_text.encode("utf-8"))
                stderr_warnings.extend(
                    f"警告：{msg}" for msg in _check_git_ignore_effective(git_ctx, target_root)
                )
                action_lines.append(f"[git-exclude] {git_ctx.exclude_path}（已更新 dev-workflow managed block）")
            else:
                action_lines.append("[git-exclude] 跳过（目标目录不在 Git 仓库中）")
                stderr_warnings.append("警告：目标目录不在 Git 仓库中，未配置本地 info/exclude；安装仍继续。")

            if configuration_active:
                rc, _, err = run_config_action(
                    "installer-sync",
                    repo=target_root,
                    enable_csv=enable_capabilities_csv,
                    disable_csv=disable_capabilities_csv,
                )
                if rc != 0:
                    raise WorkflowError(ErrorCode.INVALID_CONFIG, err or "项目配置同步失败")
    else:
        if manifest_changed:
            action_lines.append(f"{manifest_verb}（dry-run；version {workflow_version}）")
        else:
            action_lines.append("[skip] .dev-workflow/manifest.json（已是当前版本）")
        if git_ctx.available and git_ctx.exclude_path is not None:
            stderr_warnings.extend(
                f"警告：文件已被 Git 跟踪，info/exclude 不会阻止上传：{item} (info/exclude cannot prevent upload: {item})"
                for item in _check_git_tracked_paths(git_ctx, target_root, sorted_files, prefix_text="")
            )
            action_lines.append(
                f"[git-exclude] {git_ctx.exclude_path}（dry-run；保留用户内容并更新 dev-workflow managed block）"
            )
        else:
            action_lines.append("[git-exclude] 跳过（目标目录不在 Git 仓库中）")
            stderr_warnings.append("警告：目标目录不在 Git 仓库中，未配置本地 info/exclude；安装仍继续。")

    pack_summary = " ".join(selected_packs) if selected_packs else "none"
    header = (
        f"dev-workflow dry-run（未写入文件；packs: {pack_summary}）"
        if dry_run
        else f"dev-workflow 安装完成（packs: {pack_summary}）"
    )
    return 0, [header, *action_lines], stderr_warnings


def _project_health(source_root: Path, target_root: Path) -> dict[str, Any]:
    """Run the distribution's read-only diagnostics, never a target-provided helper."""
    def unavailable(code: str, message: str) -> dict[str, Any]:
        return {"result": "invalid", "issues": [{"code": code, "severity": "error", "message": message}]}

    try:
        proc = subprocess.run(
            [
                sys.executable, "-E", "-s", "-B", "-X", "utf8",
                str(source_root / "core/scripts/workflow_check.py"), "--repo", str(target_root), "--json",
            ],
            cwd=source_root,
            capture_output=True,
            encoding="utf-8",
            timeout=90,
        )
        doctor = json.loads(proc.stdout)
        if (
            not isinstance(doctor, dict)
            or doctor.get("result") not in ("ready", "warning", "invalid")
            or not isinstance(doctor.get("issues"), list)
            or proc.returncode != int(doctor["result"] == "invalid")
        ):
            raise ValueError("invalid diagnostic result")
    except (ValueError, OSError, subprocess.SubprocessError):
        doctor = unavailable("doctor.unavailable", "分发端无法完成项目体检。")
    try:
        budget = check_context_budget(target_root)
    except (OSError, ValueError, WorkflowError, RuntimeError, IndexError):
        budget = unavailable("budget.unavailable", "无法完成文档预算检查。")
    states = {doctor["result"], budget["result"]}
    status = "invalid" if "invalid" in states else "warning" if "warning" in states else "healthy"
    return {"result": status, "doctor": doctor, "budget": budget}


def audit_workflow(
    *,
    target: Path,
    strict: bool = False,
    overview: bool = False,
    dist_root: Path | None = None,
    shared_paths: tuple[str, ...] = (),
    reviewed_guard_sha256: str | None = None,
) -> tuple[int, dict[str, Any], list[str]]:
    """Run read-only structural, ownership, policy, Git exclude, and onboarding audit."""
    strict = strict or overview
    source_root = find_distribution_root(dist_root)
    if is_linked(target):
        raise WorkflowError(ErrorCode.UNSAFE_PATH, f"目标目录不能是符号链接：{target}", exit_code=1)
    if not target.exists() or not target.is_dir():
        raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"目标目录不存在：{target}", exit_code=1)
    target_root = target.resolve()
    if (target_root / ".dev-workflow" / "lifecycle.lock" / "owner.json").exists():
        raise WorkflowError(ErrorCode.LOCK_CONFLICT, "dev-workflow lifecycle lock is busy; audit refused.")

    errors: list[str] = []
    warnings: list[str] = []
    notes: list[str] = []
    if reviewed_guard_sha256 is not None and not SHA256_RE.fullmatch(reviewed_guard_sha256):
        raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "--reviewed-guard-sha256 需要 64 位小写 SHA-256。", exit_code=2)

    try:
        source_version = read_distribution_version(source_root)
    except WorkflowError as exc:
        errors.append(exc.message)
        source_version = ""

    core_overlay_files = [rel for rel, _ in walk_overlay_files(source_root / "core")]

    manifest_path = target_root / ".dev-workflow" / "manifest.json"
    manifest: dict[str, Any] | None = None
    if manifest_path.is_file() and not is_linked(manifest_path):
        try:
            manifest = load_json_object(manifest_path, label="manifest")
        except WorkflowError:
            manifest = None

    # Check upgrade transaction history first (fails fast on incomplete transactions or strict upgrade warnings)
    upgrade_warnings = _run_upgrade_check_if_present(
        source_root, target_root, manifest, "audit", strict=strict
    )
    warnings.extend(upgrade_warnings)

    early_owned: set[str] = set()
    if manifest is not None and isinstance(manifest.get("upgradeState"), dict):
        raw_eo = manifest["upgradeState"].get("projectOwned", manifest["upgradeState"].get("projectOwnedPaths"))
        if isinstance(raw_eo, list):
            early_owned = {str(p) for p in raw_eo}

    for rel in core_overlay_files:
        p = target_root / rel
        if (not p.is_file() or is_linked(p)) and rel not in early_owned:
            errors.append(f"缺少 Core 文件：{rel}")

    if CORE_REFERENCE in core_overlay_files:
        try:
            reference = resolve_safe_path(target_root, CORE_REFERENCE)
            if reference.is_file() and reference.read_bytes().replace(b"\r\n", b"\n") != (
                source_root / "core" / CORE_REFERENCE
            ).read_bytes().replace(b"\r\n", b"\n"):
                errors.append(f"Core 参考内容与分发不一致：{CORE_REFERENCE}")
        except (OSError, WorkflowError) as exc:
            errors.append(f"无法验证 Core 参考 {CORE_REFERENCE}：{exc}")

    agents_path = target_root / "AGENTS.md"
    if agents_path.is_file() and not is_linked(agents_path):
        try:
            if not _same_core_block(agents_path.read_bytes(), (source_root / "core/AGENTS.md").read_bytes()):
                warnings.append("AGENTS.md 受管核心区块与当前分发不一致，请核对并迁移后重新审计。")
        except WorkflowError:
            errors.append("AGENTS.md 缺少完整且顺序有效的 AI-WORKFLOW 核心标记。")

    schema_version = 0
    manifest_version = ""
    manifest_status = "missing"
    installed_packs: list[str] = []
    inventory_by_path: dict[str, dict[str, Any]] = {}
    retained_guard_hash = ""

    if not manifest_path.is_file() or is_linked(manifest_path):
        errors.append("缺少 .dev-workflow/manifest.json。")
    else:
        try:
            manifest = load_json_object(manifest_path, label="manifest")
        except WorkflowError as exc:
            errors.append(f"manifest.json 解析失败：{exc.message}")

    if manifest is not None:
        if manifest.get("managedBy") != "dev-workflow":
            errors.append("manifest managedBy 不是 dev-workflow。")
        sv = manifest.get("schemaVersion")
        if type(sv) is not int or sv not in (1, 2, 3, 4, 5):
            errors.append(f"manifest schemaVersion 无效：{sv!r}")
        else:
            schema_version = sv
            if sv < 5:
                warnings.append(f"manifest 仍为旧版 schemaVersion {sv}；建议运行安装器迁移至 schema 5。")

        mv = manifest.get("workflowVersion")
        if not isinstance(mv, str) or not SEMVER_RE.fullmatch(mv):
            errors.append("manifest workflowVersion 缺失或格式无效。")
        else:
            manifest_version = mv
            if source_version and manifest_version != source_version:
                warnings.append(
                    f"manifest 版本 {manifest_version} 不是当前分发版本 {source_version}；可先执行安装器 dry-run 查看升级差异。"
                )

        ob = manifest.get("onboarding")
        if not isinstance(ob, dict) or ob.get("status") not in VALID_ONBOARDING:
            errors.append("manifest onboarding.status 无效。")
        else:
            manifest_status = ob["status"]
            if manifest_status == "ready" and not ob.get("lastAuditAt"):
                warnings.append("manifest onboarding 为 ready，但未记录 lastAuditAt。")

        raw_packs = manifest.get("installedPacks")
        if not isinstance(raw_packs, list) or any(not isinstance(p, str) or not p for p in raw_packs):
            errors.append("manifest installedPacks 格式无效。")
        else:
            seen_p: set[str] = set()
            for p in raw_packs:
                if p in seen_p:
                    errors.append(f"manifest installedPacks 包含重复项：{p}")
                    continue
                seen_p.add(p)
                installed_packs.append(p)
                if not (source_root / "packs" / p).is_dir():
                    errors.append(f"manifest 引用了不存在的流程包：{p}")

        if schema_version == 5:
            raw_caps = manifest.get("enabledCapabilities")
            if (
                not isinstance(raw_caps, list)
                or any(not isinstance(c, str) or c not in CAPABILITY_PACKS for c in raw_caps)
                or len(raw_caps) != len(set(raw_caps))
            ):
                errors.append("manifest enabledCapabilities 包含未知或重复的能力 ID。")

        if schema_version >= 2:
            errors.extend(_validate_policy_struct(manifest.get("gitPolicy"), schema_version=schema_version))
            raw_files = manifest.get("files")
            if not isinstance(raw_files, list) or not raw_files:
                errors.append("manifest 缺少有效的 files 归属清单。")
            else:
                for item in raw_files:
                    if not isinstance(item, dict):
                        errors.append("manifest files 包含非对象条目。")
                        continue
                    try:
                        epath = normalize_relpath(item.get("path"))
                    except WorkflowError:
                        errors.append(f"manifest 文件路径不安全：{item.get('path')!r}")
                        continue
                    esource = item.get("source")
                    eaction = item.get("action")
                    ehash = item.get("installedSha256")
                    if epath in inventory_by_path:
                        errors.append(f"manifest 文件归属重复：{epath}")
                        continue
                    if eaction not in VALID_ACTIONS:
                        errors.append(f"manifest 文件 {epath} 的 action 无效：{eaction!r}")
                        continue
                    if eaction == "created":
                        if not isinstance(ehash, str) or not SHA256_RE.fullmatch(ehash):
                            errors.append(f"manifest created 文件缺少 SHA-256：{epath}")
                            continue
                    elif ehash is not None:
                        errors.append(f"manifest 非 created 文件不应带有 SHA-256：{epath}")
                        continue

                    inventory_by_path[epath] = {
                        "path": epath,
                        "source": esource,
                        "action": eaction,
                        "installedSha256": ehash,
                    }
                    if esource == "core" and not (target_root / epath).is_file():
                        errors.append(f"manifest 登记的 Core 文件缺失：{epath}")
                    if esource != "core" and esource not in installed_packs:
                        errors.append(f"manifest 文件 {epath} 归属于未安装流程包：{esource}")
                    else:
                        owner_dir = source_root / "core" if esource == "core" else source_root / "packs" / str(esource)
                        if not (owner_dir / epath).is_file():
                            errors.append(f"manifest 文件 {epath} 不属于流程源 {esource}")

        # Validate reviewedRetainedGuard if present
        installed_guard_hash = None
        if schema_version >= 2:
            try:
                guard = resolve_safe_path(target_root, "scripts/delivery_guard.py")
                if guard.is_file():
                    installed_guard_hash = sha256_file(guard)
                else:
                    errors.append("Core delivery guard 缺失：scripts/delivery_guard.py")
            except (WorkflowError, OSError) as exc:
                errors.append(f"无法核验 scripts/delivery_guard.py：{exc}")
        retained_dist_hash = ""
        ug = manifest.get("upgradeState")
        if isinstance(ug, dict) and "reviewedRetainedGuard" in ug and ug["reviewedRetainedGuard"] is not None:
            rg = ug["reviewedRetainedGuard"]
            if (
                not isinstance(rg, dict)
                or rg.get("path") != "scripts/delivery_guard.py"
                or not isinstance(rg.get("installedSha256"), str)
                or not SHA256_RE.fullmatch(rg["installedSha256"])
                or not isinstance(rg.get("distributionSha256"), str)
                or not SHA256_RE.fullmatch(rg["distributionSha256"])
            ):
                errors.append("manifest reviewedRetainedGuard 格式无效。")
            else:
                g_entry = inventory_by_path.get("scripts/delivery_guard.py")
                src_g_hash = sha256_file(source_root / "core" / "scripts" / "delivery_guard.py")
                if (
                    g_entry is None
                    or g_entry["source"] != "core"
                    or g_entry["action"] != "created"
                    or g_entry["installedSha256"] != rg["installedSha256"]
                ):
                    errors.append("manifest reviewedRetainedGuard 与已安装 Core guard 不一致。")
                elif src_g_hash != rg["distributionSha256"] or installed_guard_hash != rg["installedSha256"]:
                    errors.append("manifest reviewedRetainedGuard 的来源或已安装内容哈希不一致。")
                else:
                    retained_guard_hash = rg["installedSha256"]
                    retained_dist_hash = rg["distributionSha256"]

        # Verify created hashes against current distribution when version matches
        if schema_version >= 2 and source_version and manifest_version == source_version:
            for epath, entry in inventory_by_path.items():
                if entry["action"] != "created":
                    continue
                owner_dir = source_root / "core" if entry["source"] == "core" else source_root / "packs" / entry["source"]
                src_f = owner_dir / epath
                if src_f.is_file():
                    src_h = sha256_file(src_f)
                    if epath == "scripts/delivery_guard.py" and retained_guard_hash:
                        if src_h != retained_dist_hash:
                            errors.append(f"reviewedRetainedGuard 流程源哈希不一致：{epath}")
                        else:
                            messages = notes if reviewed_guard_sha256 == retained_guard_hash else warnings
                            messages.append("Core delivery guard 已明确审阅并保留定制内容。")
                    elif entry["installedSha256"] != src_h:
                        errors.append(f"manifest created 文件哈希与流程源不一致：{epath}")

        if schema_version >= 2:
            g_entry = inventory_by_path.get("scripts/delivery_guard.py")
            if g_entry is None or g_entry["source"] != "core" or g_entry["action"] != "created":
                errors.append("Core delivery guard 缺少可信的 created 文件归属。")
            elif installed_guard_hash is not None and installed_guard_hash != g_entry["installedSha256"]:
                errors.append("Core delivery guard 当前内容与安装哈希不一致。")

        # Verify every installed pack's files exist and have matching inventory ownership
        project_owned_set: set[str] = set()
        if isinstance(ug, dict):
            raw_owned = ug.get("projectOwned", ug.get("projectOwnedPaths"))
            if isinstance(raw_owned, list):
                project_owned_set = {str(p) for p in raw_owned}

        for pack in installed_packs:
            pack_dir = source_root / "packs" / pack
            if not pack_dir.is_dir():
                continue
            for rel_posix, _ in walk_overlay_files(pack_dir):
                if not (target_root / rel_posix).is_file() and rel_posix not in project_owned_set:
                    errors.append(f"流程包 {pack} 缺少文件：{rel_posix}")
                if schema_version >= 2:
                    inv = inventory_by_path.get(rel_posix)
                    if inv is None:
                        errors.append(f"manifest 文件归属清单缺少流程包文件：{rel_posix}")
                    elif inv["source"] != pack:
                        errors.append(f"manifest 将 {rel_posix} 归属于 {inv['source']}，而不是 {pack}")

        if schema_version >= 2:
            for rel_posix in core_overlay_files:
                inv = inventory_by_path.get(rel_posix)
                if inv is None:
                    errors.append(f"manifest 文件归属清单缺少 Core 文件：{rel_posix}")
                elif inv["source"] != "core":
                    errors.append(f"manifest 将 Core 文件 {rel_posix} 归属于 {inv['source']}")

    if reviewed_guard_sha256 is not None and reviewed_guard_sha256 != retained_guard_hash:
        errors.append("Core delivery guard 与独立提供的审阅哈希不一致，或缺少已验证的审阅记录。")

    verified_shared_paths: set[str] = set()
    for path in dict.fromkeys(shared_paths):
        try:
            _verify_shared_path(source_root, target_root, path, inventory_by_path)
        except (OSError, ValueError, WorkflowError, subprocess.SubprocessError) as exc:
            errors.append(f"共享文件 {path} 核验失败：{exc}")
        else:
            verified_shared_paths.add(path)
            notes.append(f"已核验团队共享文件：{path}")

    # Check Git exclude block
    git_ctx = detect_git_exclude(target_root)
    if git_ctx.available and git_ctx.exclude_path is not None:
        if not git_ctx.exclude_path.is_file():
            warnings.append(f"Git info/exclude 不存在：{git_ctx.exclude_path}")
        else:
            ex_text = git_ctx.exclude_path.read_text(encoding="utf-8", errors="replace")
            try:
                bounds = validate_managed_exclude_block(ex_text, label=str(git_ctx.exclude_path))
            except WorkflowError as exc:
                warnings.append(exc.message)
                bounds = None
            if bounds is None:
                if EXCLUDE_BLOCK_START not in ex_text and EXCLUDE_BLOCK_END not in ex_text:
                    warnings.append(f"Git info/exclude 缺少 dev-workflow 受管区块：{git_ctx.exclude_path}")
            else:
                block_lines = set(ex_text.splitlines()[bounds[0] + 1 : bounds[1]])
                expected_patterns = build_managed_exclude_patterns(
                    git_ctx, installed_packs, list(inventory_by_path.values())
                )
                for pat in expected_patterns:
                    if pat not in block_lines:
                        warnings.append(f"Git info/exclude 受管区块缺少排除规则：{pat}")
        warnings.extend(
            f"文件已被 Git 跟踪，info/exclude 无法阻止上传：{item} (info/exclude cannot prevent upload: {item})"
            for item in _check_git_tracked_paths(
                git_ctx,
                target_root,
                list(inventory_by_path.values()),
                prefix_text="",
                shared_paths=frozenset(verified_shared_paths),
            )
        )
        warnings.extend(_check_git_ignore_effective(git_ctx, target_root))

    # Check WORKFLOW-ADOPTION.md header status (never read body prose!)
    adoption_path = target_root / "docs" / "WORKFLOW-ADOPTION.md"
    adoption_status = "missing"
    if adoption_path.is_file() and not is_linked(adoption_path):
        ad_text = adoption_path.read_text(encoding="utf-8-sig", errors="replace")
        parsed_status = parse_header_field(ad_text, "status", VALID_ONBOARDING)
        if not parsed_status:
            errors.append("WORKFLOW-ADOPTION.md 缺少有效的文件头 status。")
        else:
            adoption_status = parsed_status
            if adoption_status == "ready" and re.search(r"^- \[ \] ", ad_text, re.M):
                warnings.append("WORKFLOW-ADOPTION.md 已标记 ready，但仍有未勾选的接入项。")
    else:
        errors.append("缺少 docs/WORKFLOW-ADOPTION.md。")

    if manifest_status != "missing" and adoption_status != "missing" and manifest_status != adoption_status:
        errors.append(f"manifest 与 WORKFLOW-ADOPTION 状态不一致：{manifest_status} / {adoption_status}")

    # Check feature-catalog if installed
    if "feature-catalog" in installed_packs:
        try:
            fc_script = resolve_safe_path(target_root, "scripts/feature_catalog.py")
        except WorkflowError as exc:
            errors.append(exc.message)
            fc_script = None
        if fc_script is None or not fc_script.is_file():
            errors.append("缺少 scripts/feature_catalog.py。")
        else:
            if overview:
                fc_script = source_root / "packs/feature-catalog/scripts/feature_catalog.py"
            flags = ["-E", "-s", "-X", "utf8"] if overview else []
            proc = subprocess.run(
                [sys.executable, "-B", *flags, str(fc_script), "--root", str(target_root), "--check"],
                cwd=source_root if overview else None,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                env={**os.environ, "PYTHONUTF8": "1"},
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip() or "feature-catalog --check 失败"
                if manifest_status == "ready" or adoption_status == "ready":
                    errors.append(f"feature-catalog 检查未通过：{detail}")
                else:
                    warnings.append(f"feature-catalog 尚未初始化或矩阵未同步：{detail}")

    # Check WORKING-CONTEXT.md status
    ctx_path = target_root / "docs" / "WORKING-CONTEXT.md"
    if ctx_path.is_file() and not is_linked(ctx_path):
        ctx_text = ctx_path.read_text(encoding="utf-8-sig", errors="replace")
        ctx_status = parse_header_field(ctx_text, "status", {"active", "inactive"})
        if not ctx_status:
            errors.append("WORKING-CONTEXT.md 缺少有效的 active/inactive 状态。")

    # Check placeholders
    for rel_init in ("docs/PROJECT-SUMMARY.md", "docs/WORKFLOW-ADOPTION.md"):
        init_p = target_root / rel_init
        if init_p.is_file() and not is_linked(init_p):
            txt = init_p.read_text(encoding="utf-8", errors="replace")
            if PLACEHOLDER_RE.search(txt):
                warnings.append(f"仍包含接入占位内容：{rel_init}")

    # Check workflow.config.json if present or referenced
    cfg_file = target_root / "workflow.config.json"
    if cfg_file.exists() or is_linked(cfg_file) or (manifest is not None and "projectConfiguration" in manifest):
        _, out_json, _ = run_config_action("check", repo=target_root)
        if out_json:
            cfg_rep = json.loads(out_json)
            for item in cfg_rep.get("errors", []):
                errors.append(f"{item['code']}: {item['message']}")
            for item in cfg_rep.get("warnings", []):
                warnings.append(f"{item['code']}: {item['message']}")

    lines: list[str] = ["dev-workflow audit", f"target: {target_root}"]
    if manifest is not None:
        lines.append(f"workflowVersion: {manifest_version or 'unknown'}")
        lines.append(f"installedPacks: {' '.join(installed_packs) if installed_packs else 'none'}")
        lines.append(f"onboarding: {manifest_status}")
    for err in errors:
        lines.append(f"[error] {err}")
    for warn in warnings:
        lines.append(f"[warn] {warn}")
    for note in notes:
        lines.append(f"[note] {note}")

    if errors:
        result_state = "invalid"
        exit_code = 1
        lines.append("result: invalid")
    elif manifest_status == "pending" or adoption_status == "pending":
        result_state = "pending"
        exit_code = 2
        lines.append("result: pending (完成首次项目画像后再依据项目事实修改代码)")
    elif manifest_status == "blocked" or adoption_status == "blocked":
        result_state = "blocked"
        exit_code = 2
        lines.append("result: blocked (解决接入阻塞后重新审计)")
    elif strict and warnings:
        result_state = "warning"
        exit_code = 1
        lines.append("result: warning (strict 模式将告警视为失败)")
    else:
        result_state = "ready"
        exit_code = 0
        lines.append("result: ready")

    report: dict[str, Any] = {
        "target": str(target_root),
        "workflowVersion": manifest_version or None,
        "installedPacks": installed_packs,
        "onboarding": manifest_status,
        "result": result_state,
        "errors": errors,
        "warnings": warnings,
    }
    if notes:
        report["notes"] = notes
    if overview:
        health = _project_health(source_root, target_root)
        report["health"] = health
        report["delivery"] = dict.fromkeys(("result", "ci", "business", "remote", "production"), "unknown")
        lines.append(f"严格接入审计：{result_state}（退出码 {exit_code}）")
        lines.append(f"项目健康：{health['result']}")
        for key, title in (("doctor", "项目体检"), ("budget", "文档预算")):
            lines.append(f"  {title}：{health[key]['result']}")
            for item in health[key]["issues"]:
                lines.append(f"  [{item['code']}] {item['message']}")
        lines.append("交付就绪度：未知。未验证业务验收、CI、远端和生产状态，不授予操作权限。")
    return exit_code, report, lines


def uninstall_workflow(
    *,
    target: Path,
    packs: list[str] | None = None,
    dry_run: bool = False,
    dist_root: Path | None = None,
) -> tuple[int, list[str], list[str]]:
    """Safely uninstall selected packs or the complete dev-workflow installation."""
    source_root = find_distribution_root(dist_root)
    source_version = read_distribution_version(source_root)
    available_packs = list_available_packs(source_root)

    if is_linked(target):
        raise WorkflowError(ErrorCode.UNSAFE_PATH, f"目标目录不能是符号链接：{target}", exit_code=1)
    if not target.exists() or not target.is_dir():
        raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"目标目录不存在：{target}", exit_code=1)
    target_root = target.resolve()
    if target_root == source_root or target_root.is_relative_to(source_root):
        raise WorkflowError(
            ErrorCode.INVALID_ARGUMENTS,
            "目标目录不能是 dev-workflow 发布仓库或其子目录。",
            exit_code=1,
        )

    full_uninstall = packs is None
    requested_packs = list(packs) if packs is not None else []
    for p in requested_packs:
        if p not in available_packs:
            raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"未知流程包：{p}", exit_code=2)

    metadata_root = target_root / ".dev-workflow"
    manifest_path = metadata_root / "manifest.json"
    for check_p in (
        metadata_root,
        metadata_root / "lifecycle.lock",
        metadata_root / "lifecycle.lock" / "owner.json",
        manifest_path,
    ):
        if is_linked(check_p):
            raise WorkflowError(ErrorCode.UNSAFE_PATH, f"Lifecycle metadata path must not be a symlink: {check_p}")
    cfg_lock_path = metadata_root / "configuration.lock"
    if cfg_lock_path.exists() or is_linked(cfg_lock_path):
        raise WorkflowError(ErrorCode.LOCK_CONFLICT, "Configuration lock is busy; no changes made.")
    if (metadata_root / "lifecycle.lock" / "owner.json").exists():
        raise WorkflowError(ErrorCode.LOCK_CONFLICT, "dev-workflow lifecycle lock is busy; no changes made.")

    if not manifest_path.is_file():
        raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"未找到 {manifest_path}；无法验证安装归属。")
    manifest_fingerprint = sha256_file(manifest_path)
    manifest = load_json_object(manifest_path, label="manifest")

    if manifest.get("managedBy") != "dev-workflow":
        raise WorkflowError(ErrorCode.INVALID_MANIFEST, "目标 manifest 不是由 dev-workflow 管理。")
    sv = manifest.get("schemaVersion")
    if type(sv) is not int or sv not in (1, 2, 3, 4, 5):
        raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"不支持的 manifest schemaVersion：{sv!r}")
    schema_version = sv

    _, retained_guard = _validate_upgrade_state_for_mutation(source_root, target_root, manifest, "uninstall")

    mv = manifest.get("workflowVersion")
    if not isinstance(mv, str) or not SEMVER_RE.fullmatch(mv):
        raise WorkflowError(ErrorCode.INVALID_MANIFEST, "manifest workflowVersion 无效。")
    manifest_version = mv
    if schema_version >= 2 and manifest_version != source_version:
        raise WorkflowError(
            ErrorCode.UNINSTALL_CONFLICT,
            f"卸载器版本 {source_version} 与已安装版本 {manifest_version} 不匹配；请检出 {manifest_version} 对应的卸载器。",
        )

    raw_packs = manifest.get("installedPacks")
    if (
        not isinstance(raw_packs, list)
        or any(not isinstance(p, str) or not PACK_NAME_RE.fullmatch(p) for p in raw_packs)
        or len(raw_packs) != len(set(raw_packs))
        or any(p not in available_packs for p in raw_packs)
    ):
        raise WorkflowError(ErrorCode.INVALID_MANIFEST, "manifest installedPacks 无效。")
    installed_packs = list(raw_packs)

    for req_p in requested_packs:
        if req_p not in installed_packs:
            raise WorkflowError(
                ErrorCode.INVALID_ARGUMENTS,
                f"目标项目未安装流程包：{req_p}",
                exit_code=2,
            )

    if schema_version >= 2:
        policy_errs = _validate_policy_struct(manifest.get("gitPolicy"), schema_version=schema_version)
        if policy_errs:
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "; ".join(policy_errs))

    if schema_version == 5:
        raw_caps = manifest.get("enabledCapabilities", [])
        if (
            not isinstance(raw_caps, list)
            or any(not isinstance(c, str) or c not in CAPABILITY_PACKS for c in raw_caps)
            or len(raw_caps) != len(set(raw_caps))
        ):
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "manifest enabledCapabilities 无效。")

    ob = manifest.get("onboarding")
    if not isinstance(ob, dict) or ob.get("status") not in VALID_ONBOARDING:
        raise WorkflowError(ErrorCode.INVALID_MANIFEST, "manifest onboarding.status 无效。")

    inventory_entries: list[dict[str, Any]] = []
    seen_inv: set[str] = set()
    if schema_version >= 2:
        raw_files = manifest.get("files")
        if not isinstance(raw_files, list) or not raw_files:
            raise WorkflowError(ErrorCode.INVALID_MANIFEST, "manifest files 清单无效。")
        allowed_owners = {"core", *installed_packs}
        for entry in raw_files:
            if not isinstance(entry, dict):
                raise WorkflowError(ErrorCode.INVALID_MANIFEST, "manifest 文件条目无效。")
            epath = normalize_relpath(entry.get("path"))
            esource = entry.get("source")
            eaction = entry.get("action")
            ehash = entry.get("installedSha256")
            if (
                epath in seen_inv
                or not isinstance(esource, str)
                or esource not in allowed_owners
                or eaction not in VALID_ACTIONS
            ):
                raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"manifest 文件归属无效或重复：{epath}")
            seen_inv.add(epath)
            owner_dir = source_root / "core" if esource == "core" else source_root / "packs" / esource
            src_f = owner_dir / epath
            if not src_f.is_file():
                raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"manifest 路径不在对应流程包中：{epath}")
            if eaction == "created":
                if not isinstance(ehash, str) or not SHA256_RE.fullmatch(ehash):
                    raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"created 文件缺少哈希：{epath}")
                src_h = sha256_file(src_f)
                if (
                    epath == "scripts/delivery_guard.py"
                    and retained_guard is not None
                    and ehash == retained_guard["installedSha256"]
                    and src_h == retained_guard["distributionSha256"]
                ):
                    pass
                elif ehash != src_h:
                    raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"伪造的 created 归属哈希：{epath}")
            elif ehash is not None:
                raise WorkflowError(ErrorCode.INVALID_MANIFEST, f"非 created 文件不应带哈希：{epath}")
            inventory_entries.append(
                {
                    "path": epath,
                    "source": esource,
                    "action": eaction,
                    "installedSha256": ehash,
                }
            )
    else:
        for owner in ["core", *installed_packs]:
            owner_dir = source_root / "core" if owner == "core" else source_root / "packs" / owner
            for rel_posix, _ in walk_overlay_files(owner_dir):
                if rel_posix in seen_inv:
                    raise WorkflowError(ErrorCode.UNINSTALL_CONFLICT, f"流程 overlay 路径冲突：{rel_posix}")
                seen_inv.add(rel_posix)
                inventory_entries.append(
                    {
                        "path": rel_posix,
                        "source": owner,
                        "action": "managed-block" if rel_posix == "AGENTS.md" else "legacy",
                        "installedSha256": None,
                    }
                )

    git_ctx = detect_git_exclude(target_root)
    if git_ctx.available and git_ctx.exclude_path and git_ctx.exclude_path.is_file():
        validate_managed_exclude_block(
            git_ctx.exclude_path.read_text(encoding="utf-8", errors="replace"),
            label=str(git_ctx.exclude_path),
        )

    plan_items: list[tuple[str, str, str, Path]] = []
    for entry in sorted(inventory_entries, key=lambda item: item["path"]):
        epath = entry["path"]
        esource = entry["source"]
        eaction = entry["action"]
        ehash = entry["installedSha256"]
        if not full_uninstall and esource not in requested_packs:
            continue
        dest_path = resolve_safe_path(target_root, epath)
        if not dest_path.is_file():
            plan_items.append(("missing", epath, "already missing", dest_path))
            continue
        current_hash = sha256_file(dest_path)
        owner_dir = source_root / "core" if esource == "core" else source_root / "packs" / esource
        source_hash = sha256_file(owner_dir / epath)
        if epath == "AGENTS.md":
            raw_bytes = dest_path.read_bytes()
            s_cnt = raw_bytes.count(CORE_BLOCK_START)
            e_cnt = raw_bytes.count(CORE_BLOCK_END)
            if s_cnt != e_cnt or s_cnt > 1:
                raise WorkflowError(
                    ErrorCode.UNINSTALL_CONFLICT,
                    "AGENTS.md 包含不完整或重复的 AI-WORKFLOW 核心标记；卸载未执行。",
                )
            if eaction == "created" and current_hash == ehash and ehash == source_hash:
                plan_items.append(("delete", epath, "unchanged managed file", dest_path))
            elif s_cnt == 1:
                extract_core_block(raw_bytes)
                plan_items.append(("remove-block", epath, "remove managed core block", dest_path))
            else:
                plan_items.append(("keep", epath, "managed core block is already absent", dest_path))
        elif eaction == "created" and current_hash == ehash and ehash == source_hash:
            plan_items.append(("delete", epath, "unchanged managed file", dest_path))
        elif eaction == "created":
            plan_items.append(("keep", epath, "file was modified after installation", dest_path))
        else:
            plan_items.append(("keep", epath, f"ownership is {eaction}", dest_path))

    out_lines: list[str] = [
        "dev-workflow 卸载 dry-run（未写入文件）" if dry_run else "dev-workflow 卸载",
        f"target: {target_root}",
        "scope: Core 和全部已安装流程包" if full_uninstall else f"scope: {' '.join(requested_packs)}",
    ]
    for kind, epath, reason, _ in plan_items:
        if kind == "delete":
            out_lines.append(f"[delete] {epath}")
        elif kind == "remove-block":
            out_lines.append("[edit] AGENTS.md（移除 AI-WORKFLOW 受管核心区块）")
        elif kind == "missing":
            out_lines.append(f"[skip] {epath}（已不存在）")
        else:
            out_lines.append(f"[keep] {epath}（{reason}）")

    stderr_warnings: list[str] = []
    if dry_run:
        out_lines.append("[delete] .dev-workflow/manifest.json" if full_uninstall else "[update] .dev-workflow/manifest.json")
        if git_ctx.available and git_ctx.exclude_path is not None:
            desc = "移除 dev-workflow managed block" if full_uninstall else "按剩余安装内容重建 managed block"
            out_lines.append(f"[git-exclude] {git_ctx.exclude_path}（dry-run；{desc}）")
        else:
            out_lines.append("[git-exclude] 跳过（目标目录不在 Git 仓库中）")
        return 0, out_lines, stderr_warnings

    with LifecycleLock(target_root, "uninstall"):
        current_fp = sha256_file(manifest_path) if manifest_path.exists() else "missing"
        if current_fp != manifest_fingerprint:
            raise WorkflowError(ErrorCode.LOCK_CONFLICT, "manifest changed during lifecycle preflight; retry.")
        _validate_upgrade_state_for_mutation(source_root, target_root, manifest, "uninstall")
        if cfg_lock_path.exists() or is_linked(cfg_lock_path):
            raise WorkflowError(ErrorCode.LOCK_CONFLICT, "Configuration lock is busy; no changes made.")

        removed_paths: list[Path] = []
        for kind, _, _, dest_path in plan_items:
            if kind == "delete":
                dest_path.unlink(missing_ok=True)
                removed_paths.append(dest_path)
            elif kind == "remove-block":
                cleaned = remove_core_block(dest_path.read_bytes())
                atomic_write_bytes(dest_path, cleaned)

        remaining_packs = [p for p in installed_packs if p not in requested_packs]
        remaining_files = [e for e in inventory_entries if e["source"] not in requested_packs]

        if full_uninstall:
            manifest_path.unlink(missing_ok=True)
        else:
            now = utc_now_iso()
            gp = dict(manifest["gitPolicy"]) if schema_version >= 4 else {
                **(manifest["gitPolicy"] if schema_version >= 2 else {}),
                "pushMode": manifest["gitPolicy"]["pushMode"] if schema_version >= 2 else "manual",
                "pushActor": manifest["gitPolicy"]["pushActor"] if schema_version >= 2 else "user",
                "mergeMode": manifest["gitPolicy"]["mergeMode"] if schema_version >= 2 else "manual",
                "mergeActor": manifest["gitPolicy"]["mergeActor"] if schema_version >= 2 else "user",
                "pullRequestMode": "manual",
                "pullRequestActor": "user",
                "pullRequestRequired": True,
                "ciRequired": True,
                "forcePushAllowed": False,
                "privilegedOperationsDefault": "deny",
                "deleteAllowed": False,
                "policyChangedAt": now,
                "policyChangedBy": "migration",
            }
            updated_manifest: dict[str, Any] = {
                "schemaVersion": 5,
                "managedBy": "dev-workflow",
                "workflowVersion": manifest_version,
                "installedPacks": remaining_packs,
                "enabledCapabilities": manifest.get("enabledCapabilities", []) if schema_version == 5 else [],
                "gitPolicy": gp,
                "files": remaining_files,
                "installedAt": manifest.get("installedAt", now),
                "updatedAt": now,
                "onboarding": manifest["onboarding"],
            }
            if "upgradeState" in manifest and manifest["upgradeState"] is not None:
                updated_manifest["upgradeState"] = manifest["upgradeState"]
            if "projectConfiguration" in manifest and manifest["projectConfiguration"] is not None:
                updated_manifest["projectConfiguration"] = manifest["projectConfiguration"]
            atomic_write_bytes(manifest_path, render_manifest_bytes(updated_manifest))

        if git_ctx.available and git_ctx.exclude_path is not None:
            if git_ctx.exclude_path.exists() or not full_uninstall:
                ex_text = (
                    git_ctx.exclude_path.read_text(encoding="utf-8", errors="replace")
                    if git_ctx.exclude_path.exists()
                    else ""
                )
                has_retained_meta = metadata_root.exists() and any(
                    child.name != "lifecycle.lock" for child in metadata_root.iterdir()
                )
                rem_patterns = (
                    ([_exclude_pattern_for(git_ctx, ".dev-workflow/")] if has_retained_meta else None)
                    if full_uninstall
                    else build_managed_exclude_patterns(git_ctx, remaining_packs, remaining_files)
                )
                new_ex_text = update_managed_exclude_block(
                    ex_text, rem_patterns, label=str(git_ctx.exclude_path)
                )
                if new_ex_text != ex_text:
                    atomic_write_bytes(git_ctx.exclude_path, new_ex_text.encode("utf-8"))
        else:
            out_lines.append("[git-exclude] 跳过（目标目录不在 Git 仓库中）")
            stderr_warnings.append("警告：目标目录不在 Git 仓库中，未清理本地 info/exclude；卸载仍继续。")

        for rpath in removed_paths:
            parent = rpath.parent
            while parent != target_root and parent.is_relative_to(target_root):
                try:
                    parent.rmdir()
                except OSError:
                    break
                parent = parent.parent

    out_lines.append("result: complete")
    return 0, out_lines, stderr_warnings


def main_install(argv: list[str] | None = None, *, dist_root: Path | None = None) -> int:
    """CLI entrypoint compatible with `scripts/install.sh` and `scripts/install.ps1`."""
    ensure_utf8_stdio()
    raw = list(sys.argv[1:] if argv is None else argv)
    dry_run = False
    all_packs = False
    target: str | None = None
    packs_raw: list[str] = []
    packs_seen = False
    enable_caps: list[str] = []
    disable_caps: list[str] = []
    push_mode: str | None = None
    push_actor: str | None = None
    merge_mode: str | None = None
    merge_actor: str | None = None
    pr_mode: str | None = None
    pr_actor: str | None = None
    non_interactive = os.environ.get("DEV_WORKFLOW_NON_INTERACTIVE", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }

    usage_text = (
        "用法：\n"
        "  bash scripts/install.sh --target /path/to/project [options]\n\n"
        "选项：\n"
        "  --packs architecture,design,delivery  安装指定流程包\n"
        "  --all-packs                           安装全部流程包\n"
        "  --enable-capabilities <ids>           启用项目技术能力\n"
        "  --disable-capabilities <ids>          禁用项目技术能力\n"
        "  --push-mode manual|auto               push 审批模式\n"
        "  --push-actor user|ai                  push 执行角色\n"
        "  --merge-mode manual|auto              merge 审批模式\n"
        "  --merge-actor user|ai                 merge 执行角色\n"
        "  --pull-request-mode manual|auto       pull request 审批模式\n"
        "  --pull-request-actor user|ai          pull request 执行角色\n"
        "  --non-interactive                     非交互模式（仅安全默认值或保持既有策略）\n"
        "  --dry-run                             只显示动作，不写文件\n"
        "  -h, --help                            显示帮助\n"
    )

    idx = 0
    try:
        while idx < len(raw):
            arg = raw[idx]
            if arg in ("-h", "--help"):
                print(usage_text, end="")
                return 0
            if arg == "--dry-run":
                dry_run = True
                idx += 1
            elif arg == "--all-packs":
                all_packs = True
                idx += 1
            elif arg == "--non-interactive":
                non_interactive = True
                idx += 1
            elif arg in (
                "--target",
                "--packs",
                "--enable-capabilities",
                "--disable-capabilities",
                "--push-mode",
                "--push-actor",
                "--merge-mode",
                "--merge-actor",
                "--pull-request-mode",
                "--pull-request-actor",
            ):
                if idx + 1 >= len(raw):
                    raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"{arg} 缺少参数值", exit_code=2)
                val = raw[idx + 1]
                idx += 2
                if arg == "--target":
                    target = val
                elif arg == "--packs":
                    packs_seen = True
                    packs_raw.append(val)
                elif arg == "--enable-capabilities":
                    enable_caps.append(val)
                elif arg == "--disable-capabilities":
                    disable_caps.append(val)
                elif arg == "--push-mode":
                    push_mode = val.lower()
                elif arg == "--push-actor":
                    push_actor = val.lower()
                elif arg == "--merge-mode":
                    merge_mode = val.lower()
                elif arg == "--merge-actor":
                    merge_actor = val.lower()
                elif arg == "--pull-request-mode":
                    pr_mode = val.lower()
                elif arg == "--pull-request-actor":
                    pr_actor = val.lower()
            else:
                raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"未知参数：{arg}", exit_code=2)

        parsed_packs = _parse_csv_packs(packs_raw, "--packs") if packs_seen else None
        if not target:
            raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "必须提供 --target", exit_code=2)

        code, out_lines, warn_lines = install_workflow(
            target=Path(target),
            packs=parsed_packs,
            all_packs=all_packs,
            enable_capabilities_csv=",".join(enable_caps),
            disable_capabilities_csv=",".join(disable_caps),
            push_mode=push_mode,
            push_actor=push_actor,
            merge_mode=merge_mode,
            merge_actor=merge_actor,
            pull_request_mode=pr_mode,
            pull_request_actor=pr_actor,
            non_interactive=non_interactive,
            dry_run=dry_run,
            dist_root=dist_root,
        )
        for warn in warn_lines:
            print(warn, file=sys.stderr)
        for line in out_lines:
            print(line)
        return code
    except WorkflowError as exc:
        print(exc.message, file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        print(f"安装失败：{exc}", file=sys.stderr)
        return 1


def main_audit(argv: list[str] | None = None, *, dist_root: Path | None = None) -> int:
    """CLI entrypoint compatible with `scripts/audit.sh` and `scripts/audit.ps1`."""
    ensure_utf8_stdio()
    raw = list(sys.argv[1:] if argv is None else argv)
    target: str | None = None
    strict = False
    overview = False
    as_json = False
    shared_paths: list[str] = []
    reviewed_guard_sha256: str | None = None
    idx = 0
    try:
        while idx < len(raw):
            arg = raw[idx]
            if arg in ("-h", "--help"):
                print("用法：bash scripts/audit.sh --target /path/to/project [--strict] [--overview] [--json] "
                      "[--shared-path PATH]... [--reviewed-guard-sha256 SHA256]\n"
                      "  --overview  汇总严格接入审计、项目健康与交付状态。退出码仅表示严格接入结果。")
                return 0
            if arg == "--strict":
                strict = True
                idx += 1
            elif arg == "--overview":
                overview = True
                idx += 1
            elif arg == "--json":
                as_json = True
                idx += 1
            elif arg in ("--shared-path", "--reviewed-guard-sha256"):
                if idx + 1 >= len(raw) or raw[idx + 1].startswith("--"):
                    raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"{arg} 缺少参数", exit_code=2)
                if arg == "--shared-path":
                    shared_paths.append(raw[idx + 1])
                elif reviewed_guard_sha256 is None:
                    reviewed_guard_sha256 = raw[idx + 1]
                else:
                    raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"{arg} 只能指定一次", exit_code=2)
                idx += 2
            elif arg == "--target":
                if idx + 1 >= len(raw):
                    raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "--target 缺少目录参数", exit_code=2)
                target = raw[idx + 1]
                idx += 2
            else:
                raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"未知参数：{arg}", exit_code=2)
        if not target:
            raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "必须提供 --target", exit_code=2)
        code, report, lines = audit_workflow(
            target=Path(target), strict=strict, overview=overview, dist_root=dist_root,
            shared_paths=tuple(shared_paths), reviewed_guard_sha256=reviewed_guard_sha256,
        )
        if as_json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            for line in lines:
                print(line)
        return code
    except WorkflowError as exc:
        print(exc.message, file=sys.stderr)
        return exc.exit_code


def main_uninstall(argv: list[str] | None = None, *, dist_root: Path | None = None) -> int:
    """CLI entrypoint compatible with `scripts/uninstall.sh` and `scripts/uninstall.ps1`."""
    ensure_utf8_stdio()
    raw = list(sys.argv[1:] if argv is None else argv)
    target: str | None = None
    packs_raw: list[str] = []
    packs_seen = False
    dry_run = False
    idx = 0
    try:
        while idx < len(raw):
            arg = raw[idx]
            if arg in ("-h", "--help"):
                print("用法：bash scripts/uninstall.sh --target /path/to/project [--packs a,b] [--dry-run]")
                return 0
            if arg == "--dry-run":
                dry_run = True
                idx += 1
            elif arg in ("--target", "--packs"):
                if idx + 1 >= len(raw):
                    raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"{arg} 缺少参数值", exit_code=2)
                val = raw[idx + 1]
                idx += 2
                if arg == "--target":
                    target = val
                else:
                    packs_seen = True
                    packs_raw.append(val)
            else:
                raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, f"未知参数：{arg}", exit_code=2)
        parsed_packs = _parse_csv_packs(packs_raw, "--packs") if packs_seen else None
        if not target:
            raise WorkflowError(ErrorCode.INVALID_ARGUMENTS, "必须提供 --target", exit_code=2)
        code, out_lines, warn_lines = uninstall_workflow(
            target=Path(target),
            packs=parsed_packs,
            dry_run=dry_run,
            dist_root=dist_root,
        )
        for warn in warn_lines:
            print(warn, file=sys.stderr)
        for line in out_lines:
            print(line)
        return code
    except WorkflowError as exc:
        print(exc.message, file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        print(f"卸载失败：{exc}", file=sys.stderr)
        return 1
