"""Project configuration schema validation, resolution, and explicit adoption."""

from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
from typing import Any

from dev_workflow.lock import LifecycleLock, pending_upgrades
from dev_workflow.primitives import (
    PORTABLE_ID_RE,
    atomic_write_bytes,
    dump_json_bytes,
    load_json_object,
    resolve_safe_path,
    sha256_bytes,
    sha256_file,
)

CAPABILITY_PACKS: dict[str, str] = {
    **dict.fromkeys(
        ("api:rest-openapi", "api:graphql", "api:grpc", "api:websocket", "api:sse"),
        "api-governance",
    ),
    **dict.fromkeys(("containers:oci-docker", "containers:compose"), "containers"),
    **dict.fromkeys(
        ("cicd:github-actions", "cicd:gitlab-ci", "cicd:jenkins", "cicd:generic"),
        "delivery-cicd",
    ),
    **dict.fromkeys(
        (
            "deployment:compose",
            "deployment:kubernetes-helm",
            "deployment:vm-systemd",
            "deployment:serverless",
            "deployment:generic",
        ),
        "deployment",
    ),
    "release": "release",
}

CONFIG_NAME = "workflow.config.json"
MANIFEST_NAME = ".dev-workflow/manifest.json"
DEPLOYMENT_PHASES = ("preflight", "deploy", "health", "smoke", "rollback")
DEPLOYMENT_OPTIONAL_PHASES = ("backup", "restore", "migrate")


def portable_identifier(value: object) -> bool:
    """Return True if value is a safe portable identifier."""
    return isinstance(value, str) and PORTABLE_ID_RE.fullmatch(value) is not None


def validate_deployment(deployment: object, commands: object) -> list[str]:
    """Validate declarative deployment blocks inside `workflow.config.json`."""
    errors: list[str] = []
    if not isinstance(deployment, dict) or set(deployment) != {"components", "environments"}:
        return ["deployment must contain exactly components and environments"]
    components = deployment["components"]
    if (
        not isinstance(components, list)
        or not components
        or any(not portable_identifier(name) for name in components)
        or len(components) != len(set(components))
    ):
        errors.append("deployment components must be unique portable identifiers")
    environments = deployment["environments"]
    if not isinstance(environments, dict) or not environments:
        return errors + ["deployment environments must be a nonempty object"]
    for name, environment in environments.items():
        if not portable_identifier(name):
            errors.append("deployment environment names must be portable identifiers")
        if not isinstance(environment, dict) or set(environment) != {
            "capability",
            "target",
            "commands",
            "production",
            "components",
        }:
            errors.append(
                "deployment environment must contain exactly capability, target, production, components and commands"
            )
            continue
        capability = environment["capability"]
        if not isinstance(capability, str) or CAPABILITY_PACKS.get(capability) != "deployment":
            errors.append("deployment capability must be a registered deployment capability ID")
        if not portable_identifier(environment["target"]):
            errors.append("deployment target must be a portable identifier")
        if type(environment["production"]) is not bool:
            errors.append("deployment production must be a boolean")
        selected = environment["components"]
        if (
            not isinstance(selected, list)
            or not selected
            or any(not portable_identifier(item) for item in selected)
            or len(selected) != len(set(selected))
            or not isinstance(components, list)
            or any(item not in components for item in selected)
        ):
            errors.append(
                "deployment environment components must be a nonempty unique subset of deployment components"
            )
        references = environment["commands"]
        if not isinstance(references, dict) or set(references) - set(
            DEPLOYMENT_PHASES + DEPLOYMENT_OPTIONAL_PHASES
        ):
            errors.append("deployment commands must contain only registered deployment phases")
            continue
        for reference in references.values():
            if not portable_identifier(reference) or not isinstance(commands, dict) or reference not in commands:
                errors.append("deployment commands must reference existing root command names")
    return errors


def validate_config(config: dict[str, Any]) -> list[str]:
    """Validate `workflow.config.json` structure and return error messages."""
    errors: list[str] = []
    if type(config.get("schemaVersion")) is not int or config["schemaVersion"] != 1:
        errors.append("schemaVersion must be 1")
    unknown = set(config) - {"schemaVersion", "enabledCapabilities", "commands", "documents", "extensions"}
    if unknown:
        errors.append("unknown project configuration fields: " + ", ".join(sorted(unknown)))
    caps = config.get("enabledCapabilities")
    if not isinstance(caps, list) or any(not isinstance(c, str) or c not in CAPABILITY_PACKS for c in caps):
        errors.append("enabledCapabilities must contain registered capability IDs")
    elif len(caps) != len(set(caps)):
        errors.append("enabledCapabilities contains duplicate IDs")
    for key in ("commands", "documents", "extensions"):
        if not isinstance(config.get(key, {}), dict):
            errors.append(f"{key} must be an object")
    commands_obj = config.get("commands", {})
    if isinstance(commands_obj, dict):
        for name, spec in commands_obj.items():
            if (
                not isinstance(spec, dict)
                or set(spec) - {"command", "cwd"}
                or not isinstance(spec.get("command"), str)
                or not spec["command"].strip()
            ):
                errors.append(f"invalid command declaration: {name}")
            else:
                cwd = spec.get("cwd", ".")
                if not isinstance(cwd, str) or Path(cwd).is_absolute() or ".." in Path(cwd).parts or "\\" in cwd:
                    errors.append(f"command cwd must remain inside project: {name}")
    documents_obj = config.get("documents", {})
    if isinstance(documents_obj, dict):
        for name, value in documents_obj.items():
            if not isinstance(value, str) or not value or Path(value).is_absolute() or ".." in Path(value).parts or "\\" in value:
                errors.append(f"document path must remain inside project: {name}")
    extensions = config.get("extensions", {})
    if isinstance(extensions, dict):
        if set(extensions) - {"release", "deployment"}:
            errors.append("unsupported extension")
        if "deployment" in extensions:
            errors.extend(validate_deployment(extensions["deployment"], commands_obj))
        release = extensions.get("release")
        if release is not None:
            if not isinstance(release, dict) or set(release) - {"strategy", "tagPrefix", "components"}:
                errors.append("invalid release extension")
            elif release.get("strategy") not in {"none", "commit-sha", "semver-tag"}:
                errors.append("release strategy must be none, commit-sha or semver-tag")
            else:
                components = release.get("components", [])
                if (
                    not isinstance(components, list)
                    or any(
                        not isinstance(c, str) or not c or not all(ch.isalnum() or ch in "-_." for ch in c)
                        for c in components
                    )
                    or len(components) != len(set(components))
                ):
                    errors.append("release components must be unique names")
                prefix = release.get("tagPrefix", "v")
                if not isinstance(prefix, str) or any(ch.isspace() or ch in "~^:?*[\\" for ch in prefix):
                    errors.append("invalid release tagPrefix")
    return errors


def resolve_configuration(root: Path) -> dict[str, Any]:
    """Resolve effective project configuration and local manifest snapshot."""
    resolved_root = root.resolve()
    result: dict[str, Any] = {
        "config": {},
        "manifest": {},
        "source": "manifest",
        "capabilities": [],
        "errors": [],
        "warnings": [],
    }

    def add_issue(level: str, code: str, message: str) -> None:
        result[level].append({"code": code, "message": message})

    try:
        manifest_path = resolve_safe_path(resolved_root, MANIFEST_NAME)
        manifest = load_json_object(manifest_path, label="manifest", reject_duplicate_keys=True)
        if manifest.get("managedBy") != "dev-workflow" or manifest.get("schemaVersion") not in (1, 2, 3, 4, 5):
            raise ValueError("not a supported dev-workflow installation")
        result["manifest"] = manifest
        caps = manifest.get("enabledCapabilities", [])
        if (
            not isinstance(caps, list)
            or any(not isinstance(c, str) or c not in CAPABILITY_PACKS for c in caps)
            or len(caps) != len(set(caps))
        ):
            raise ValueError("invalid manifest capabilities")
        result["capabilities"] = caps
    except Exception:
        add_issue("errors", "manifest.invalid", "Installation manifest is missing or invalid.")
        return result

    marker = manifest.get("projectConfiguration")
    if marker is not None and (not isinstance(marker, dict) or type(marker.get("adopted")) is not bool):
        result["capabilities"] = []
        add_issue("errors", "config.state_invalid", "Invalid project configuration adoption marker.")
        return result
    if marker and not marker["adopted"]:
        return result

    try:
        config_path = resolve_safe_path(resolved_root, CONFIG_NAME)
        if not config_path.exists():
            if marker and marker["adopted"]:
                result["capabilities"] = []
                add_issue(
                    "errors",
                    "config.missing",
                    "Adopted configuration is missing; restore it or explicitly withdraw using a valid configuration.",
                )
            return result
        config = load_json_object(config_path, label="workflow.config.json", reject_duplicate_keys=True)
        validation = validate_config(config)
        if validation:
            raise ValueError("; ".join(validation))
        result["config"] = config
    except Exception:
        result["capabilities"] = []
        add_issue("errors", "config.invalid", "Project configuration is invalid; no manifest fallback is allowed.")
        return result

    if marker and marker["adopted"]:
        result["source"] = "project"
        result["capabilities"] = config["enabledCapabilities"]
        if marker.get("sha256") != sha256_file(config_path) or caps != config["enabledCapabilities"]:
            add_issue(
                "warnings",
                "config.drift",
                "Project configuration differs from its local compatibility snapshot; explicitly sync it.",
            )
    else:
        result["source"] = "unadopted"
        result["capabilities"] = []
        add_issue(
            "errors",
            "config.unadopted",
            "Project configuration requires explicit adoption on this machine.",
        )
    return result


def run_config_action(
    action: str,
    *,
    repo: Path,
    enable_csv: str = "",
    disable_csv: str = "",
    create: bool = False,
    dry_run: bool = False,
) -> tuple[int, str, str]:
    """Execute a configuration CLI action and return `(exit_code, stdout, stderr)`."""
    root = repo.resolve()
    try:
        result = resolve_configuration(root)
        config_path = resolve_safe_path(root, CONFIG_NAME)
        manifest_path = resolve_safe_path(root, MANIFEST_NAME)
        if action == "check":
            return int(bool(result["errors"])), json.dumps(result, ensure_ascii=True), ""
        if action == "state":
            has_err = any(e["code"] != "config.unadopted" for e in result["errors"])
            return int(has_err), json.dumps(result["manifest"].get("projectConfiguration")), ""

        errors = [
            e
            for e in result["errors"]
            if not (action in ("adopt", "installer-capabilities", "installer-sync") and e["code"] == "config.unadopted")
        ]
        if action == "installer-capabilities" and not manifest_path.exists():
            if config_path.exists():
                cfg_obj = load_json_object(config_path, label="workflow.config.json")
                if validate_config(cfg_obj):
                    raise ValueError("invalid project configuration")
            errors = []
        if errors:
            raise ValueError("; ".join(e["message"] for e in errors))

        config = deepcopy(result["config"])
        manifest = deepcopy(result["manifest"])
        enabled = [c.strip().lower() for c in enable_csv.split(",") if c.strip()]
        disabled = [c.strip().lower() for c in disable_csv.split(",") if c.strip()]
        if any(c not in CAPABILITY_PACKS for c in enabled + disabled):
            raise ValueError("unknown capability ID")
        if (
            action in ("installer-capabilities", "installer-sync")
            and not (enabled or disabled)
            and any(item["code"] == "config.drift" for item in result["warnings"])
        ):
            raise ValueError("configuration drift requires explicit sync before reinstalling")

        if action == "adopt":
            if not config_path.exists():
                if not create:
                    raise ValueError("adopt requires an existing configuration or --create")
                config = {
                    "schemaVersion": 1,
                    "enabledCapabilities": list(manifest.get("enabledCapabilities", [])),
                    "commands": {},
                    "documents": {},
                    "extensions": {},
                }
            elif not config:
                config = load_json_object(config_path, label="workflow.config.json")
            if validate_config(config):
                raise ValueError("invalid project configuration")
        elif action in ("withdraw", "sync") and result["source"] != "project":
            raise ValueError("no adopted project configuration")

        base_caps = list(
            config["enabledCapabilities"]
            if action == "adopt"
            else manifest.get("enabledCapabilities", [])
            if result["source"] == "unadopted"
            else result["capabilities"]
        )
        caps = [c for c in dict.fromkeys(base_caps + enabled) if c not in disabled]
        if action == "installer-capabilities":
            return 0, "\n".join(caps), ""

        project_active = action == "adopt" or result["source"] == "project"
        writes: list[tuple[Path, dict[str, Any]]]
        if action == "withdraw":
            manifest["enabledCapabilities"] = caps
            manifest["projectConfiguration"] = {"adopted": False}
            writes = [(manifest_path, manifest)]
        elif project_active:
            config["enabledCapabilities"] = caps
            encoded = dump_json_bytes(config)
            manifest["enabledCapabilities"] = caps
            manifest["projectConfiguration"] = {"adopted": True, "sha256": sha256_bytes(encoded)}
            writes = [(config_path, config), (manifest_path, manifest)]
        else:
            manifest["enabledCapabilities"] = caps
            writes = [(manifest_path, manifest)]

        output = {
            "action": action,
            "dryRun": dry_run,
            "capabilities": caps,
            "writes": [str(p.relative_to(root)) for p, _ in writes],
            "permissionsChanged": False,
        }
        if not dry_run:
            with LifecycleLock(root, "configuration", borrow_parent=True):
                if pending_upgrades(root):
                    raise ValueError("Incomplete upgrade transaction; recover it before changing configuration")
                cfg_lock = resolve_safe_path(root, ".dev-workflow/configuration.lock")
                fd = os.open(cfg_lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.close(fd)
                    if load_json_object(manifest_path, label="manifest") != result["manifest"]:
                        raise ValueError("manifest changed during preparation; retry")
                    if config_path.exists() and result["config"] and load_json_object(config_path) != result["config"]:
                        raise ValueError("configuration changed during preparation; retry")
                    for target_path, payload in writes:
                        atomic_write_bytes(target_path, dump_json_bytes(payload))
                finally:
                    cfg_lock.unlink(missing_ok=True)
        return 0, json.dumps(output, ensure_ascii=False), ""
    except Exception as exc:
        msg = (
            str(exc)
            if isinstance(exc, ValueError)
            else "configuration operation failed; check paths, JSON and configuration lock"
        )
        return 1, "", json.dumps({"error": msg})
