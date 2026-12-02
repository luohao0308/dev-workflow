"""Single Source of Truth for security-critical filesystem, JSON, and text primitives."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
from typing import Any

from dev_workflow.errors import ErrorCode, WorkflowError

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
PORTABLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
PACK_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*\Z")
UTC_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\Z"
)

CORE_BLOCK_START = b"<!-- AI-WORKFLOW:CORE:START -->"
CORE_BLOCK_END = b"<!-- AI-WORKFLOW:CORE:END -->"
EXCLUDE_BLOCK_START = "# BEGIN dev-workflow managed excludes"
EXCLUDE_BLOCK_END = "# END dev-workflow managed excludes"


def ensure_utf8_stdio() -> None:
    """Reconfigure standard streams to UTF-8 on Windows when redirected to non-UTF-8 pipes."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if callable(reconf) and enc and enc != "utf8":
            try:
                reconf(encoding="utf-8", errors="backslashreplace")
            except Exception:
                pass


def utc_now_iso(*, compact_z: bool = True) -> str:
    """Return the current UTC timestamp in ISO-8601 / RFC3339 format."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    if compact_z:
        return now.strftime("%Y-%m-%dT%H:%M:%SZ")
    return now.isoformat()


def parse_rfc3339(value: Any, *, label: str = "timestamp") -> datetime:
    """Parse and validate a timezone-aware RFC3339 timestamp string."""
    if not isinstance(value, str) or not value or not UTC_TIMESTAMP_RE.fullmatch(value):
        raise WorkflowError(
            ErrorCode.INVALID_ARGUMENTS,
            f"{label} must be a valid RFC3339 timestamp with timezone",
            field=label,
        )
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise WorkflowError(
            ErrorCode.INVALID_ARGUMENTS,
            f"{label} must be a valid RFC3339 timestamp",
            field=label,
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise WorkflowError(
            ErrorCode.INVALID_ARGUMENTS,
            f"{label} must include an explicit timezone",
            field=label,
        )
    return parsed.astimezone(timezone.utc)


def is_linked(path: Path) -> bool:
    """Return True when path is a symbolic link or Windows reparse point."""
    if path.is_symlink():
        return True
    try:
        attrs = getattr(path.lstat(), "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        return bool(attrs & reparse_flag)
    except FileNotFoundError:
        return False


def ensure_safe_ancestors(path: Path, stop_at: Path | None = None) -> None:
    """Reject symlinks/reparse points along path and its ancestors."""
    resolved_stop = stop_at.resolve() if stop_at is not None else None
    current = Path(os.path.abspath(path))
    while True:
        if is_linked(current):
            raise WorkflowError(
                ErrorCode.UNSAFE_PATH,
                f"Symbolic link or reparse point is refused: {current}",
            )
        if resolved_stop is not None and current == resolved_stop:
            break
        if current.parent == current:
            break
        current = current.parent


def normalize_relpath(value: Any, *, field: str = "path") -> str:
    """Validate and return a normalized POSIX-style repository-relative path."""
    if (
        not isinstance(value, str)
        or not value
        or "\\" in value
        or ":" in value
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise WorkflowError(
            ErrorCode.UNSAFE_PATH,
            f"Invalid relative workflow path: {value!r}",
            field=field,
        )
    posix = PurePosixPath(value)
    parts = value.split("/")
    if posix.is_absolute() or any(part in ("", ".", "..") for part in parts) or posix.as_posix() != value:
        raise WorkflowError(
            ErrorCode.UNSAFE_PATH,
            f"Workflow path must be normalized and project-relative: {value!r}",
            field=field,
        )
    return value


def resolve_safe_path(root: Path, relative: str, *, field: str = "path") -> Path:
    """Resolve a project-relative path while rejecting traversal and intermediate symlinks."""
    if is_linked(root):
        raise WorkflowError(ErrorCode.UNSAFE_PATH, f"Root path is linked: {root}", field=field)
    resolved_root = root.resolve()
    if relative == ".":
        return resolved_root
    clean_rel = normalize_relpath(relative, field=field)
    current = resolved_root
    for part in PurePosixPath(clean_rel).parts:
        current = current / part
        if is_linked(current):
            raise WorkflowError(
                ErrorCode.UNSAFE_PATH,
                f"Symbolic link or reparse point refused inside project: {clean_rel}",
                field=field,
            )
    if not current.resolve().is_relative_to(resolved_root):
        raise WorkflowError(
            ErrorCode.UNSAFE_PATH,
            f"Path escapes project root: {clean_rel}",
            field=field,
        )
    return current


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Read a regular non-linked file and return its SHA-256 hex digest."""
    if is_linked(path) or not path.is_file():
        raise WorkflowError(ErrorCode.UNSAFE_PATH, f"Expected regular file for hashing: {path}")
    return sha256_bytes(path.read_bytes())


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        result[key] = val
    return result


def _reject_nan(constant: str) -> Any:
    raise ValueError(f"Non-standard JSON constant refused: {constant}")


def load_json_object(
    path: Path,
    *,
    label: str = "JSON file",
    max_bytes: int = 16 * 1024 * 1024,
    reject_duplicate_keys: bool = True,
) -> dict[str, Any]:
    """Safely parse a UTF-8 JSON object file, rejecting symlinks, trailing commas, and duplicate keys."""
    if is_linked(path) or not path.is_file():
        raise WorkflowError(ErrorCode.INVALID_JSON, f"{label} is missing or not a regular file: {path}")
    try:
        size = path.stat().st_size
        if size > max_bytes:
            raise WorkflowError(ErrorCode.INVALID_JSON, f"{label} exceeds maximum size ({max_bytes} bytes): {path}")
        raw_text = path.read_text(encoding="utf-8")
        value = json.loads(
            raw_text,
            object_pairs_hook=_no_duplicate_pairs if reject_duplicate_keys else None,
            parse_constant=_reject_nan,
        )
    except WorkflowError:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise WorkflowError(ErrorCode.INVALID_JSON, f"{label} is unreadable or invalid JSON: {path}") from exc
    if not isinstance(value, dict):
        raise WorkflowError(ErrorCode.INVALID_JSON, f"{label} must contain a JSON object: {path}")
    return value


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize value deterministically as compact ASCII JSON bytes for cryptographic signing/hashing."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def dump_json_bytes(value: Any, *, indent: int = 2, ensure_ascii: bool = False) -> bytes:
    """Serialize value as human-readable UTF-8 JSON with a trailing newline."""
    return (json.dumps(value, indent=indent, ensure_ascii=ensure_ascii, allow_nan=False) + "\n").encode("utf-8")


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Atomically write bytes to path via a sibling temp file, fsync, and os.replace."""
    if is_linked(path):
        raise WorkflowError(ErrorCode.UNSAFE_PATH, f"Refusing atomic write to linked path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_mode: int | None = mode
    if existing_mode is None and path.exists():
        existing_mode = stat.S_IMODE(path.stat().st_mode)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if existing_mode is not None and os.name != "nt":
            os.chmod(tmp_path, existing_mode)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def is_ignored_overlay_path(rel_parts: tuple[str, ...]) -> bool:
    """Return True for OS/Python cache artifacts relative to a distribution overlay root."""
    if not rel_parts:
        return False
    filename = rel_parts[-1]
    if filename == ".DS_Store" or filename.endswith((".pyc", ".pyo")):
        return True
    if "__pycache__" in rel_parts[:-1]:
        return True
    return False


def walk_overlay_files(overlay_dir: Path) -> list[tuple[str, Path]]:
    """Return sorted `(relative_posix_path, source_path)` pairs for an overlay directory."""
    if is_linked(overlay_dir) or not overlay_dir.is_dir():
        raise WorkflowError(
            ErrorCode.INVALID_DISTRIBUTION,
            f"Overlay directory is unavailable or linked: {overlay_dir}",
        )
    entries: list[tuple[str, Path]] = []
    for item in sorted(overlay_dir.rglob("*"), key=lambda p: p.relative_to(overlay_dir).as_posix()):
        if is_linked(item):
            raise WorkflowError(
                ErrorCode.UNSAFE_PATH,
                f"Distribution overlay contains a symbolic link: {item}",
            )
        rel_parts = item.relative_to(overlay_dir).parts
        if item.is_dir():
            continue
        if is_ignored_overlay_path(rel_parts):
            continue
        rel_posix = normalize_relpath(item.relative_to(overlay_dir).as_posix())
        entries.append((rel_posix, item))
    entries.sort(key=lambda pair: pair[0])
    return entries


def extract_core_block(data: bytes) -> tuple[bytes, int, int]:
    """Locate and validate unique, line-aligned AI-WORKFLOW core markers in bytes."""
    if data.count(CORE_BLOCK_START) != 1 or data.count(CORE_BLOCK_END) != 1:
        raise WorkflowError(
            ErrorCode.INSTALL_CONFLICT,
            "Core block requires unique complete START and END markers",
        )
    first = data.index(CORE_BLOCK_START)
    last = data.index(CORE_BLOCK_END)
    if first >= last:
        raise WorkflowError(ErrorCode.INSTALL_CONFLICT, "Core block markers are reversed")
    if (first and data[first - 1 : first] != b"\n") or (last and data[last - 1 : last] != b"\n"):
        raise WorkflowError(ErrorCode.INSTALL_CONFLICT, "Core markers must start on their own lines")
    after_start = first + len(CORE_BLOCK_START)
    if data[after_start : after_start + 1] not in (b"\r", b"\n"):
        raise WorkflowError(ErrorCode.INSTALL_CONFLICT, "Core start marker has trailing inline content")
    finish = last + len(CORE_BLOCK_END)
    if data[finish : finish + 2] == b"\r\n":
        finish += 2
    elif data[finish : finish + 1] == b"\n":
        finish += 1
    elif finish != len(data):
        raise WorkflowError(ErrorCode.INSTALL_CONFLICT, "Core end marker has trailing inline content")
    return data[first:finish], first, finish


def remove_core_block(data: bytes) -> bytes:
    """Remove the managed AI-WORKFLOW core block while preserving surrounding user rules."""
    _, start, finish = extract_core_block(data)
    before = data[:start]
    after = data[finish:]
    if before.endswith(b"\r\n\r\n"):
        before = before[:-2]
    elif before.endswith(b"\n\n"):
        before = before[:-1]
    if not before:
        return after.lstrip(b"\r\n")
    if not after:
        return before
    return before + after


def escape_git_exclude_path(value: str) -> str:
    """Escape Git ignore special characters in a literal relative path."""
    if "\r" in value or "\n" in value:
        raise WorkflowError(ErrorCode.UNSAFE_PATH, "Git exclude path cannot contain newlines")
    escaped = value.replace("\\", "\\\\")
    return re.sub(r"[][?*#! ]", lambda m: "\\" + m.group(0), escaped)


def validate_managed_exclude_block(text: str, *, label: str = "info/exclude") -> tuple[int, int] | None:
    """Validate `# BEGIN/END dev-workflow managed excludes` markers, returning line indices or None."""
    lines = text.splitlines()
    starts = [idx for idx, line in enumerate(lines) if line.rstrip("\r") == EXCLUDE_BLOCK_START]
    ends = [idx for idx, line in enumerate(lines) if line.rstrip("\r") == EXCLUDE_BLOCK_END]
    if len(starts) > 1 or len(ends) > 1 or len(starts) != len(ends):
        raise WorkflowError(
            ErrorCode.INSTALL_CONFLICT,
            f"Git exclude 中的 dev-workflow managed block 不完整或重复：{label}",
        )
    if not starts:
        return None
    if starts[0] >= ends[0]:
        raise WorkflowError(
            ErrorCode.INSTALL_CONFLICT,
            f"Git exclude 中的 dev-workflow managed block 标记顺序无效：{label}",
        )
    return starts[0], ends[0]


def update_managed_exclude_block(existing_text: str, patterns: list[str] | None, *, label: str = "info/exclude") -> str:
    """Insert, replace, or remove (when patterns is None) the managed Git exclude block."""
    bounds = validate_managed_exclude_block(existing_text, label=label)
    lines = existing_text.splitlines()
    if bounds is not None:
        start_idx, end_idx = bounds
        # Trim one blank separator line directly before the block when removing.
        prefix = lines[:start_idx]
        suffix = lines[end_idx + 1 :]
        if patterns is None:
            while prefix and prefix[-1] == "" and (not suffix or suffix[0] == ""):
                prefix.pop()
            kept = prefix + suffix
            return ("\n".join(kept) + "\n") if kept else ""
        block = [EXCLUDE_BLOCK_START, *patterns, EXCLUDE_BLOCK_END]
        merged = prefix + block + suffix
        return "\n".join(merged) + "\n"

    if patterns is None:
        return existing_text
    block = [EXCLUDE_BLOCK_START, *patterns, EXCLUDE_BLOCK_END]
    if not lines:
        return "\n".join(block) + "\n"
    sep = [""] if lines[-1] != "" else []
    return "\n".join(lines + sep + block) + "\n"


def parse_header_field(text: str, field_name: str, allowed_values: set[str] | None = None) -> str | None:
    """Extract `field_name: value` from YAML frontmatter or pre-body header lines only.

    Stops at the first Markdown heading (`# `) outside frontmatter so code blocks
    and examples in the document body are never mistaken for authoritative metadata.
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    in_frontmatter = False
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if idx == 0 and stripped == "---":
            in_frontmatter = True
            continue
        if in_frontmatter:
            if stripped == "---":
                break
        else:
            if line.startswith("#"):
                # Allow `# Title` on line 0 followed by metadata lines (`status: active`)
                # before the first `## ` section, matching core WORKING-CONTEXT.md template!
                if line.startswith("## "):
                    break
                continue
        match = re.match(rf"^{re.escape(field_name)}:\s*(\S+)\s*$", line)
        if match:
            val = match.group(1)
            if allowed_values is None or val in allowed_values:
                return val
            return None
    return None
