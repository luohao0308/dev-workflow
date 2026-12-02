"""Cooperative lifecycle mutex and upgrade transaction guard."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import uuid

from dev_workflow.errors import ErrorCode, WorkflowError
from dev_workflow.primitives import is_linked

TRANSACTION_ID_RE = re.compile(r"^[0-9a-f]{32}\Z")


def pending_upgrades(root: Path) -> list[str]:
    """Validate local upgrade transaction history before another lifecycle mutation."""
    resolved_root = root.resolve()
    directory = resolved_root / ".dev-workflow" / "upgrades"
    if any(is_linked(path) for path in (directory.parent, directory)):
        raise ValueError("Upgrade history is linked or reparsed")
    if not directory.exists():
        return []
    result: list[str] = []
    for item in directory.iterdir():
        if is_linked(item) or not item.is_dir() or not TRANSACTION_ID_RE.fullmatch(item.name):
            raise ValueError("Unknown entry in upgrade transaction history")
        journal = item / "journal.json"
        if is_linked(journal) or not journal.is_file():
            raise ValueError("Incomplete upgrade history; inspect before continuing")
        record = json.loads(journal.read_text(encoding="utf-8"))
        if (
            not isinstance(record, dict)
            or type(record.get("schemaVersion")) is not int
            or record["schemaVersion"] != 1
            or record.get("target") != str(resolved_root)
            or record.get("transaction") != item.name
        ):
            raise ValueError("Upgrade journal identity mismatch")
        if record.get("status") not in ("committed", "rolled-back"):
            result.append(item.name)
    return result


def process_alive(pid: int) -> bool | None:
    """Return True if pid is alive, False if definitively exited, or None if unknown."""
    if type(pid) is not int or pid <= 0:
        return None
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return False if ctypes.get_last_error() == 87 else None
        try:
            code = wintypes.DWORD()
            return code.value == 259 if kernel.GetExitCodeProcess(handle, ctypes.byref(code)) else None
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return None


class LifecycleLock:
    """Existence of `owner.json` (`O_CREAT | O_EXCL`), not its directory, is the lock.

    Parent borrowing is a coordination convenience for installer-sync, never an
    execution permission. Live or unknown owners are never stolen.
    """

    def __init__(
        self,
        root: Path,
        operation: str,
        *,
        transaction: str | None = None,
        borrow_parent: bool = False,
        recover: bool = False,
        expected_owner: dict[str, object] | None = None,
    ) -> None:
        self.root = root.resolve()
        self.directory = self.root / ".dev-workflow" / "lifecycle.lock"
        self.path = self.directory / "owner.json"
        self.operation = operation
        self.transaction = transaction
        self.borrow_parent = borrow_parent
        self.recover = recover
        self._expected_owner: str | None = None
        if expected_owner is not None:
            if (
                not recover
                or type(expected_owner) is not dict
                or set(expected_owner) != {"pid", "token", "operation", "transaction"}
                or type(expected_owner["pid"]) is not int
                or expected_owner["pid"] <= 0
                or type(expected_owner["token"]) is not str
                or not TRANSACTION_ID_RE.fullmatch(expected_owner["token"])
                or type(expected_owner["operation"]) is not str
                or expected_owner["transaction"] != transaction
            ):
                raise ValueError("Invalid attested owner for lifecycle recovery")
            self._expected_owner = json.dumps(expected_owner, sort_keys=True, separators=(",", ":"))
        self.token = uuid.uuid4().hex
        self.owned = False

    def __enter__(self) -> LifecycleLock:
        for path in (self.directory.parent, self.directory, self.path):
            if is_linked(path):
                raise ValueError("Lifecycle lock path is linked or a reparse point")
        self.directory.mkdir(parents=True, exist_ok=True)
        if not self.recover:
            return self._acquire()
        guard = self.directory / "recovery.lock"
        if is_linked(guard):
            raise ValueError("Lifecycle recovery guard is linked or a reparse point")
        try:
            descriptor = os.open(guard, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise ValueError("Lifecycle recovery is locked; unknown recovery guards are never stolen") from exc
        try:
            return self._acquire()
        finally:
            os.close(descriptor)
            guard.unlink()

    def _acquire(self) -> LifecycleLock:
        if self._expected_owner is not None and not self.path.exists():
            raise ValueError("Lifecycle attested owner disappeared before recovery")
        if self.path.exists():
            try:
                previous = json.loads(self.path.read_text(encoding="utf-8"))
            except (ValueError, OSError) as exc:
                raise ValueError("Lifecycle lock owner is unreadable; do not remove an unknown lock") from exc
            if not isinstance(previous, dict):
                raise ValueError("Invalid lifecycle lock owner")
            if type(previous.get("pid")) is not int or previous["pid"] <= 0:
                raise ValueError("Invalid lifecycle lock process identity")
            if (
                self.borrow_parent
                and previous.get("operation") == "install"
                and previous["pid"] in (os.getppid(), os.getpid())
            ):
                return self
            if (
                self.recover
                and self.transaction
                and previous.get("transaction") == self.transaction
                and process_alive(previous.get("pid")) is False
            ):
                if self._expected_owner is not None:
                    if is_linked(self.path) or self.path.stat().st_nlink != 1:
                        raise ValueError("Lifecycle attested owner is linked before recovery")
                    current = json.loads(self.path.read_text(encoding="utf-8"))
                    if (
                        current != previous
                        or json.dumps(current, sort_keys=True, separators=(",", ":")) != self._expected_owner
                    ):
                        raise ValueError("Lifecycle attested owner changed before recovery")
                self.path.unlink()
            else:
                raise ValueError("Lifecycle operation is already locked; live or unknown owners are never stolen")
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise ValueError("Lifecycle operation acquired by another process") from exc
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(
                {
                    "pid": os.getpid(),
                    "operation": self.operation,
                    "transaction": self.transaction,
                    "token": self.token,
                },
                stream,
            )
            stream.flush()
            os.fsync(stream.fileno())
        self.owned = True
        return self

    def __exit__(self, *_: object) -> None:
        if self.owned:
            try:
                owner = json.loads(self.path.read_text(encoding="utf-8"))
                if owner.get("token") == self.token:
                    self.path.unlink()
            except (OSError, ValueError, AttributeError):
                pass
            try:
                self.directory.rmdir()
            except OSError:
                pass
            try:
                self.directory.parent.rmdir()
            except OSError:
                pass


# Expose `linked` alias for backward compatibility with installed core scripts.
linked = is_linked

__all__ = ["ErrorCode", "LifecycleLock", "WorkflowError", "linked", "pending_upgrades", "process_alive"]
