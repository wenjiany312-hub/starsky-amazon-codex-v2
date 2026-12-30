"""Unified BackupTransaction and atomic host-manifest commit module (P2 Class 8).

Shared by installer (`starsky_installer.py`, `antigravity_host.py`) and
maintainer tools (`sync_local_hosts.py`, `dev_install_antigravity_local.py`).

Guarantees:
1. Globally unique backup slot allocation inside `backup_dir` (eliminates
   Windows cross-version upgrade same-basename collision, e.g. 3.1.56 -> 3.2.6).
2. Controlled `safe_move` with bounded Windows Defender lock retries and
   cross-device staging cleanup (zero partial-copy pollution; forbids bare
   `shutil.move` into backup slots).
3. `BackupTransaction` context manager with persisted journal and automatic
   1:1 rollback in reverse order on any exception before `commit()`.
4. `commit_host_manifests()` atomic multi-file commit with readback verification
   and full byte-for-byte rollback if any manifest fails to write or verify.
"""
from __future__ import annotations

import errno
import json
import os
import re
import shutil
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping


def safe_replace(
    src: str | Path,
    dst: str | Path,
    *,
    retries: int = 10,
    delay: float = 0.25,
    os_mod: Any = None,
    sleep_fn: Callable[[float], Any] | None = None,
) -> None:
    """Atomic replace with bounded Windows retry for transient Defender/indexer locks."""
    _os = os_mod or os
    _sleep = sleep_fn or time.sleep
    attempts = retries if _os.name == "nt" else 1
    for attempt in range(attempts):
        try:
            _os.replace(src, dst)
            return
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            _sleep(delay)


def safe_rename(
    src: str | Path,
    dst: str | Path,
    *,
    retries: int = 10,
    delay: float = 0.25,
    os_mod: Any = None,
    sleep_fn: Callable[[float], Any] | None = None,
) -> None:
    """Directory/file rename with bounded Windows retry for transient Defender/indexer locks."""
    _os = os_mod or os
    _sleep = sleep_fn or time.sleep
    attempts = retries if _os.name == "nt" else 1
    for attempt in range(attempts):
        try:
            _os.rename(src, dst)
            return
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            _sleep(delay)


def unique_backup_path(backup_root: str | Path, src: str | Path, *, slot: str | None = None) -> Path:
    """Allocate a guaranteed non-existent child path inside backup_root for src."""
    backup_root = Path(backup_root)
    src_name = Path(src).name or "item"
    prefix = re.sub(r"[^A-Za-z0-9._-]+", "_", str(slot)).strip("_") if slot else ""
    base = f"{prefix}_{src_name}" if prefix else src_name
    candidate = backup_root / base
    idx = 1
    while candidate.exists():
        candidate = backup_root / f"{base}_{idx}"
        idx += 1
    return candidate


def _is_cross_device_error(exc: OSError) -> bool:
    return getattr(exc, "errno", None) == errno.EXDEV or getattr(exc, "winerror", None) == 17


def _remove_path_retry(
    path: str | Path,
    *,
    retries: int = 10,
    delay: float = 0.25,
    os_mod: Any = None,
    sleep_fn: Callable[[float], Any] | None = None,
) -> None:
    _os = os_mod or os
    _sleep = sleep_fn or time.sleep
    path = Path(path)
    attempts = retries if _os.name == "nt" else 1
    for attempt in range(attempts):
        try:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            elif path.exists() or path.is_symlink():
                path.unlink()
            return
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            _sleep(delay)


def safe_move(
    src: str | Path,
    dst: str | Path,
    *,
    retries: int = 10,
    delay: float = 0.25,
    unique_on_conflict: bool = False,
    os_mod: Any = None,
    sleep_fn: Callable[[float], Any] | None = None,
    remove_fn: Callable[..., Any] | None = None,
) -> Path:
    """Move path to exact dst with bounded Windows retry and zero partial-copy pollution.

    Avoids shutil.move's same-volume PermissionError fallback to copytree+rmtree, which
    previously left a partial backup directory on attempt 1 and caused subsequent retries
    to nest dst/<src.name> and fail with shutil.Error ('Destination path ... already exists').
    """
    _os = os_mod or os
    _sleep = sleep_fn or time.sleep
    _remove = remove_fn or (
        lambda p, *, retries=10, delay=0.25: _remove_path_retry(
            p, retries=retries, delay=delay, os_mod=_os, sleep_fn=_sleep
        )
    )

    src = Path(src)
    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        if unique_on_conflict:
            dst = unique_backup_path(dst.parent, dst)
        else:
            raise FileExistsError(f"Destination path already exists: {dst}")

    attempts = retries if _os.name == "nt" else 1
    for attempt in range(attempts):
        try:
            _os.rename(src, dst)
            return dst
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            _sleep(delay)
        except OSError as exc:
            if not _is_cross_device_error(exc):
                raise
            tmp_dst = dst.parent / f".moving-{dst.name}-{uuid.uuid4().hex[:8]}"
            try:
                if src.is_dir() and not src.is_symlink():
                    shutil.copytree(src, tmp_dst, symlinks=True)
                else:
                    shutil.copy2(src, tmp_dst)
                safe_rename(tmp_dst, dst, retries=retries, delay=delay, os_mod=_os, sleep_fn=_sleep)
            except Exception:
                shutil.rmtree(tmp_dst, ignore_errors=True)
                raise
            try:
                _remove(src, retries=retries, delay=delay)
                return dst
            except PermissionError:
                if dst.is_dir() and not dst.is_symlink():
                    shutil.rmtree(dst, ignore_errors=True)
                elif dst.exists() or dst.is_symlink():
                    dst.unlink(missing_ok=True)
                if attempt + 1 >= attempts:
                    raise
                _sleep(delay)
    raise PermissionError(f"Failed to move {src} -> {dst}")


def _write_atomic_bytes(
    path: Path,
    payload: bytes,
    *,
    file_mode: int | None = None,
    os_mod: Any = None,
    sleep_fn: Callable[[float], Any] | None = None,
) -> None:
    _os = os_mod or os
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with tmp.open("wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if file_mode is not None and _os.name != "nt":
            tmp.chmod(file_mode)
        safe_replace(tmp, path, os_mod=_os, sleep_fn=sleep_fn)
    finally:
        tmp.unlink(missing_ok=True)


def commit_host_manifests(
    records: Mapping[Path | str, dict[str, Any] | str | bytes],
    *,
    readback: bool = True,
    file_mode: int | None = 0o600,
    os_mod: Any = None,
    sleep_fn: Callable[[float], Any] | None = None,
) -> dict[str, Any]:
    """Atomically commit a set of host manifests (`current.json`, `plugin.json`,
    `runtime-files.json`, `installed_plugins.json`, `sandbox-ready.json`, etc.).

    If any target fails to write or fails byte-exact readback verification, every
    file touched in this batch is restored to its exact prior bytes (or deleted
    if newly created) before re-raising.
    """
    _os = os_mod or os
    normalized: list[tuple[Path, bytes]] = []
    for raw_path, value in records.items():
        p = Path(raw_path)
        if isinstance(value, bytes):
            payload = value
        elif isinstance(value, str):
            payload = value.encode("utf-8")
        else:
            payload = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        normalized.append((p, payload))

    before: dict[Path, bytes | None] = {
        p: (p.read_bytes() if p.exists() else None) for p, _ in normalized
    }
    written: list[Path] = []
    try:
        for p, payload in normalized:
            _write_atomic_bytes(p, payload, file_mode=file_mode, os_mod=_os, sleep_fn=sleep_fn)
            written.append(p)
            if readback and p.read_bytes() != payload:
                raise OSError(f"Manifest readback mismatch: {p}")
        if readback:
            for p, payload in normalized:
                if p.read_bytes() != payload:
                    raise OSError(f"Final manifest readback mismatch: {p}")
    except Exception:
        for p in reversed(written):
            prev = before.get(p)
            try:
                if prev is None:
                    p.unlink(missing_ok=True)
                else:
                    _write_atomic_bytes(p, prev, file_mode=file_mode, os_mod=_os, sleep_fn=sleep_fn)
            except OSError:
                pass
        raise

    return {"committed": [str(p) for p, _ in normalized], "count": len(normalized)}


class BackupTransaction:
    """Transactional backup & 1:1 rollback manager for installer/host upgrades.

    Usage:
        with BackupTransaction(backup_dir) as tx:
            tx.backup(loaded_dir, slot="loaded")
            ...
            tx.commit()
    If an exception escapes before `tx.commit()`, all backed-up paths are
    restored 1:1 in reverse order and tracked temporary/created paths are removed.
    """

    def __init__(
        self,
        backup_dir: str | Path,
        *,
        journal_name: str = ".tx_journal.json",
        keep_backup_on_commit: bool = True,
        retries: int = 10,
        delay: float = 0.25,
        os_mod: Any = None,
        sleep_fn: Callable[[float], Any] | None = None,
        remove_fn: Callable[..., Any] | None = None,
    ) -> None:
        self.backup_dir = Path(backup_dir)
        self.journal_path = self.backup_dir / journal_name
        self.keep_backup_on_commit = keep_backup_on_commit
        self.retries = retries
        self.delay = delay
        self.os_mod = os_mod
        self.sleep_fn = sleep_fn
        self.remove_fn = remove_fn
        self.records: list[tuple[Path, Path]] = []
        self.created_paths: list[Path] = []
        self.committed: bool = False
        self.rolled_back: bool = False

    def _write_journal(self) -> None:
        if not self.backup_dir.exists():
            return
        doc = {
            "schema": 1,
            "committed": self.committed,
            "records": [{"backup": str(b), "original": str(o)} for b, o in self.records],
            "created": [str(p) for p in self.created_paths],
        }
        _write_atomic_bytes(
            self.journal_path,
            (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            file_mode=0o600,
            os_mod=self.os_mod,
            sleep_fn=self.sleep_fn,
        )

    def backup(self, src: str | Path, *, slot: str | None = None) -> Path:
        """Move `src` into a guaranteed unique slot under `backup_dir`."""
        src_path = Path(src)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        target = unique_backup_path(self.backup_dir, src_path, slot=slot)
        moved = safe_move(
            src_path,
            target,
            retries=self.retries,
            delay=self.delay,
            os_mod=self.os_mod,
            sleep_fn=self.sleep_fn,
            remove_fn=self.remove_fn,
        )
        self.records.append((moved, src_path))
        self._write_journal()
        return moved

    def track_created(self, path: str | Path) -> Path:
        """Track a newly created path (without prior backup) to clean up on rollback."""
        p = Path(path)
        self.created_paths.append(p)
        return p

    def commit(self) -> list[tuple[Path, Path]]:
        """Finalize transaction; disables automatic rollback on context exit."""
        self.committed = True
        self.journal_path.unlink(missing_ok=True)
        if not self.keep_backup_on_commit and self.backup_dir.is_dir():
            shutil.rmtree(self.backup_dir, ignore_errors=True)
        elif self.backup_dir.is_dir():
            try:
                if not any(self.backup_dir.iterdir()):
                    self.backup_dir.rmdir()
            except OSError:
                pass
        return list(self.records)

    def rollback(self) -> None:
        """Restore all backed-up paths 1:1 in reverse order and remove partial targets."""
        if self.rolled_back:
            return
        self.rolled_back = True
        for created in reversed(self.created_paths):
            if created.is_dir() and not created.is_symlink():
                shutil.rmtree(created, ignore_errors=True)
            elif created.exists() or created.is_symlink():
                created.unlink(missing_ok=True)

        for backed_up, original in reversed(self.records):
            if backed_up.exists():
                if original.is_dir() and not original.is_symlink():
                    shutil.rmtree(original, ignore_errors=True)
                elif original.exists() or original.is_symlink():
                    original.unlink(missing_ok=True)
                safe_move(
                    backed_up,
                    original,
                    retries=self.retries,
                    delay=self.delay,
                    os_mod=self.os_mod,
                    sleep_fn=self.sleep_fn,
                    remove_fn=self.remove_fn,
                )

        self.journal_path.unlink(missing_ok=True)
        if self.backup_dir.is_dir():
            try:
                if not any(self.backup_dir.iterdir()):
                    self.backup_dir.rmdir()
            except OSError:
                pass

    def __enter__(self) -> BackupTransaction:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc_type is not None and not self.committed:
            self.rollback()
        return False
