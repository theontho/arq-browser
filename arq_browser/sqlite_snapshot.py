"""Private, read-only snapshots of Arq's live `backupset.db`.

SQLite can create or modify a database's `-shm` and `-wal` files even when a connection is
opened with `mode=ro`. To guarantee that nothing next to Arq's database is ever touched, the
database and its WAL (if present) are copied into a private temporary directory (an APFS
clone where possible, so this is cheap even for large databases), the WAL is folded into
the copy there, and the copy is opened with `mode=ro&immutable=1`.

The source files are only opened for reading. A copy is retried if the source changes while
it is being taken, and reused until the source changes again. Snapshots are removed when
replaced, when the server shuts down and at interpreter exit; directories left by killed
processes are removed at the next start.
"""

from __future__ import annotations

import atexit
import ctypes
import ctypes.util
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

COPY_ATTEMPTS = 3
SNAPSHOT_PREFIX = "arq-browser-db-"
_SQLITE_MAGIC = b"SQLite format 3\x00"


class DatabaseSnapshotError(RuntimeError):
    """The database could not be snapshotted consistently."""


Signature = tuple[tuple[int, int, int, int], tuple[int, int, int, int] | None]


def _file_signature(path: str) -> tuple[int, int, int, int] | None:
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise DatabaseSnapshotError(f"Not a regular file: {path}")
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def source_signature(db_path: str) -> Signature:
    main = _file_signature(db_path)
    if main is None:
        raise DatabaseSnapshotError(f"Database not found: {db_path}")
    return main, _file_signature(f"{db_path}-wal")


def looks_like_sqlite(path: str) -> bool:
    try:
        with open(path, "rb") as stream:
            return stream.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC
    except OSError:
        return False


_IS_DARWIN: bool = sys.platform == "darwin"


def _clonefile(source: str, target: str) -> bool:
    """APFS copy-on-write clone; False when unsupported (other OS or file system)."""
    if not _IS_DARWIN:
        return False
    libc_name = ctypes.util.find_library("c")
    if not libc_name:
        return False
    clone = ctypes.CDLL(libc_name, use_errno=True).clonefile
    clone.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    clone.restype = ctypes.c_int
    result: int = clone(os.fsencode(source), os.fsencode(target), 0)
    return result == 0


def _copy_read_only(source: str, target: str) -> None:
    if _clonefile(source, target):
        return
    fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as reader, open(target, "xb") as writer:
        shutil.copyfileobj(reader, writer, 1024 * 1024)


@dataclass
class _Snapshot:
    directory: Path
    path: Path
    signature: Signature


class DatabaseSnapshots:
    """One current snapshot per source database, shared by all connections."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._snapshots: dict[str, _Snapshot] = {}

    def _take(self, db_path: str) -> _Snapshot:
        for _attempt in range(COPY_ATTEMPTS):
            before = source_signature(db_path)
            directory = Path(tempfile.mkdtemp(prefix=f"{SNAPSHOT_PREFIX}{os.getpid()}-"))
            target = directory / "backupset.db"
            try:
                _copy_read_only(db_path, str(target))
                if before[1] is not None:
                    _copy_read_only(f"{db_path}-wal", f"{target}-wal")
                if source_signature(db_path) != before:
                    raise DatabaseSnapshotError("changed during copy")
                # Fold the WAL into the private copy, so it can be opened immutable.
                con = sqlite3.connect(target)
                try:
                    con.execute("PRAGMA journal_mode = DELETE").fetchone()
                finally:
                    con.close()
            except DatabaseSnapshotError:
                shutil.rmtree(directory, ignore_errors=True)
                continue
            except (OSError, sqlite3.Error) as exc:
                shutil.rmtree(directory, ignore_errors=True)
                raise DatabaseSnapshotError(f"Cannot snapshot {db_path}: {exc}") from exc
            return _Snapshot(directory, target, before)
        raise DatabaseSnapshotError(
            f"{db_path} kept changing while it was copied; try again when Arq is idle"
        )

    def _current_locked(self, key: str) -> Path:
        """The up-to-date snapshot of `key`; the caller holds the lock."""
        current = self._snapshots.get(key)
        if current is not None and current.signature == source_signature(key):
            return current.path
        fresh = self._take(key)
        self._snapshots[key] = fresh
        if current is not None:
            # Connections already open keep the unlinked file readable until they close.
            shutil.rmtree(current.directory, ignore_errors=True)
        return fresh.path

    def snapshot_path(self, db_path: str) -> Path:
        with self._lock:
            return self._current_locked(os.path.realpath(db_path))

    def connect(self, db_path: str) -> sqlite3.Connection:
        # Open while holding the lock, so another thread cannot replace and delete the
        # snapshot between choosing it and opening it.
        with self._lock:
            uri = self._current_locked(os.path.realpath(db_path)).as_uri()
            con = sqlite3.connect(uri + "?mode=ro&immutable=1", uri=True, check_same_thread=False)
        con.execute("PRAGMA query_only = ON")
        con.execute("PRAGMA temp_store = MEMORY")
        con.execute("PRAGMA cache_size = -131072")  # 128 MB read cache
        return con

    def directories(self) -> list[Path]:
        with self._lock:
            return [s.directory for s in self._snapshots.values()]

    def close(self) -> None:
        with self._lock:
            snapshots, self._snapshots = list(self._snapshots.values()), {}
        for snapshot in snapshots:
            shutil.rmtree(snapshot.directory, ignore_errors=True)


def _process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def remove_stale_snapshots(temp_dir: Path | None = None) -> list[Path]:
    """Delete this user's snapshot directories left behind by processes that have exited
    (for example after SIGKILL). Snapshots of running processes are left alone."""
    base = Path(temp_dir or tempfile.gettempdir())
    removed: list[Path] = []
    for entry in base.glob(f"{SNAPSHOT_PREFIX}*-*"):
        pid_text = entry.name[len(SNAPSHOT_PREFIX) :].split("-", 1)[0]
        try:
            info = entry.lstat()
        except OSError:
            continue
        if (
            not pid_text.isdigit()
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or _process_alive(int(pid_text))
        ):
            continue
        shutil.rmtree(entry, ignore_errors=True)
        removed.append(entry)
    return removed


SNAPSHOTS = DatabaseSnapshots()
# Servers close their snapshots on shutdown (uvicorn re-raises SIGTERM, skipping atexit).
atexit.register(SNAPSHOTS.close)
