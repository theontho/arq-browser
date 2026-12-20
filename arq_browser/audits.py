"""Bloat audits over Arq 7 `backupset.db`: unpacked blobs, SQLite table anatomy, tree churn
and a what-if retention simulator. Read-only; results may be cached as JSON in a separate
cache directory (never next to the backup set).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import NotRequired, TypedDict, cast

from .db_engine import open_ro, placeholders
from .discovery import BackupSetDescriptor

ProgressCallback = Callable[[str, float], None]

TREE_BATCH = 500
NAME_BATCH = 800
MAX_DIR_DEPTH = 5


class CacheLocationError(ValueError):
    """The audit cache directory overlaps Arq's agent directory or a backup set."""


def _resolve_lenient(path: Path) -> Path:
    """Resolve symlinks in the longest existing prefix; the rest is taken lexically."""
    path = Path(os.path.abspath(os.path.expanduser(path)))
    missing: list[str] = []
    existing = path
    while not os.path.lexists(existing) and existing != existing.parent:
        missing.append(existing.name)
        existing = existing.parent
    return Path(os.path.realpath(existing)).joinpath(*reversed(missing))


def _is_within(child: Path, parent: Path) -> bool:
    # Case-insensitive, because the default macOS file system is.
    c, p = str(child).casefold(), str(parent).casefold().rstrip("/")
    return c == p or c.startswith(p + "/") or p == ""


def validate_cache_dir(cache_dir: Path, protected_roots: Iterable[Path]) -> Path:
    """The resolved cache directory, refusing any location inside a protected root."""
    resolved = _resolve_lenient(cache_dir)
    for root in protected_roots:
        if _is_within(resolved, _resolve_lenient(root)):
            raise CacheLocationError(
                f"Audit cache directory {cache_dir} is inside {root}. Audit results are never "
                "written inside Arq's agent directory or a backup set; choose another cache_dir."
            )
    return resolved


class AuditCache:
    """JSON results keyed by set ID and audit kind, outside every protected directory."""

    def __init__(self, directory: Path, protected_roots: Iterable[Path]) -> None:
        self.directory = validate_cache_dir(directory, protected_roots)

    def path(self, desc: BackupSetDescriptor, kind: str, extra: str = "") -> Path:
        digest = hashlib.sha256(f"{desc.set_id}|{kind}|{extra}".encode()).hexdigest()[:16]
        return self.directory / f"{kind}_{digest}.json"

    def load(self, path: Path) -> object | None:
        try:
            with path.open(encoding="utf-8") as stream:
                value: object = json.load(stream)
        except (OSError, ValueError):
            return None
        return value

    def save(self, path: Path, data: object) -> None:
        """Results hold backup paths and sizes: directory 0700, files 0600."""
        tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self.directory.stat().st_mode & 0o077:
                self.directory.chmod(0o700)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream)
            os.replace(tmp, path)
        except OSError:
            tmp.unlink(missing_ok=True)


def _progress(cb: ProgressCallback | None, message: str, fraction: float) -> None:
    if cb:
        cb(message, fraction)


def reconstruct_path_upwards(
    con: sqlite3.Connection,
    tree_id: int,
    parent_cache: dict[int, tuple[int, str] | None],
    root_map: dict[int, tuple[str, int]],
) -> tuple[str, str | None]:
    """Walk up from `tree_id` (via tree_tree_refs.referred_to_tree_id) to a snapshot root.

    Returns (path, folder UUID or None).
    """
    parts: list[str] = []
    cur = tree_id
    seen: set[int] = set()
    folder_uuid: str | None = None
    for _ in range(64):
        if cur in root_map:
            folder_uuid = root_map[cur][0]
            break
        if cur in seen:
            break
        seen.add(cur)
        if cur not in parent_cache:
            row = con.execute(
                """
                SELECT ttr.referring_tree_id, n.name
                FROM tree_tree_refs ttr
                JOIN names n ON n.id = ttr.name_id
                WHERE ttr.referred_to_tree_id = ?
                LIMIT 1
                """,
                (cur,),
            ).fetchone()
            parent_cache[cur] = (row[0], row[1]) if row else None
        parent = parent_cache[cur]
        if parent is None:
            break
        parent_tid, name = parent
        parts.append(name)
        cur = parent_tid
    parts.reverse()
    return ("/" + "/".join(parts)) if parts else "/", folder_uuid


# ---------------------------------------------------------------------------- unpacked


class UnpackedTotals(TypedDict):
    unpackedBlobsCount: int
    unpackedBlobsBytes: int
    liveBlobsCount: int
    liveBytes: int
    historicalOnlyBytes: int
    orphanBlobsCount: int
    orphanBytes: int
    xattrsBlobsCount: int
    xattrsBytes: int
    liveTreesVisited: int
    uniqueOwnerDirs: int
    uniqueFilePaths: int


class FolderUnpackedBytes(TypedDict):
    totalBytes: int
    liveBytes: int
    historicalBytes: int
    blobs: int


class UnpackedFileStat(TypedDict):
    path: str
    folderUUID: str | None
    totalBytes: int
    liveBytes: int
    historicalBytes: int
    uniqueBlobs: int
    treeVersions: int


class UnpackedDirStat(TypedDict):
    path: str
    depth: int
    totalBytes: int
    liveBytes: int
    historicalBytes: int
    uniqueBlobs: int


class UnpackedAudit(TypedDict):
    setId: str
    elapsedSec: float
    totals: UnpackedTotals
    byFolder: dict[str, FolderUnpackedBytes]
    dirsByDepth: dict[str, list[UnpackedDirStat]]
    topGhostDirs: list[UnpackedDirStat]
    topFilesTotal: list[UnpackedFileStat]
    topFilesGhost: list[UnpackedFileStat]
    topFilesChurn: list[UnpackedFileStat]


def _empty_folder_bytes() -> FolderUnpackedBytes:
    return {"totalBytes": 0, "liveBytes": 0, "historicalBytes": 0, "blobs": 0}


def run_unpacked_mega_audit(
    desc: BackupSetDescriptor,
    cache: AuditCache | None = None,
    progress_cb: ProgressCallback | None = None,
    use_cache: bool = True,
) -> UnpackedAudit:
    """Audit every `unpacked_blobs` row (standalone objects in standardobjects/), which
    usually hold most of a set's stored bytes.

    - Top files (by reconstructed path) by stored bytes across all snapshots, including
      multi-version churn and deleted "ghost" files.
    - Top directories (depths 1..5) split into LIVE (in the latest snapshot of a folder)
      and HISTORICAL-ONLY (deleted, excluded or old versions).
    - Orphan unpacked blobs (no tree references).
    - Unpacked extended-attribute bloat.
    """
    cpath = cache.path(desc, "unpacked_mega_audit_v1") if cache else None
    if cache and cpath and use_cache:
        cached = cache.load(cpath)
        if isinstance(cached, dict):
            # Written by this function; a stale shape only affects display.
            return cast(UnpackedAudit, cached)

    t0 = time.time()
    con = open_ro(desc.db_path)
    try:
        _progress(progress_cb, "Loading root snapshot map & unpacked blobs...", 0.05)

        # root tree ID -> (folder UUID, date created)
        root_map: dict[int, tuple[str, int]] = {}
        latest_root_by_folder: dict[str, tuple[int, int]] = {}
        for _rec_id, folder_uuid, created, root_tid in con.execute(
            """
            SELECT br.id, br.backup_folder_uuid, br.date_created, brtr.referred_to_tree_id
            FROM backup_records br
            JOIN backup_record_tree_refs brtr ON brtr.backup_record_id = br.id
            """
        ):
            root_map[root_tid] = (folder_uuid, created)
            prev = latest_root_by_folder.get(folder_uuid)
            if prev is None or created > prev[1]:
                latest_root_by_folder[folder_uuid] = (root_tid, created)

        blob_len: dict[int, int] = dict(
            con.execute("SELECT id, length FROM unpacked_blobs").fetchall()
        )
        total_ub_bytes = sum(blob_len.values())

        _progress(progress_cb, "Collecting live unpacked blobs from latest snapshots...", 0.15)

        # Batched BFS over the latest snapshot of each folder only.
        live_ub_ids: set[int] = set()
        visited_live_trees: set[int] = set()
        queue = [root_tid for (root_tid, _created) in latest_root_by_folder.values()]
        visited_live_trees.update(queue)
        idx = 0
        while idx < len(queue):
            batch = queue[idx : idx + TREE_BATCH]
            idx += len(batch)
            ph = placeholders(batch)
            for (child_tid,) in con.execute(
                "SELECT referred_to_tree_id FROM tree_tree_refs "  # noqa: S608
                f"WHERE referring_tree_id IN ({ph})",
                batch,
            ):
                if child_tid not in visited_live_trees:
                    visited_live_trees.add(child_tid)
                    queue.append(child_tid)
            for (blob_id,) in con.execute(
                "SELECT referred_to_unpacked_blob_id FROM tree_unpacked_blob_refs "  # noqa: S608
                f"WHERE referring_tree_id IN ({ph})",
                batch,
            ):
                live_ub_ids.add(blob_id)

        live_ub_bytes = sum(blob_len.get(b, 0) for b in live_ub_ids)

        _progress(
            progress_cb, "Scanning all unpacked blob references across all snapshots...", 0.40
        )

        # One representative (tree ID, name ID) per unpacked blob, so each blob's bytes are
        # counted once. A live tree is preferred so live paths are attributed correctly.
        blob_rep: dict[int, tuple[int, int]] = {}
        for tid, nid, blob_id in con.execute(
            "SELECT referring_tree_id, name_id, referred_to_unpacked_blob_id "
            "FROM tree_unpacked_blob_refs"
        ):
            if blob_id not in blob_rep or tid in visited_live_trees:
                blob_rep[blob_id] = (tid, nid)

        orphan_ub_ids = [b for b in blob_len if b not in blob_rep]
        orphan_ub_bytes = sum(blob_len[b] for b in orphan_ub_ids)

        _progress(progress_cb, "Reconstructing full paths for unpacked blob owners...", 0.65)

        # Group by (tree, name) so each directory path is reconstructed only once.
        by_tree_name: dict[tuple[int, int], list[int]] = defaultdict(list)
        unique_tids: set[int] = set()
        unique_nids: set[int] = set()
        for blob_id, (tid, nid) in blob_rep.items():
            by_tree_name[(tid, nid)].append(blob_id)
            unique_tids.add(tid)
            unique_nids.add(nid)

        name_map: dict[int, str] = {}
        nid_list = list(unique_nids)
        for i in range(0, len(nid_list), NAME_BATCH):
            chunk = nid_list[i : i + NAME_BATCH]
            sql = f"SELECT id, name FROM names WHERE id IN ({placeholders(chunk)})"  # noqa: S608
            for nid, name in con.execute(sql, chunk):
                name_map[nid] = name

        parent_cache: dict[int, tuple[int, str] | None] = {}
        tree_path_map = {
            tid: reconstruct_path_upwards(con, tid, parent_cache, root_map) for tid in unique_tids
        }

        _progress(progress_cb, "Aggregating directories, files, ghost bytes & churn...", 0.85)

        file_stats: dict[str, UnpackedFileStat] = {}
        dir_stats: dict[str, UnpackedDirStat] = {}
        xattrs_total_bytes = 0
        xattrs_blob_count = 0
        folder_unpacked_bytes: dict[str, FolderUnpackedBytes] = defaultdict(_empty_folder_bytes)

        for (tid, nid), blob_ids in by_tree_name.items():
            dir_path, folder_uuid = tree_path_map[tid]
            fname = name_map.get(nid, f"<id:{nid}>")
            full_path = f"{dir_path.rstrip('/')}/{fname}" if dir_path != "/" else f"/{fname}"

            total_b = 0
            live_b = 0
            for b in blob_ids:
                length = blob_len.get(b, 0)
                total_b += length
                if b in live_ub_ids:
                    live_b += length
            hist_b = total_b - live_b

            if fname.endswith("/xattrs"):
                xattrs_total_bytes += total_b
                xattrs_blob_count += len(blob_ids)

            if folder_uuid:
                fs = folder_unpacked_bytes[folder_uuid]
                fs["totalBytes"] += total_b
                fs["liveBytes"] += live_b
                fs["historicalBytes"] += hist_b
                fs["blobs"] += len(blob_ids)

            fe = file_stats.get(full_path)
            if fe is None:
                file_stats[full_path] = {
                    "path": full_path,
                    "folderUUID": folder_uuid,
                    "totalBytes": total_b,
                    "liveBytes": live_b,
                    "historicalBytes": hist_b,
                    "uniqueBlobs": len(blob_ids),
                    "treeVersions": 1,
                }
            else:
                fe["totalBytes"] += total_b
                fe["liveBytes"] += live_b
                fe["historicalBytes"] += hist_b
                fe["uniqueBlobs"] += len(blob_ids)
                fe["treeVersions"] += 1

            segs = [s for s in dir_path.split("/") if s]
            prefixes = ["/"] + [
                "/" + "/".join(segs[:depth])
                for depth in range(1, min(len(segs), MAX_DIR_DEPTH) + 1)
            ]
            for pref in prefixes:
                de = dir_stats.get(pref)
                if de is None:
                    dir_stats[pref] = {
                        "path": pref,
                        "depth": 0 if pref == "/" else pref.count("/"),
                        "totalBytes": total_b,
                        "liveBytes": live_b,
                        "historicalBytes": hist_b,
                        "uniqueBlobs": len(blob_ids),
                    }
                else:
                    de["totalBytes"] += total_b
                    de["liveBytes"] += live_b
                    de["historicalBytes"] += hist_b
                    de["uniqueBlobs"] += len(blob_ids)

        top_files_total = sorted(file_stats.values(), key=lambda x: x["totalBytes"], reverse=True)
        top_files_ghost = sorted(
            (f for f in file_stats.values() if f["historicalBytes"] > 0),
            key=lambda x: x["historicalBytes"],
            reverse=True,
        )
        top_files_churn = sorted(
            (
                f
                for f in file_stats.values()
                if f["treeVersions"] >= 2 and f["totalBytes"] >= 50_000_000
            ),
            key=lambda x: x["historicalBytes"],
            reverse=True,
        )

        dirs_by_depth: dict[str, list[UnpackedDirStat]] = {}
        for depth in range(1, MAX_DIR_DEPTH + 1):
            same_depth = [v for v in dir_stats.values() if v["depth"] == depth]
            same_depth.sort(key=lambda x: x["totalBytes"], reverse=True)
            dirs_by_depth[str(depth)] = same_depth[:60]

        top_ghost_dirs = sorted(
            (v for v in dir_stats.values() if v["depth"] in (2, 3, 4) and v["historicalBytes"] > 0),
            key=lambda x: x["historicalBytes"],
            reverse=True,
        )

        result: UnpackedAudit = {
            "setId": desc.set_id,
            "elapsedSec": round(time.time() - t0, 2),
            "totals": {
                "unpackedBlobsCount": len(blob_len),
                "unpackedBlobsBytes": total_ub_bytes,
                "liveBlobsCount": len(live_ub_ids),
                "liveBytes": live_ub_bytes,
                "historicalOnlyBytes": total_ub_bytes - live_ub_bytes - orphan_ub_bytes,
                "orphanBlobsCount": len(orphan_ub_ids),
                "orphanBytes": orphan_ub_bytes,
                "xattrsBlobsCount": xattrs_blob_count,
                "xattrsBytes": xattrs_total_bytes,
                "liveTreesVisited": len(visited_live_trees),
                "uniqueOwnerDirs": len(unique_tids),
                "uniqueFilePaths": len(file_stats),
            },
            "byFolder": dict(folder_unpacked_bytes),
            "dirsByDepth": dirs_by_depth,
            "topGhostDirs": top_ghost_dirs[:60],
            "topFilesTotal": top_files_total[:100],
            "topFilesGhost": top_files_ghost[:100],
            "topFilesChurn": top_files_churn[:60],
        }
        if cache and cpath:
            cache.save(cpath, result)
        _progress(progress_cb, "Complete", 1.0)
        return result
    finally:
        con.close()


# ---------------------------------------------------------------------------- dbstat


class DbObjectStat(TypedDict):
    name: str
    type: str
    tableName: str
    pages: int
    totalBytes: int
    payloadBytes: int
    unusedBytes: int
    fillPct: float


class DbTableStat(TypedDict):
    tableName: str
    totalBytes: int
    tableBytes: int
    indexBytes: int
    unusedBytes: int


class DbstatAnatomy(TypedDict):
    setId: str
    unavailable: NotRequired[str]
    elapsedSec: float
    totalBytes: int
    totalUnusedBytes: int
    objects: list[DbObjectStat]
    byTable: list[DbTableStat]


DBSTAT_UNAVAILABLE = (
    "This Python's SQLite was built without the dbstat virtual table "
    "(SQLITE_ENABLE_DBSTAT_VTAB), so exact table sizes are unavailable."
)


def _dbstat_rows(con: sqlite3.Connection) -> list[tuple[str, int, int, int, int]]:
    rows: list[tuple[str, int, int, int, int]] = con.execute(
        """
            SELECT name,
                   count(*) as pages,
                   sum(pgsize) as total_bytes,
                   sum(payload) as payload_bytes,
                   sum(unused) as unused_bytes
            FROM dbstat
            GROUP BY name
            ORDER BY total_bytes DESC
            """
    ).fetchall()
    return rows


def run_dbstat_anatomy(
    desc: BackupSetDescriptor,
    cache: AuditCache | None = None,
    progress_cb: ProgressCallback | None = None,
    use_cache: bool = True,
) -> DbstatAnatomy:
    """Exact bytes and pages of every table and index in backupset.db (SQLite dbstat),
    explaining what makes the local index large."""
    cpath = cache.path(desc, "dbstat_anatomy_v1") if cache else None
    if cache and cpath and use_cache:
        cached = cache.load(cpath)
        if isinstance(cached, dict):
            # Written by this function; a stale shape only affects display.
            return cast(DbstatAnatomy, cached)

    t0 = time.time()
    _progress(progress_cb, "Scanning SQLite dbstat pages (this reads the DB file once)...", 0.1)
    con = open_ro(desc.db_path)
    try:
        try:
            rows = _dbstat_rows(con)
        except sqlite3.OperationalError as exc:
            if "dbstat" not in str(exc):
                raise
            # Some SQLite builds lack the dbstat virtual table; report it, don't cache.
            return {
                "setId": desc.set_id,
                "elapsedSec": round(time.time() - t0, 2),
                "totalBytes": 0,
                "totalUnusedBytes": 0,
                "objects": [],
                "byTable": [],
                "unavailable": DBSTAT_UNAVAILABLE,
            }
        master: dict[str, tuple[str, str]] = {
            r[0]: (r[1], r[2])
            for r in con.execute("SELECT name, type, tbl_name FROM sqlite_master").fetchall()
        }

        items: list[DbObjectStat] = []
        total_bytes = 0
        total_unused = 0
        for name, pages, size, payload, unused in rows:
            obj_type, table_name = master.get(name, ("internal", name))
            total_bytes += size
            total_unused += unused
            items.append(
                {
                    "name": name,
                    "type": obj_type,
                    "tableName": table_name,
                    "pages": pages,
                    "totalBytes": size,
                    "payloadBytes": payload,
                    "unusedBytes": unused,
                    "fillPct": round(100.0 * payload / size, 1) if size else 0.0,
                }
            )

        by_table: dict[str, DbTableStat] = {}
        for it in items:
            entry = by_table.setdefault(
                it["tableName"],
                {
                    "tableName": it["tableName"],
                    "totalBytes": 0,
                    "tableBytes": 0,
                    "indexBytes": 0,
                    "unusedBytes": 0,
                },
            )
            entry["totalBytes"] += it["totalBytes"]
            entry["unusedBytes"] += it["unusedBytes"]
            if it["type"] == "index":
                entry["indexBytes"] += it["totalBytes"]
            else:
                entry["tableBytes"] += it["totalBytes"]

        result: DbstatAnatomy = {
            "setId": desc.set_id,
            "elapsedSec": round(time.time() - t0, 2),
            "totalBytes": total_bytes,
            "totalUnusedBytes": total_unused,
            "objects": items,
            "byTable": sorted(by_table.values(), key=lambda x: x["totalBytes"], reverse=True),
        }
        if cache and cpath:
            cache.save(cpath, result)
        _progress(progress_cb, "Complete", 1.0)
        return result
    finally:
        con.close()


# ---------------------------------------------------------------------------- retention


class TreeChurnDir(TypedDict):
    path: str
    depth: int
    dirRevisions: int
    subtreeTreeNodesToDepth4: int


class PruneSavings(TypedDict):
    unpackedBytesFreed: int
    treesFreed: int


class RetentionPoint(TypedDict):
    recordId: int
    dateCreated: int
    itemSize: int
    containedFilesCount: int
    isComplete: bool
    newUniqueTreesVsNewer: int
    newUnpackedBytesVsNewer: int
    newUnpackedBlobsVsNewer: int
    ifPrunedOlderThanThis: PruneSavings


class RetentionAudit(TypedDict):
    setId: str
    folderUUID: str
    elapsedSec: float
    snapshotCount: int
    folderReachableTrees: int
    totalDbTrees: int
    folderReachableUnpackedBytes: int
    # Freed figures count objects no longer referenced by this folder's retained snapshots.
    # Other folders of the set may still reference them, so with other folders present the
    # figures are upper bounds on what pruning would actually free.
    otherFoldersInSet: int
    freedIsUpperBound: bool
    topTreeChurnDirs: list[TreeChurnDir]
    retentionCurve: list[RetentionPoint]


def run_tree_bloat_and_retention_audit(
    desc: BackupSetDescriptor,
    folder_uuid: str | None = None,
    cache: AuditCache | None = None,
    progress_cb: ProgressCallback | None = None,
    use_cache: bool = True,
) -> RetentionAudit:
    """Audit of one backup folder (default: the largest):

    1. Tree churn: which paths (depth 1..4) produced the most distinct `trees` rows across
       all snapshots. Churning directories are what make the local index and tree packs large.
    2. What-if retention: for each snapshot, the unpacked bytes and trees that would no longer
       be referenced by this folder if every older snapshot were pruned. Only this folder's
       snapshots are walked, so when the set has other folders these are upper bounds: an
       object may still be referenced by another folder and would not be freed.
    3. How many `trees` rows are reachable from this folder's snapshots at all.
    """
    cpath = cache.path(desc, "tree_bloat_retention_v2", folder_uuid or "auto") if cache else None
    if cache and cpath and use_cache:
        cached = cache.load(cpath)
        if isinstance(cached, dict):
            # Written by this function; a stale shape only affects display.
            return cast(RetentionAudit, cached)

    t0 = time.time()
    con = open_ro(desc.db_path)
    try:
        _progress(progress_cb, "Selecting target backup folder & loading snapshots...", 0.05)
        if not folder_uuid:
            row = con.execute(
                """
                SELECT backup_folder_uuid FROM backup_records
                GROUP BY backup_folder_uuid
                ORDER BY COALESCE(max(item_size), 0) DESC, count(*) DESC LIMIT 1
                """
            ).fetchone()
            folder_uuid = str(row[0]) if row else ""

        other_folders = int(
            con.execute(
                "SELECT count(DISTINCT backup_folder_uuid) FROM backup_records "
                "WHERE backup_folder_uuid != ?",
                (folder_uuid,),
            ).fetchone()[0]
        )
        snaps = con.execute(
            """
            SELECT br.id, br.date_created, br.item_size, br.contained_files_count,
                   br.is_complete, brtr.referred_to_tree_id
            FROM backup_records br
            JOIN backup_record_tree_refs brtr ON brtr.backup_record_id = br.id
            WHERE br.backup_folder_uuid = ?
            ORDER BY br.date_created ASC
            """,
            (folder_uuid,),
        ).fetchall()

        _progress(
            progress_cb, f"Analyzing directory tree churn across {len(snaps)} snapshots...", 0.20
        )

        # Distinct tree IDs seen at each path, down to depth 4, across all snapshots.
        path_tree_ids: dict[str, set[int]] = defaultdict(set)
        children_cache: dict[int, list[tuple[str, int]]] = {}

        def load_children(tids: list[int]) -> None:
            missing = [t for t in tids if t not in children_cache]
            for i in range(0, len(missing), TREE_BATCH):
                batch = missing[i : i + TREE_BATCH]
                for b in batch:
                    children_cache[b] = []
                sql = (
                    "SELECT ttr.referring_tree_id, n.name, ttr.referred_to_tree_id "  # noqa: S608
                    "FROM tree_tree_refs ttr JOIN names n ON n.id = ttr.name_id "
                    f"WHERE ttr.referring_tree_id IN ({placeholders(batch)})"
                )
                for parent_tid, name, child_tid in con.execute(sql, batch):
                    children_cache[parent_tid].append((name, child_tid))

        # Level-by-level BFS across all snapshots at once.
        frontier: dict[tuple[str, int], None] = {}
        for *_ignored, root_tid in snaps:
            frontier[("/", root_tid)] = None
            path_tree_ids["/"].add(root_tid)

        for depth in range(1, 5):
            _progress(
                progress_cb,
                f"Walking depth {depth}/4 across all snapshots ({len(frontier):,} tree nodes)...",
                0.20 + depth * 0.12,
            )
            load_children(list({tid for (_p, tid) in frontier}))
            next_frontier: dict[tuple[str, int], None] = {}
            for path, tid in frontier:
                for child_name, child_tid in children_cache.get(tid, ()):
                    child_path = f"/{child_name}" if path == "/" else f"{path}/{child_name}"
                    seen = path_tree_ids[child_path]
                    if child_tid not in seen:
                        seen.add(child_tid)
                        next_frontier[(child_path, child_tid)] = None
            frontier = next_frontier
            if not frontier:
                break

        # Roll distinct-tree counts up to prefixes at depths 1..3.
        prefix_subtree_trees: dict[str, int] = defaultdict(int)
        for path, tids_at_path in path_tree_ids.items():
            segs = [s for s in path.split("/") if s]
            for d in range(1, min(len(segs), 3) + 1):
                prefix_subtree_trees["/" + "/".join(segs[:d])] += len(tids_at_path)

        churn_dirs: list[TreeChurnDir] = [
            {
                "path": path,
                "depth": path.count("/"),
                "dirRevisions": len(path_tree_ids.get(path, ())),
                "subtreeTreeNodesToDepth4": count,
            }
            for path, count in prefix_subtree_trees.items()
        ]
        churn_dirs.sort(
            key=lambda x: (x["subtreeTreeNodesToDepth4"], x["dirRevisions"]), reverse=True
        )

        _progress(progress_cb, "Computing per-snapshot unpacked-blob retention curve...", 0.72)

        blob_len: dict[int, int] = dict(
            con.execute("SELECT id, length FROM unpacked_blobs").fetchall()
        )

        # Walk snapshots newest -> oldest, visiting each tree at most once overall. Trees and
        # blobs first reached from a snapshot are referenced only by it or older snapshots,
        # which gives the exact "prune everything older than T" curve.
        seen_trees: set[int] = set()
        seen_blobs: set[int] = set()
        curve_newest_first: list[RetentionPoint] = []
        for idx_rev, (rid, created, size, files, complete, root_tid) in enumerate(reversed(snaps)):
            if idx_rev % 10 == 0:
                _progress(
                    progress_cb,
                    f"Retention curve: snapshot {idx_rev + 1}/{len(snaps)}...",
                    0.72 + 0.25 * (idx_rev / max(1, len(snaps))),
                )
            new_trees = 0
            new_blob_bytes = 0
            new_blobs = 0
            if root_tid not in seen_trees:
                queue = [root_tid]
                seen_trees.add(root_tid)
                qi = 0
                while qi < len(queue):
                    batch = queue[qi : qi + TREE_BATCH]
                    qi += len(batch)
                    new_trees += len(batch)
                    ph = placeholders(batch)
                    for (child_tid,) in con.execute(
                        "SELECT referred_to_tree_id FROM tree_tree_refs "  # noqa: S608
                        f"WHERE referring_tree_id IN ({ph})",
                        batch,
                    ):
                        if child_tid not in seen_trees:
                            seen_trees.add(child_tid)
                            queue.append(child_tid)
                    for (blob_id,) in con.execute(
                        "SELECT referred_to_unpacked_blob_id "  # noqa: S608
                        f"FROM tree_unpacked_blob_refs WHERE referring_tree_id IN ({ph})",
                        batch,
                    ):
                        if blob_id not in seen_blobs:
                            seen_blobs.add(blob_id)
                            new_blobs += 1
                            new_blob_bytes += blob_len.get(blob_id, 0)

            curve_newest_first.append(
                {
                    "recordId": rid,
                    "dateCreated": created,
                    "itemSize": size or 0,
                    "containedFilesCount": files or 0,
                    "isComplete": bool(complete),
                    "newUniqueTreesVsNewer": new_trees,
                    "newUnpackedBytesVsNewer": new_blob_bytes,
                    "newUnpackedBlobsVsNewer": new_blobs,
                    "ifPrunedOlderThanThis": {"unpackedBytesFreed": 0, "treesFreed": 0},
                }
            )

        # Keeping snapshots >= cutoff frees everything first reached from older snapshots.
        curve = list(reversed(curve_newest_first))  # oldest -> newest
        freed_bytes = 0
        freed_trees = 0
        for point in curve:
            point["ifPrunedOlderThanThis"] = {
                "unpackedBytesFreed": freed_bytes,
                "treesFreed": freed_trees,
            }
            freed_bytes += point["newUnpackedBytesVsNewer"]
            freed_trees += point["newUniqueTreesVsNewer"]

        result: RetentionAudit = {
            "setId": desc.set_id,
            "folderUUID": folder_uuid,
            "elapsedSec": round(time.time() - t0, 2),
            "snapshotCount": len(snaps),
            "folderReachableTrees": len(seen_trees),
            "totalDbTrees": int(con.execute("SELECT count(*) FROM trees").fetchone()[0]),
            "folderReachableUnpackedBytes": sum(blob_len.get(b, 0) for b in seen_blobs),
            "otherFoldersInSet": other_folders,
            "freedIsUpperBound": other_folders > 0,
            "topTreeChurnDirs": churn_dirs[:80],
            "retentionCurve": curve,
        }
        if cache and cpath:
            cache.save(cpath, result)
        _progress(progress_cb, "Complete", 1.0)
        return result
    finally:
        con.close()


# ---------------------------------------------------------------------------- jobs


class JobState(TypedDict):
    jobId: str  # opaque and URL-safe: poll this until the job finishes
    jobKey: str
    generation: int
    status: str  # "running", "done" or "error"
    message: str
    progress: float
    startedAt: float
    finishedAt: float | None
    result: object
    error: str | None


class BackgroundJobManager:
    """Thread-safe background runner with live progress for the heavy audits.

    Each job key (audit kind, set, folder) has one current job. Starting a key again returns
    the current job unless a refresh is requested, which starts a new generation with a new
    job ID that replaces the old one once started.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._current: dict[str, str] = {}
        self._jobs: dict[str, JobState] = {}

    def get(self, job_id: str) -> JobState | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return job.copy() if job else None

    def start(
        self, job_key: str, fn: Callable[[ProgressCallback], object], *, refresh: bool = False
    ) -> JobState:
        with self._lock:
            current_id = self._current.get(job_key)
            current = self._jobs.get(current_id) if current_id else None
            if current is not None and (
                current["status"] == "running" or (current["status"] == "done" and not refresh)
            ):
                return current.copy()
            generation = current["generation"] + 1 if current else 1
            job_id = secrets.token_hex(12)
            state: JobState = {
                "jobId": job_id,
                "jobKey": job_key,
                "generation": generation,
                "status": "running",
                "message": "Starting...",
                "progress": 0.0,
                "startedAt": time.time(),
                "finishedAt": None,
                "result": None,
                "error": None,
            }
            if current_id:
                del self._jobs[current_id]
            self._jobs[job_id] = state
            self._current[job_key] = job_id

        def progress_cb(message: str, fraction: float) -> None:
            with self._lock:
                job = self._jobs.get(job_id)
                if job:
                    job["message"] = message
                    job["progress"] = round(min(max(fraction, 0.0), 1.0), 3)

        def runner() -> None:
            try:
                res = fn(progress_cb)
            except Exception as exc:  # reported to the UI; the server keeps running
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job:
                        job["status"] = "error"
                        job["finishedAt"] = time.time()
                        job["error"] = str(exc)
                return
            with self._lock:
                job = self._jobs.get(job_id)
                if job:
                    job["status"] = "done"
                    job["progress"] = 1.0
                    job["message"] = "Complete"
                    job["finishedAt"] = time.time()
                    job["result"] = res

        threading.Thread(target=runner, daemon=True).start()
        return state.copy()
