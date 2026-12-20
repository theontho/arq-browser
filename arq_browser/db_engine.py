"""Strictly read-only queries against Arq 7 `backupset.db` databases.

Arq's local index lists every snapshot, tree, blob and pack of a set, so browsing and sizing
work even while a set is locked. When the set is unlocked (or unencrypted) and its tree packs
are cached locally, trees are decoded by arq-purge for exact sizes and metadata.
Never writes to any Arq database.
"""

from __future__ import annotations

import os
import sqlite3
import time
from collections.abc import Sequence
from pathlib import Path
from typing import NotRequired, TypedDict

from arq_purge.crypto import Arq7KeySet
from arq_purge.errors import ArqPurgeError
from arq_purge.model import BlobLoc, CompressionType, JsonObject, JsonValue, Node, Tree

from .discovery import BackupSetDescriptor, PlanLogSummary, SetInfo
from .reader import decode_metadata_file, decode_record_file, read_tree_from_pack

MAX_CHUNKS_LISTED = 200
SQL_BATCH = 800


class ArqDatabaseError(RuntimeError):
    """The set has no usable backupset.db."""


def open_ro(db_path: str | None) -> sqlite3.Connection:
    if not db_path or not os.path.isfile(db_path):
        raise ArqDatabaseError("No local backupset.db available for this backup set")
    uri = Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=30.0)
    con.execute("PRAGMA query_only = ON")
    con.execute("PRAGMA temp_store = MEMORY")
    con.execute("PRAGMA cache_size = -131072")  # 128 MB read cache
    return con


def placeholders(values: Sequence[object]) -> str:
    """SQL parameter markers only; values are always bound, never interpolated."""
    return ",".join("?" for _ in values)


def can_decode(desc: BackupSetDescriptor, keyset: Arq7KeySet | None) -> bool:
    return keyset is not None or not desc.is_encrypted


def _set_keyset(desc: BackupSetDescriptor, keyset: Arq7KeySet | None) -> Arq7KeySet | None:
    # Unencrypted sets are read without a keyset even if one was supplied.
    return keyset if desc.is_encrypted else None


# ---------------------------------------------------------------------------- metadata


def get_decoded_folder_meta(
    desc: BackupSetDescriptor, keyset: Arq7KeySet | None
) -> dict[str, JsonObject]:
    """backupfolders/*/backupfolder.json by folder UUID: localPath, name, localMountPoint, ..."""
    out: dict[str, JsonObject] = {}
    if not can_decode(desc, keyset) or not desc.plan_files_dir:
        return out
    bf_root = os.path.join(desc.plan_files_dir, "backupfolders")
    if not os.path.isdir(bf_root):
        return out
    with os.scandir(bf_root) as entries:
        for entry in entries:
            if not entry.is_dir(follow_symlinks=False):
                continue
            path = Path(entry.path) / "backupfolder.json"
            if not path.is_file():
                continue
            try:
                value = decode_metadata_file(path, _set_keyset(desc, keyset))
            except (ArqPurgeError, OSError) as exc:
                out[entry.name] = {"error": str(exc)}
                continue
            out[entry.name] = value if isinstance(value, dict) else {"error": "Not an object"}
    return out


def get_decoded_backup_plan(
    desc: BackupSetDescriptor, keyset: Arq7KeySet | None
) -> JsonValue | None:
    if not can_decode(desc, keyset) or not desc.plan_files_dir:
        return None
    path = Path(desc.plan_files_dir) / "backupplan.json"
    if not path.is_file():
        return None
    return decode_metadata_file(path, _set_keyset(desc, keyset))


def get_decoded_backup_record(
    desc: BackupSetDescriptor, relative_path: str, keyset: Arq7KeySet | None
) -> JsonObject | None:
    """Raises ArqPurgeError for paths outside <plan>/backupfolders/*/backuprecords/."""
    if not can_decode(desc, keyset) or not desc.files_root:
        return None
    return decode_record_file(
        desc.files_root, relative_path, desc.plan_uuid, _set_keyset(desc, keyset)
    )


# ---------------------------------------------------------------------------- summary


class SqliteInfo(TypedDict):
    pageSize: int
    pageCount: int
    freelistCount: int
    dbBytes: int
    freelistBytes: int
    sequences: dict[str, int]


class StorageBucket(TypedDict):
    bucket: str
    files: int
    bytes: int
    deleted: int


class RemoteStorage(TypedDict):
    totalBytes: int
    packFilesCount: int
    packFilesBytes: int
    unpackedBlobsCount: int
    unpackedBlobsBytes: int
    unpackedBlobsDeleted: int
    breakdown: list[StorageBucket]


class RecordsInfo(TypedDict):
    total: int
    firstTs: int | None
    lastTs: int | None
    complete: int
    unreadable: int


class FolderSummary(TypedDict):
    folderUUID: str
    localPath: JsonValue
    name: JsonValue
    localMountPoint: JsonValue
    recordCount: int
    firstTs: int | None
    lastTs: int | None
    maxItemSize: int
    maxFiles: int
    latestRecordId: int | None
    latestItemSize: int
    latestFiles: int
    latestRootTreeId: int | None
    rootPreview: list[str]


class SetSummary(TypedDict):
    setId: str
    elapsedSec: float
    sqlite: SqliteInfo
    remoteStorage: RemoteStorage
    records: RecordsInfo
    foldersCount: int
    folders: list[FolderSummary]
    unlocked: NotRequired[bool]
    descriptor: NotRequired[SetInfo]
    logs: NotRequired[PlanLogSummary | None]


def _root_preview(con: sqlite3.Connection, root_tree_id: int) -> list[str]:
    preview = [
        str(row[0])
        for row in con.execute(
            """
            SELECT n.name FROM tree_tree_refs ttr
            JOIN names n ON n.id = ttr.name_id
            WHERE ttr.referring_tree_id = ?
            ORDER BY n.name LIMIT 8
            """,
            (root_tree_id,),
        ).fetchall()
    ]
    if len(preview) < 4:
        files = [
            str(row[0])
            for row in con.execute(
                """
                SELECT DISTINCT n.name FROM tree_packed_blob_refs tpbr
                JOIN names n ON n.id = tpbr.name_id
                WHERE tpbr.referring_tree_id = ?
                ORDER BY n.name LIMIT 5
                """,
                (root_tree_id,),
            ).fetchall()
        ]
        preview.extend(files[: max(0, 6 - len(preview))])
    return preview


def get_set_summary(desc: BackupSetDescriptor, keyset: Arq7KeySet | None = None) -> SetSummary:
    """Fast summary of a backup set from backupset.db."""
    t0 = time.time()
    con = open_ro(desc.db_path)
    try:
        page_size = int(con.execute("PRAGMA page_size").fetchone()[0])
        page_count = int(con.execute("PRAGMA page_count").fetchone()[0])
        freelist_count = int(con.execute("PRAGMA freelist_count").fetchone()[0])
        seqs = {
            str(name): int(seq)
            for name, seq in con.execute("SELECT name, seq FROM sqlite_sequence").fetchall()
        }

        pack_breakdown: list[StorageBucket] = []
        total_pack_bytes = 0
        total_pack_files = 0
        for bucket, files, total_bytes, deleted in con.execute(
            """
            SELECT
              CASE
                WHEN rd.path LIKE '%/treepacks/%' THEN 'treepacks'
                WHEN rd.path LIKE '%/largeblobpacks/%' THEN 'largeblobpacks'
                WHEN rd.path LIKE '%/blobpacks/%' THEN 'blobpacks'
                ELSE 'other_packs'
              END AS bucket,
              count(*) AS files,
              COALESCE(sum(pf.length), 0) AS total_bytes,
              COALESCE(sum(pf.is_deleted), 0) AS deleted
            FROM pack_files pf
            JOIN relative_dirs rd ON rd.id = pf.relative_dir_id
            GROUP BY bucket
            ORDER BY total_bytes DESC
            """
        ).fetchall():
            total_pack_bytes += total_bytes
            total_pack_files += files
            pack_breakdown.append(
                {"bucket": bucket, "files": files, "bytes": total_bytes, "deleted": deleted}
            )

        unpacked_count, unpacked_bytes, unpacked_deleted = con.execute(
            "SELECT count(*), COALESCE(sum(length), 0), COALESCE(sum(is_deleted), 0) "
            "FROM unpacked_blobs"
        ).fetchone()

        br_row = con.execute(
            """
            SELECT count(*), min(date_created), max(date_created),
                   sum(CASE WHEN is_complete=1 THEN 1 ELSE 0 END),
                   sum(CASE WHEN unreadable=1 THEN 1 ELSE 0 END)
            FROM backup_records
            """
        ).fetchone()

        # Per backup folder summary + sample root child names (works even when locked).
        folder_rows = con.execute(
            """
            SELECT
              br.backup_folder_uuid,
              count(*) as record_count,
              min(br.date_created) as first_ts,
              max(br.date_created) as last_ts,
              COALESCE(max(br.item_size), 0) as max_item_size,
              COALESCE(max(br.contained_files_count), 0) as max_files,
              (SELECT br2.id FROM backup_records br2
               WHERE br2.backup_folder_uuid = br.backup_folder_uuid
               ORDER BY br2.date_created DESC LIMIT 1) as latest_record_id,
              (SELECT br2.item_size FROM backup_records br2
               WHERE br2.backup_folder_uuid = br.backup_folder_uuid
               ORDER BY br2.date_created DESC LIMIT 1) as latest_item_size,
              (SELECT br2.contained_files_count FROM backup_records br2
               WHERE br2.backup_folder_uuid = br.backup_folder_uuid
               ORDER BY br2.date_created DESC LIMIT 1) as latest_files
            FROM backup_records br
            GROUP BY br.backup_folder_uuid
            ORDER BY max_item_size DESC, record_count DESC
            """
        ).fetchall()

        decoded_folders = get_decoded_folder_meta(desc, keyset)
        folders: list[FolderSummary] = []
        for r in folder_rows:
            folder_uuid = str(r[0])
            latest_rec_id = r[6]
            root_tree_row = con.execute(
                "SELECT referred_to_tree_id FROM backup_record_tree_refs "
                "WHERE backup_record_id = ? LIMIT 1",
                (latest_rec_id,),
            ).fetchone()
            root_tree_id = root_tree_row[0] if root_tree_row else None
            meta = decoded_folders.get(folder_uuid, {})
            folders.append(
                {
                    "folderUUID": folder_uuid,
                    "localPath": meta.get("localPath"),
                    "name": meta.get("name"),
                    "localMountPoint": meta.get("localMountPoint"),
                    "recordCount": r[1],
                    "firstTs": r[2],
                    "lastTs": r[3],
                    "maxItemSize": r[4],
                    "maxFiles": r[5],
                    "latestRecordId": latest_rec_id,
                    "latestItemSize": r[7] or 0,
                    "latestFiles": r[8] or 0,
                    "latestRootTreeId": root_tree_id,
                    "rootPreview": (
                        _root_preview(con, root_tree_id) if root_tree_id is not None else []
                    ),
                }
            )

        return {
            "setId": desc.set_id,
            "elapsedSec": round(time.time() - t0, 3),
            "sqlite": {
                "pageSize": page_size,
                "pageCount": page_count,
                "freelistCount": freelist_count,
                "dbBytes": page_size * page_count,
                "freelistBytes": page_size * freelist_count,
                "sequences": seqs,
            },
            "remoteStorage": {
                "totalBytes": total_pack_bytes + unpacked_bytes,
                "packFilesCount": total_pack_files,
                "packFilesBytes": total_pack_bytes,
                "unpackedBlobsCount": unpacked_count,
                "unpackedBlobsBytes": unpacked_bytes,
                "unpackedBlobsDeleted": unpacked_deleted,
                "breakdown": [
                    {
                        "bucket": "standardobjects (unpacked >256KB)",
                        "files": unpacked_count,
                        "bytes": unpacked_bytes,
                        "deleted": unpacked_deleted,
                    },
                    *pack_breakdown,
                ],
            },
            "records": {
                "total": br_row[0],
                "firstTs": br_row[1],
                "lastTs": br_row[2],
                "complete": br_row[3] or 0,
                "unreadable": br_row[4] or 0,
            },
            "foldersCount": len(folders),
            "folders": folders,
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------- snapshots


class SnapshotInfo(TypedDict):
    recordId: int
    folderUUID: str
    relativePath: str | None
    dateCreated: int | None
    isComplete: bool
    unreadable: bool
    containedFilesCount: int
    itemSize: int
    rootTreeId: int | None


def list_snapshots(desc: BackupSetDescriptor, folder_uuid: str | None = None) -> list[SnapshotInfo]:
    con = open_ro(desc.db_path)
    try:
        query = """
            SELECT br.id, br.backup_folder_uuid, br.relative_path, br.date_created,
                   br.is_complete, br.unreadable, br.contained_files_count, br.item_size,
                   brtr.referred_to_tree_id
            FROM backup_records br
            LEFT JOIN backup_record_tree_refs brtr ON brtr.backup_record_id = br.id
        """
        if folder_uuid:
            rows = con.execute(
                query + " WHERE br.backup_folder_uuid = ? ORDER BY br.date_created DESC",
                (folder_uuid,),
            ).fetchall()
        else:
            rows = con.execute(query + " ORDER BY br.date_created DESC").fetchall()
        return [
            {
                "recordId": r[0],
                "folderUUID": r[1],
                "relativePath": r[2],
                "dateCreated": r[3],
                "isComplete": bool(r[4]),
                "unreadable": bool(r[5]),
                "containedFilesCount": r[6] or 0,
                "itemSize": r[7] or 0,
                "rootTreeId": r[8],
            }
            for r in rows
        ]
    finally:
        con.close()


# ---------------------------------------------------------------------------- trees


def decode_tree_for_id(
    con: sqlite3.Connection,
    desc: BackupSetDescriptor,
    tree_id: int,
    keyset: Arq7KeySet | None,
) -> Tree | None:
    """Decode a tree from the locally cached tree pack, or None when it is unavailable."""
    if not can_decode(desc, keyset) or not desc.files_root:
        return None
    row = con.execute(
        """
        SELECT rd.path, pf.filename, t.offset, t.length
        FROM trees t
        JOIN pack_files pf ON pf.id = t.pack_file_id
        JOIN relative_dirs rd ON rd.id = pf.relative_dir_id
        WHERE t.id = ?
        """,
        (tree_id,),
    ).fetchone()
    if not row:
        return None
    rel_dir, fname, offset, length = row
    pack_rel = "/" + f"{str(rel_dir).strip('/')}/{fname}"
    try:
        return read_tree_from_pack(
            desc.files_root, pack_rel, desc.plan_uuid, offset, length, _set_keyset(desc, keyset)
        )
    except (ArqPurgeError, OSError):
        return None


def tree_children(tree: Tree | None) -> dict[str, Node]:
    return dict(tree.children) if tree else {}


class BlobLocInfo(TypedDict):
    blobIdentifier: str
    isPacked: bool
    isLargePack: bool
    relativePath: str | None
    offset: int
    length: int
    stretchEncryptionKey: bool
    compressionType: int


class NodeInfo(TypedDict):
    isTree: bool
    treeBlobLoc: BlobLocInfo | None
    dataBlobLocs: list[BlobLocInfo]
    xattrsBlobLocsCount: int
    itemSize: int
    containedFilesCount: int
    mtimeSec: int
    ctimeSec: int
    createTimeSec: int
    username: str | None
    groupName: str | None
    deleted: bool
    macStMode: int
    isSparse: bool
    sparseLogicalSize: int
    storedBlobBytes: int
    storedXattrsBytes: int


def blob_loc_info(loc: BlobLoc) -> BlobLocInfo:
    return {
        "blobIdentifier": loc.blob_identifier,
        "isPacked": loc.is_packed,
        "isLargePack": loc.is_large_pack,
        "relativePath": loc.relative_path,
        "offset": loc.offset,
        "length": loc.length,
        "stretchEncryptionKey": loc.stretch_encryption_key,
        "compressionType": loc.compression_type,
    }


def node_info(node: Node) -> NodeInfo:
    v4 = node.v4_ext
    return {
        "isTree": node.is_tree,
        "treeBlobLoc": blob_loc_info(node.tree_blob_loc) if node.tree_blob_loc else None,
        "dataBlobLocs": [blob_loc_info(b) for b in node.data_blob_locs],
        "xattrsBlobLocsCount": len(node.xattrs_blob_locs),
        "itemSize": node.item_size,
        "containedFilesCount": node.contained_files_count,
        "mtimeSec": node.modification_time_sec,
        "ctimeSec": node.change_time_sec,
        "createTimeSec": node.creation_time_sec,
        "username": node.user_name,
        "groupName": node.group_name,
        "deleted": node.deleted,
        "macStMode": node.mac_st_mode,
        "isSparse": bool(v4 and v4.is_sparse),
        "sparseLogicalSize": v4.sparse_logical_size if v4 else 0,
        "storedBlobBytes": sum(b.length for b in node.data_blob_locs),
        "storedXattrsBytes": sum(b.length for b in node.xattrs_blob_locs),
    }


class SubtreeStats(TypedDict):
    storedBytes: int
    treeCount: int
    packedBlobs: int
    unpackedBlobs: int
    fileEntries: int
    truncated: bool


class BrowseItem(TypedDict):
    name: str
    isDir: bool
    treeId: int | None
    storedBytes: int | None
    itemSize: int | None
    mtimeSec: int | None
    deleted: bool
    xattrsBytes: int
    sizeSource: str
    treeBlobBytes: NotRequired[int]
    containedFilesCount: NotRequired[int | None]
    subtreeTrees: NotRequired[int]
    truncated: NotRequired[bool]
    packedBytes: NotRequired[int]
    unpackedBytes: NotRequired[int]
    chunks: NotRequired[int]
    isSparse: NotRequired[bool]


class BrowseResult(TypedDict):
    treeId: int
    decrypted: bool
    treeVersion: int | None
    itemCount: int
    elapsedSec: float
    items: list[BrowseItem]


class _FileBlobs(TypedDict):
    packedChunks: int
    packedBytes: int
    unpackedChunks: int
    unpackedBytes: int


def _no_blobs() -> _FileBlobs:
    return {"packedChunks": 0, "packedBytes": 0, "unpackedChunks": 0, "unpackedBytes": 0}


def browse_tree(
    desc: BackupSetDescriptor,
    tree_id: int,
    keyset: Arq7KeySet | None = None,
    compute_dir_sizes: bool = False,
    max_nodes_per_dir: int = 80_000,
) -> BrowseResult:
    """Directory listing of one `tree_id` from backupset.db, enriched with decoded node
    metadata (exact itemSize, containedFilesCount, mtime, deleted) when the tree can be
    decoded, or with a subtree stored-bytes rollup from SQLite on request."""
    t0 = time.time()
    con = open_ro(desc.db_path)
    try:
        decoded = decode_tree_for_id(con, desc, tree_id, keyset)
        nodes = tree_children(decoded)

        dir_rows = con.execute(
            """
            SELECT n.name, ttr.referred_to_tree_id, t.length
            FROM tree_tree_refs ttr
            JOIN names n ON n.id = ttr.name_id
            LEFT JOIN trees t ON t.id = ttr.referred_to_tree_id
            WHERE ttr.referring_tree_id = ?
            ORDER BY n.name
            """,
            (tree_id,),
        ).fetchall()
        packed_rows = con.execute(
            """
            SELECT n.name, count(*) as chunks, COALESCE(sum(pb.length), 0) as stored_bytes
            FROM tree_packed_blob_refs tpbr
            JOIN names n ON n.id = tpbr.name_id
            JOIN packed_blobs pb ON pb.id = tpbr.referred_to_packed_blob_id
            WHERE tpbr.referring_tree_id = ?
            GROUP BY tpbr.name_id
            """,
            (tree_id,),
        ).fetchall()
        unpacked_rows = con.execute(
            """
            SELECT n.name, count(*) as chunks, COALESCE(sum(ub.length), 0) as stored_bytes
            FROM tree_unpacked_blob_refs tubr
            JOIN names n ON n.id = tubr.name_id
            JOIN unpacked_blobs ub ON ub.id = tubr.referred_to_unpacked_blob_id
            WHERE tubr.referring_tree_id = ?
            GROUP BY tubr.name_id
            """,
            (tree_id,),
        ).fetchall()

        file_map: dict[str, _FileBlobs] = {}
        for name, chunks, stored in packed_rows:
            entry = file_map.setdefault(str(name), _no_blobs())
            entry["packedChunks"] += chunks
            entry["packedBytes"] += stored
        for name, chunks, stored in unpacked_rows:
            entry = file_map.setdefault(str(name), _no_blobs())
            entry["unpackedChunks"] += chunks
            entry["unpackedBytes"] += stored

        # Arq indexes extended attributes and ACLs as "<filename>/xattrs" and "<filename>/acl".
        xattrs_bytes_by_name: dict[str, int] = {}
        clean_files: dict[str, _FileBlobs] = {}
        for name, blobs in file_map.items():
            if name.endswith(("/xattrs", "/acl")):
                base = name.rsplit("/", 1)[0]
                xattrs_bytes_by_name[base] = (
                    xattrs_bytes_by_name.get(base, 0)
                    + blobs["packedBytes"]
                    + blobs["unpackedBytes"]
                )
            else:
                clean_files[name] = blobs

        items: list[BrowseItem] = []
        for name, child_tid, tree_blob_len in dir_rows:
            dir_item: BrowseItem = {
                "name": name,
                "isDir": True,
                "treeId": child_tid,
                "treeBlobBytes": tree_blob_len or 0,
                "storedBytes": None,
                "itemSize": None,
                "containedFilesCount": None,
                "mtimeSec": None,
                "deleted": False,
                "xattrsBytes": xattrs_bytes_by_name.get(name, 0),
                "sizeSource": "none",
            }
            node = nodes.get(name)
            if node is not None:
                dir_item["itemSize"] = node.item_size
                dir_item["containedFilesCount"] = node.contained_files_count
                dir_item["mtimeSec"] = node.modification_time_sec
                dir_item["deleted"] = node.deleted
                dir_item["sizeSource"] = "decrypted_tree"
            elif compute_dir_sizes and child_tid is not None:
                stats = compute_subtree_stored_stats(con, child_tid, max_trees=max_nodes_per_dir)
                dir_item["storedBytes"] = stats["storedBytes"]
                dir_item["containedFilesCount"] = stats["fileEntries"]
                dir_item["subtreeTrees"] = stats["treeCount"]
                dir_item["truncated"] = stats["truncated"]
                dir_item["sizeSource"] = "db_rollup"
            items.append(dir_item)

        seen_names = {i["name"] for i in items} | set(clean_files)
        for name, blobs in clean_files.items():
            xattrs = xattrs_bytes_by_name.get(name, 0)
            file_item: BrowseItem = {
                "name": name,
                "isDir": False,
                "treeId": None,
                "storedBytes": blobs["packedBytes"] + blobs["unpackedBytes"] + xattrs,
                "packedBytes": blobs["packedBytes"],
                "unpackedBytes": blobs["unpackedBytes"],
                "xattrsBytes": xattrs,
                "chunks": blobs["packedChunks"] + blobs["unpackedChunks"],
                "itemSize": None,
                "mtimeSec": None,
                "deleted": False,
                "sizeSource": "db_blobs",
            }
            node = nodes.get(name)
            if node is not None:
                file_item["itemSize"] = node.item_size
                file_item["mtimeSec"] = node.modification_time_sec
                file_item["deleted"] = node.deleted
                file_item["isSparse"] = bool(node.v4_ext and node.v4_ext.is_sparse)
                file_item["sizeSource"] = "decrypted_tree"
            items.append(file_item)

        # Entries with no blobs at all (empty files, symlinks) exist only in the decoded tree.
        for name, node in nodes.items():
            if name not in seen_names and not node.is_tree:
                items.append(
                    {
                        "name": name,
                        "isDir": False,
                        "treeId": None,
                        "storedBytes": 0,
                        "packedBytes": 0,
                        "unpackedBytes": 0,
                        "xattrsBytes": 0,
                        "chunks": 0,
                        "itemSize": node.item_size,
                        "mtimeSec": node.modification_time_sec,
                        "deleted": node.deleted,
                        "sizeSource": "decrypted_tree",
                    }
                )

        def sort_key(it: BrowseItem) -> tuple[int, int, str]:
            size = it["itemSize"] if it["itemSize"] is not None else (it["storedBytes"] or 0)
            return (-size, 0 if it["isDir"] else 1, it["name"].lower())

        items.sort(key=sort_key)
        return {
            "treeId": tree_id,
            "decrypted": decoded is not None,
            "treeVersion": decoded.version if decoded else None,
            "itemCount": len(items),
            "elapsedSec": round(time.time() - t0, 3),
            "items": items,
        }
    finally:
        con.close()


def _sum_lengths(con: sqlite3.Connection, table: str, ids: set[int]) -> int:
    total = 0
    id_list = list(ids)
    for i in range(0, len(id_list), SQL_BATCH):
        chunk = id_list[i : i + SQL_BATCH]
        sql = f"SELECT COALESCE(sum(length), 0) FROM {table} WHERE id IN ({placeholders(chunk)})"  # noqa: S608
        total += int(con.execute(sql, chunk).fetchone()[0])
    return total


def compute_subtree_stored_stats(
    con: sqlite3.Connection, root_tree_id: int, max_trees: int = 80_000
) -> SubtreeStats:
    """Batched BFS computing deduplicated stored blob bytes under a single tree_id."""
    visited: set[int] = {root_tree_id}
    queue: list[int] = [root_tree_id]
    packed_ids: set[int] = set()
    unpacked_ids: set[int] = set()
    file_entries = 0
    truncated = False

    batch_size = 400
    idx = 0
    while idx < len(queue):
        batch = queue[idx : idx + batch_size]
        idx += len(batch)
        ph = placeholders(batch)
        for (child_tid,) in con.execute(
            "SELECT referred_to_tree_id FROM tree_tree_refs "  # noqa: S608
            f"WHERE referring_tree_id IN ({ph})",
            batch,
        ):
            if child_tid not in visited:
                if len(visited) >= max_trees:
                    truncated = True
                    continue
                visited.add(child_tid)
                queue.append(child_tid)
        for (bid,) in con.execute(
            "SELECT referred_to_packed_blob_id FROM tree_packed_blob_refs "  # noqa: S608
            f"WHERE referring_tree_id IN ({ph})",
            batch,
        ):
            packed_ids.add(bid)
            file_entries += 1
        for (bid,) in con.execute(
            "SELECT referred_to_unpacked_blob_id FROM tree_unpacked_blob_refs "  # noqa: S608
            f"WHERE referring_tree_id IN ({ph})",
            batch,
        ):
            unpacked_ids.add(bid)
            file_entries += 1

    return {
        "storedBytes": _sum_lengths(con, "packed_blobs", packed_ids)
        + _sum_lengths(con, "unpacked_blobs", unpacked_ids),
        "treeCount": len(visited),
        "packedBlobs": len(packed_ids),
        "unpackedBlobs": len(unpacked_ids),
        "fileEntries": file_entries,
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------- files


class ChunkInfo(TypedDict):
    blobIndex: int
    blobId: int
    blobIdentifier: str
    isPacked: bool
    isLargePack: bool
    relativePath: str
    offset: int
    length: int
    compressionType: int


class FileDetails(TypedDict):
    treeId: int
    filename: str
    decryptedNode: NodeInfo | None
    chunksCount: int
    storedBytes: int
    chunks: list[ChunkInfo]
    chunksTruncated: bool


def _file_chunks(con: sqlite3.Connection, tree_id: int, filename: str) -> list[ChunkInfo]:
    name_row = con.execute("SELECT id FROM names WHERE name = ?", (filename,)).fetchone()
    if not name_row:
        return []
    name_id = name_row[0]
    chunks: list[ChunkInfo] = []
    for idx, bid, ident, off, length, comp, rd_path, pf_name, is_large in con.execute(
        """
        SELECT tpbr.blob_index, pb.id, pb.blob_identifier, pb.offset, pb.length,
               pb.compression_type, rd.path, pf.filename, pf.is_large_pack
        FROM tree_packed_blob_refs tpbr
        JOIN packed_blobs pb ON pb.id = tpbr.referred_to_packed_blob_id
        JOIN pack_files pf ON pf.id = pb.pack_file_id
        JOIN relative_dirs rd ON rd.id = pf.relative_dir_id
        WHERE tpbr.referring_tree_id = ? AND tpbr.name_id = ?
        ORDER BY tpbr.blob_index
        """,
        (tree_id, name_id),
    ).fetchall():
        chunks.append(
            {
                "blobIndex": idx,
                "blobId": bid,
                "blobIdentifier": ident,
                "isPacked": True,
                "isLargePack": bool(is_large),
                "relativePath": f"{str(rd_path).rstrip('/')}/{pf_name}",
                "offset": off,
                "length": length,
                "compressionType": comp,
            }
        )
    for idx, bid, ident, length, comp, rd_path, fname in con.execute(
        """
        SELECT tubr.blob_index, ub.id, ub.blob_identifier, ub.length,
               COALESCE(ub.compression_type, 2), rd.path, ub.filename
        FROM tree_unpacked_blob_refs tubr
        JOIN unpacked_blobs ub ON ub.id = tubr.referred_to_unpacked_blob_id
        JOIN relative_dirs rd ON rd.id = ub.relative_dir_id
        WHERE tubr.referring_tree_id = ? AND tubr.name_id = ?
        ORDER BY tubr.blob_index
        """,
        (tree_id, name_id),
    ).fetchall():
        chunks.append(
            {
                "blobIndex": idx,
                "blobId": bid,
                "blobIdentifier": ident,
                "isPacked": False,
                "isLargePack": False,
                "relativePath": f"{str(rd_path).rstrip('/')}/{fname}",
                "offset": 0,
                "length": length,
                "compressionType": comp,
            }
        )
    chunks.sort(key=lambda c: c["blobIndex"])
    return chunks


def get_file_details(
    desc: BackupSetDescriptor,
    tree_id: int,
    filename: str,
    keyset: Arq7KeySet | None = None,
) -> FileDetails:
    """Blob chunk locations from backupset.db plus decoded node metadata for a file."""
    con = open_ro(desc.db_path)
    try:
        node = tree_children(decode_tree_for_id(con, desc, tree_id, keyset)).get(filename)
        chunks = _file_chunks(con, tree_id, filename)
        return {
            "treeId": tree_id,
            "filename": filename,
            "decryptedNode": node_info(node) if node is not None else None,
            "chunksCount": len(chunks),
            "storedBytes": sum(c["length"] for c in chunks),
            "chunks": chunks[:MAX_CHUNKS_LISTED],
            "chunksTruncated": len(chunks) > MAX_CHUNKS_LISTED,
        }
    finally:
        con.close()


def _compression(value: int) -> CompressionType:
    if value == 0:
        return 0
    if value == 1:
        return 1
    if value == 2:
        return 2
    raise ArqDatabaseError(f"Unsupported compression type in backupset.db: {value}")


def file_content_locations(
    desc: BackupSetDescriptor,
    tree_id: int,
    filename: str,
    keyset: Arq7KeySet | None,
) -> tuple[Node | None, tuple[BlobLoc, ...]]:
    """Data blob locations of a file, in content order.

    Taken from the decoded tree node when available (authoritative), else from backupset.db.
    Every location is checked against its blob identifier when read.
    """
    con = open_ro(desc.db_path)
    try:
        node = tree_children(decode_tree_for_id(con, desc, tree_id, keyset)).get(filename)
        if node is not None:
            return node, node.data_blob_locs
        locs = tuple(
            BlobLoc(
                blob_identifier=c["blobIdentifier"],
                is_packed=c["isPacked"],
                is_large_pack=c["isLargePack"],
                relative_path=c["relativePath"],
                offset=c["offset"],
                length=c["length"],
                stretch_encryption_key=True,
                compression_type=_compression(c["compressionType"]),
            )
            for c in _file_chunks(con, tree_id, filename)
        )
        return None, locs
    finally:
        con.close()
