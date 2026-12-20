"""Test fixtures: synthetic Arq 7 sets from arq_purge.synthetic, laid out like ArqAgent's cache.

Arq's local `backupset.db` index is not part of the published data format, so
`build_backupset_db` writes the subset of its schema that arq-browser queries, populated by
walking a synthetic set with arq-purge's reader.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from arq_purge.blobs import ObjectReader
from arq_purge.format import decode_tree
from arq_purge.model import BlobLoc, Node
from arq_purge.synthetic import (
    SyntheticBackupSpec,
    SyntheticDirSpec,
    SyntheticFileSpec,
    SyntheticFolderSpec,
    SyntheticSnapshotSpec,
    build_synthetic_backup,
    encode_xattr_set,
)
from arq_purge.verify import read_inventory

ENCRYPTED_PLAN = "A1B2C3D4-0000-4000-8000-00000000E001"
PLAIN_PLAN = "A1B2C3D4-0000-4000-8000-00000000F002"
FOLDER_UUID = "F0F0F0F0-1111-4222-8333-444444444444"
PASSWORD = "correct horse battery staple"
SNAPSHOT_TIMES = (1650000000, 1715000000, 1775000000)
STORAGE_LOCATION_DESC = "SFTP nas.example.invalid:/srv/arq"
LOCAL_PATH = "/Users/example"

README_V1 = b"hello from the first snapshot\n"
README_V2 = b"hello from the latest snapshot\n"
_rng = random.Random(7)  # noqa: S311 - reproducible test payloads, not secrets
BIG_CHUNKS = (_rng.randbytes(200_000), _rng.randbytes(150_000))
GHOST = _rng.randbytes(120_000)
LARGE = _rng.randbytes(90_000)
XATTR = encode_xattr_set((("com.example.tag", b"blue"),))

_SCHEMA = """
CREATE TABLE relative_dirs (id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT NOT NULL UNIQUE);
CREATE TABLE pack_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT, relative_dir_id INTEGER NOT NULL,
    filename TEXT NOT NULL, length INTEGER NOT NULL, is_large_pack INTEGER NOT NULL,
    is_deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE names (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE trees (
    id INTEGER PRIMARY KEY AUTOINCREMENT, pack_file_id INTEGER NOT NULL,
    offset INTEGER NOT NULL, length INTEGER NOT NULL);
CREATE TABLE packed_blobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, pack_file_id INTEGER NOT NULL,
    blob_identifier TEXT NOT NULL, offset INTEGER NOT NULL, length INTEGER NOT NULL,
    compression_type INTEGER NOT NULL);
CREATE TABLE unpacked_blobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, relative_dir_id INTEGER NOT NULL,
    filename TEXT NOT NULL, blob_identifier TEXT NOT NULL, length INTEGER NOT NULL,
    compression_type INTEGER, is_deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE tree_tree_refs (
    referring_tree_id INTEGER NOT NULL, name_id INTEGER NOT NULL,
    referred_to_tree_id INTEGER NOT NULL);
CREATE INDEX ttr_referring_tree_id ON tree_tree_refs (referring_tree_id);
CREATE INDEX ttr_referred_to_tree_id ON tree_tree_refs (referred_to_tree_id);
CREATE TABLE tree_packed_blob_refs (
    referring_tree_id INTEGER NOT NULL, name_id INTEGER NOT NULL, blob_index INTEGER NOT NULL,
    referred_to_packed_blob_id INTEGER NOT NULL);
CREATE TABLE tree_unpacked_blob_refs (
    referring_tree_id INTEGER NOT NULL, name_id INTEGER NOT NULL, blob_index INTEGER NOT NULL,
    referred_to_unpacked_blob_id INTEGER NOT NULL);
CREATE TABLE backup_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT, backup_folder_uuid TEXT NOT NULL,
    relative_path TEXT, date_created INTEGER NOT NULL, is_complete INTEGER NOT NULL,
    unreadable INTEGER NOT NULL DEFAULT 0, contained_files_count INTEGER, item_size INTEGER);
CREATE TABLE backup_record_tree_refs (
    backup_record_id INTEGER NOT NULL, referred_to_tree_id INTEGER NOT NULL);
"""


def snapshot_root(index: int) -> SyntheticDirSpec:
    """Three snapshots: README changes, big.bin is stable, ghost.bin is deleted in the last."""
    latest = index == len(SNAPSHOT_TIMES) - 1
    media: list[tuple[str, SyntheticFileSpec | SyntheticDirSpec]] = [
        ("big.bin", SyntheticFileSpec(BIG_CHUNKS, storage="standardobjects")),
        ("large.bin", SyntheticFileSpec(LARGE, storage="largeblobpack")),
    ]
    children: list[tuple[str, SyntheticFileSpec | SyntheticDirSpec]] = [
        (
            "docs",
            SyntheticDirSpec(
                (("readme.txt", SyntheticFileSpec(README_V2 if latest else README_V1)),)
            ),
        ),
        ("media", SyntheticDirSpec(tuple(media))),
        ("tagged.txt", SyntheticFileSpec(b"tagged\n", xattrs=(XATTR,))),
        ("empty.txt", SyntheticFileSpec(())),
    ]
    if not latest:
        children.append(
            (
                "old",
                SyntheticDirSpec(
                    (("ghost.bin", SyntheticFileSpec(GHOST, storage="standardobjects")),)
                ),
            )
        )
    return SyntheticDirSpec(tuple(children))


def synthetic_spec(*, encrypted: bool) -> SyntheticBackupSpec:
    snapshots = tuple(
        SyntheticSnapshotSpec(creation_date=ts, root=snapshot_root(i))
        for i, ts in enumerate(SNAPSHOT_TIMES)
    )
    folder = SyntheticFolderSpec(FOLDER_UUID, LOCAL_PATH, "example", snapshots)
    return SyntheticBackupSpec(
        folders=(folder,),
        plan_uuid=ENCRYPTED_PLAN if encrypted else PLAIN_PLAN,
        backup_name="Encrypted Example" if encrypted else "Plain Example",
        computer_name="example-host",
        is_encrypted=encrypted,
        password=PASSWORD if encrypted else None,
        tree_version=4 if encrypted else 3,
    )


class _IndexWriter:
    def __init__(self, con: sqlite3.Connection, root: Path, reader: ObjectReader) -> None:
        self.con = con
        self.root = root
        self.reader = reader
        self.ids: dict[tuple[str, str], int] = {}

    def _id(self, kind: str, key: str, sql: str, params: tuple[object, ...]) -> tuple[int, bool]:
        existing = self.ids.get((kind, key))
        if existing is not None:
            return existing, False
        row_id = self.con.execute(sql, params).lastrowid
        assert row_id is not None
        self.ids[(kind, key)] = row_id
        return row_id, True

    def name(self, name: str) -> int:
        return self._id("name", name, "INSERT INTO names (name) VALUES (?)", (name,))[0]

    def rel_dir(self, path: str) -> int:
        return self._id("dir", path, "INSERT INTO relative_dirs (path) VALUES (?)", (path,))[0]

    def pack_file(self, rel_path: str, is_large: bool) -> int:
        directory, filename = rel_path.rsplit("/", 1)
        size = (self.root / rel_path.lstrip("/")).stat().st_size
        return self._id(
            "pack",
            rel_path,
            "INSERT INTO pack_files (relative_dir_id, filename, length, is_large_pack) "
            "VALUES (?, ?, ?, ?)",
            (self.rel_dir(directory), filename, size, int(is_large)),
        )[0]

    def blob_ref(self, tree_id: int, name: str, index: int, loc: BlobLoc) -> None:
        path = loc.relative_path or ""
        if loc.is_packed:
            blob_id, _ = self._id(
                "packed",
                f"{path}:{loc.offset}:{loc.length}",
                "INSERT INTO packed_blobs "
                "(pack_file_id, blob_identifier, offset, length, compression_type) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    self.pack_file(path, loc.is_large_pack),
                    loc.blob_identifier,
                    loc.offset,
                    loc.length,
                    loc.compression_type,
                ),
            )
            table, column = "tree_packed_blob_refs", "referred_to_packed_blob_id"
        else:
            directory, filename = path.rsplit("/", 1)
            blob_id, _ = self._id(
                "unpacked",
                path,
                "INSERT INTO unpacked_blobs "
                "(relative_dir_id, filename, blob_identifier, length, compression_type) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    self.rel_dir(directory),
                    filename,
                    loc.blob_identifier,
                    (self.root / path.lstrip("/")).stat().st_size,
                    loc.compression_type,
                ),
            )
            table, column = "tree_unpacked_blob_refs", "referred_to_unpacked_blob_id"
        self.con.execute(
            f"INSERT INTO {table} (referring_tree_id, name_id, blob_index, {column}) "  # noqa: S608
            "VALUES (?, ?, ?, ?)",
            (tree_id, self.name(name), index, blob_id),
        )

    def node_blobs(self, tree_id: int, name: str, node: Node) -> None:
        for index, loc in enumerate(node.data_blob_locs):
            self.blob_ref(tree_id, name, index, loc)
        for index, loc in enumerate(node.xattrs_blob_locs):
            self.blob_ref(tree_id, f"{name}/xattrs", index, loc)
        if node.acl_blob_loc is not None:
            self.blob_ref(tree_id, f"{name}/acl", 0, node.acl_blob_loc)

    def tree(self, loc: BlobLoc) -> int:
        path = loc.relative_path or ""
        tree_id, new = self._id(
            "tree",
            f"{path}:{loc.offset}:{loc.length}",
            "INSERT INTO trees (pack_file_id, offset, length) VALUES (?, ?, ?)",
            (self.pack_file(path, False), loc.offset, loc.length),
        )
        if new:
            for child_name, node in decode_tree(self.reader.plaintext(loc)).children:
                if node.tree_blob_loc is not None:
                    child_id = self.tree(node.tree_blob_loc)
                    self.con.execute(
                        "INSERT INTO tree_tree_refs "
                        "(referring_tree_id, name_id, referred_to_tree_id) VALUES (?, ?, ?)",
                        (tree_id, self.name(child_name), child_id),
                    )
                self.node_blobs(tree_id, child_name, node)
        return tree_id


Journal = Literal["rollback", "wal-live", "wal-clean"]


def build_backupset_db(
    db_path: Path,
    set_root: Path,
    plan_uuid: str,
    password: str | None,
    *,
    journal: Journal = "rollback",
) -> None:
    """Index a synthetic set into `db_path`.

    "wal-live" leaves the database as a live Arq agent would: in WAL mode with every row
    still in an un-checkpointed `-wal` file and a `-shm` file present. "wal-clean" is a WAL
    database whose last connection closed (no auxiliary files).
    """
    build_path = db_path.with_name(db_path.name + ".building") if journal == "wal-live" else db_path
    inventory = read_inventory(set_root, plan_uuid, password)
    reader = ObjectReader(set_root, plan_uuid, inventory.config, inventory.keyset)
    con = sqlite3.connect(build_path)
    try:
        if journal != "rollback":
            con.execute("PRAGMA journal_mode = WAL").fetchone()
            con.execute("PRAGMA wal_autocheckpoint = 0").fetchone()
        con.executescript(_SCHEMA)
        writer = _IndexWriter(con, set_root, reader)
        for folder in inventory.folders:
            for doc in folder.records.values():
                assert doc.node.tree_blob_loc is not None
                record_id = con.execute(
                    "INSERT INTO backup_records (backup_folder_uuid, relative_path, date_created,"
                    " is_complete, contained_files_count, item_size) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        folder.uuid,
                        doc.relative_path,
                        int(doc.creation_date),
                        int(doc.is_complete),
                        doc.node.contained_files_count,
                        doc.node.item_size,
                    ),
                ).lastrowid
                con.execute(
                    "INSERT INTO backup_record_tree_refs (backup_record_id, referred_to_tree_id)"
                    " VALUES (?, ?)",
                    (record_id, writer.tree(doc.node.tree_blob_loc)),
                )
        con.commit()
        if journal == "wal-live":
            for suffix in ("", "-wal", "-shm"):
                shutil.copyfile(f"{build_path}{suffix}", f"{db_path}{suffix}")
    finally:
        reader.close()
        con.close()
    if journal == "wal-live":
        for suffix in ("", "-wal", "-shm"):
            Path(f"{build_path}{suffix}").unlink(missing_ok=True)


@dataclass(frozen=True)
class AgentFixture:
    agent_dir: Path
    encrypted_set_id: str
    plain_set_id: str
    encrypted_root: Path
    plain_root: Path


def build_agent_dir(base: Path) -> AgentFixture:
    """An ArqAgent-like directory with one encrypted and one unencrypted cached set."""
    agent = base / "ArqAgent"
    backups = agent / "cache.noindex" / "backups"
    roots: dict[bool, Path] = {}
    journals: dict[bool, Journal] = {True: "wal-live", False: "wal-clean"}
    for storage_id, encrypted in (("3", True), ("4", False)):
        spec = synthetic_spec(encrypted=encrypted)
        plan_dir = backups / storage_id / spec.plan_uuid
        plan_dir.mkdir(parents=True)
        built = build_synthetic_backup(plan_dir / "files", spec)
        build_backupset_db(
            plan_dir / "backupset.db",
            built.root,
            spec.plan_uuid,
            spec.password,
            journal=journals[encrypted],
        )
        roots[encrypted] = built.root

    lasts = agent / "lasts"
    lasts.mkdir()
    (lasts / "cacheCleanup.json").write_text(
        json.dumps({f"3/{ENCRYPTED_PLAN}": {"active": True}, f"4/{PLAIN_PLAN}": {"active": False}})
    )
    (lasts / "1.json").write_text(
        json.dumps({"planUUID": ENCRYPTED_PLAN, "lastRetentionOutcome": "applied"})
    )
    (lasts / "2.json").write_text(json.dumps({"lastRetentionOutcome": "skippedBackupErrors"}))

    logs = agent / "logs" / "backup"
    logs.mkdir(parents=True)
    (logs / "backup-1.log").write_text(
        f"2026/01/02 03:04:05 [info] Backup plan: Encrypted Example ({ENCRYPTED_PLAN})\n"
        f"2026/01/02 03:04:05 [info] Storage location: {STORAGE_LOCATION_DESC}\n"
        "2026/01/02 03:04:06 [warn] Error: /Users/example/locked.db: Operation not permitted\n"
        "2026/01/02 03:04:07 [info] Errors found in latest backup record; rescanning all folders\n"
        "2026/01/02 03:04:08 [info] Backup activity ended\n"
    )
    os.utime(logs / "backup-1.log", (SNAPSHOT_TIMES[2], SNAPSHOT_TIMES[2]))
    return AgentFixture(
        agent_dir=agent,
        encrypted_set_id=f"3/{ENCRYPTED_PLAN}",
        plain_set_id=f"4/{PLAIN_PLAN}",
        encrypted_root=roots[True],
        plain_root=roots[False],
    )


def dir_state(root: Path) -> dict[str, tuple[str, int, int, int]]:
    """(kind, size, mtime_ns, inode) of every entry, directories included: any created,
    removed, replaced or modified file (such as a SQLite -shm or -wal) shows up."""
    out: dict[str, tuple[str, int, int, int]] = {}
    for path in [root, *sorted(root.rglob("*"))]:
        info = path.lstat()
        kind = "dir" if path.is_dir() else "file"
        out[str(path.relative_to(root))] = (kind, info.st_size, info.st_mtime_ns, info.st_ino)
    return out


def tree_digest(root: Path) -> dict[str, tuple[int, int, bytes]]:
    """(size, mtime_ns, content) of every file, to prove a test changed nothing."""
    out: dict[str, tuple[int, int, bytes]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            info = path.stat()
            out[str(path.relative_to(root))] = (info.st_size, info.st_mtime_ns, path.read_bytes())
    return out


LARGE_PLAN = "A1B2C3D4-0000-4000-8000-00000000C003"
LARGE_FILE_COUNT = 2500
LARGE_SNAPSHOT_COUNT = 120
# Distinct chunks, so none are deduplicated.
MANY_CHUNKS = tuple(bytes([i % 251]) * 997 + i.to_bytes(4, "big") for i in range(450))


def build_large_agent_dir(base: Path) -> tuple[Path, str]:
    """An unencrypted cached set with a 2,500-entry directory, a 450-chunk file and
    120 snapshots, for paging and display limits. Returns (agent dir, set ID)."""
    many = tuple(
        (f"file-{i:05d}.txt", SyntheticFileSpec(f"file {i}\n".encode()))
        for i in range(LARGE_FILE_COUNT)
    )
    root = SyntheticDirSpec(
        (
            ("many", SyntheticDirSpec(many)),
            ("chunky.bin", SyntheticFileSpec(MANY_CHUNKS)),
        )
    )
    snapshots = tuple(
        SyntheticSnapshotSpec(creation_date=SNAPSHOT_TIMES[0] + i * 86_400, root=root)
        for i in range(LARGE_SNAPSHOT_COUNT)
    )
    spec = SyntheticBackupSpec(
        folders=(SyntheticFolderSpec(FOLDER_UUID, LOCAL_PATH, "example", snapshots),),
        plan_uuid=LARGE_PLAN,
        backup_name="Large Example",
        is_encrypted=False,
        password=None,
    )
    agent = base / "ArqAgent"
    plan_dir = agent / "cache.noindex" / "backups" / "5" / LARGE_PLAN
    plan_dir.mkdir(parents=True)
    built = build_synthetic_backup(plan_dir / "files", spec)
    build_backupset_db(plan_dir / "backupset.db", built.root, LARGE_PLAN, None)
    return agent, f"5/{LARGE_PLAN}"


SHARED_PLAN = "A1B2C3D4-0000-4000-8000-00000000D004"
OTHER_FOLDER_UUID = "F0F0F0F0-5555-4666-8777-888888888888"
SHARED = _rng.randbytes(80_000)


def build_two_folder_set(base: Path) -> Path:
    """Folder A drops shared.bin in its latest snapshot; folder B still has it.
    Returns the plan directory (backupset.db plus files/)."""

    def snap(ts: int, with_shared: bool) -> SyntheticSnapshotSpec:
        children: tuple[tuple[str, SyntheticFileSpec | SyntheticDirSpec], ...] = (
            ("keep.txt", SyntheticFileSpec(b"kept\n")),
        )
        if with_shared:
            children += (("shared.bin", SyntheticFileSpec(SHARED, storage="standardobjects")),)
        return SyntheticSnapshotSpec(creation_date=ts, root=SyntheticDirSpec(children))

    spec = SyntheticBackupSpec(
        folders=(
            SyntheticFolderSpec(
                FOLDER_UUID,
                LOCAL_PATH,
                "a",
                (snap(SNAPSHOT_TIMES[0], True), snap(SNAPSHOT_TIMES[1], False)),
            ),
            SyntheticFolderSpec(
                OTHER_FOLDER_UUID, "/Users/example/other", "b", (snap(SNAPSHOT_TIMES[2], True),)
            ),
        ),
        plan_uuid=SHARED_PLAN,
        backup_name="Two Folders",
        is_encrypted=False,
        password=None,
    )
    plan_dir = base / SHARED_PLAN
    plan_dir.mkdir(parents=True)
    built = build_synthetic_backup(plan_dir / "files", spec)
    build_backupset_db(plan_dir / "backupset.db", built.root, SHARED_PLAN, None)
    return plan_dir
