"""SQLite databases are only read through private snapshots: nothing next to them changes."""

from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from arq_browser import sqlite_snapshot
from arq_browser.config import BrowserConfig
from arq_browser.sqlite_snapshot import DatabaseSnapshotError, DatabaseSnapshots

from .api_helpers import (
    browse,
    child_tree,
    download,
    latest_root,
    ok,
    run_audit,
    snapshots,
    summary,
    unlock,
)
from .conftest import ClientFactory
from .synthetic_arq import BIG_CHUNKS, SNAPSHOT_TIMES, AgentFixture, dir_state, tree_digest


def _db(agent: AgentFixture, set_id: str) -> Path:
    return agent.agent_dir / "cache.noindex" / "backups" / set_id / "backupset.db"


def test_fixture_databases_are_in_wal_mode(agent: AgentFixture, tmp_path: Path) -> None:
    live = _db(agent, agent.encrypted_set_id)
    assert Path(f"{live}-wal").is_file()
    assert Path(f"{live}-shm").is_file()
    # Every row is still in the WAL: the main file alone has no tables.
    alone = tmp_path / "alone.db"
    shutil.copyfile(live, alone)
    con = sqlite3.connect(alone)
    try:
        assert con.execute("SELECT count(*) FROM sqlite_master").fetchone()[0] == 0
    finally:
        con.close()

    clean = _db(agent, agent.plain_set_id)
    assert clean.read_bytes()[18:20] == b"\x02\x02"  # WAL read/write format versions
    assert not Path(f"{clean}-wal").exists()
    assert not Path(f"{clean}-shm").exists()


def test_browsing_and_every_audit_leave_wal_databases_untouched(
    agent: AgentFixture, browser_config: BrowserConfig, make_client: ClientFactory
) -> None:
    before = (dir_state(agent.agent_dir), tree_digest(agent.agent_dir))
    with make_client(browser_config) as client:
        for set_id in (agent.encrypted_set_id, agent.plain_set_id):
            if set_id == agent.encrypted_set_id:
                unlock(client, set_id)
            assert summary(client, set_id)["records"]["total"] == len(SNAPSHOT_TIMES)
            assert snapshots(client, set_id)["total"] == len(SNAPSHOT_TIMES)
            root = browse(client, set_id, latest_root(client, set_id), compute_sizes=1)
            media = child_tree(root, "media")
            assert ok(download(client, set_id, media, "big.bin")).content == b"".join(BIG_CHUNKS)
            for kind in ("unpacked", "dbstat", "retention"):
                run_audit(client, set_id, kind, refresh=True)
        _assert_client_alive(client)
    assert (dir_state(agent.agent_dir), tree_digest(agent.agent_dir)) == before


def _assert_client_alive(client: TestClient) -> None:
    ok(client.get("/api/sets"))


def _wal_copy(agent: AgentFixture, tmp_path: Path) -> Path:
    source = _db(agent, agent.encrypted_set_id)
    target = tmp_path / "live" / "backupset.db"
    target.parent.mkdir()
    for suffix in ("", "-wal"):
        shutil.copyfile(f"{source}{suffix}", f"{target}{suffix}")
    return target


def test_snapshots_are_reused_refreshed_and_removed(agent: AgentFixture, tmp_path: Path) -> None:
    db = _wal_copy(agent, tmp_path)
    snaps = DatabaseSnapshots()
    first = snaps.snapshot_path(str(db))
    assert first.parent != db.parent
    assert snaps.snapshot_path(str(db)) == first  # unchanged source: reused
    con = snaps.connect(str(db))
    try:
        assert con.execute("SELECT count(*) FROM backup_records").fetchone()[0] == 3
        with pytest.raises(sqlite3.OperationalError):
            con.execute("DELETE FROM backup_records")
    finally:
        con.close()

    with sqlite3.connect(db) as writer:  # Arq writes a new snapshot record
        writer.execute(
            "INSERT INTO backup_records (backup_folder_uuid, date_created, is_complete) "
            "VALUES ('x', 1, 1)"
        )
    second = snaps.snapshot_path(str(db))
    assert second != first
    assert not first.parent.exists()  # the stale snapshot was removed
    con = snaps.connect(str(db))
    try:
        assert con.execute("SELECT count(*) FROM backup_records").fetchone()[0] == 4
    finally:
        con.close()
    snaps.close()
    assert not second.parent.exists()


def test_a_database_that_keeps_changing_is_refused(
    agent: AgentFixture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _wal_copy(agent, tmp_path)
    real_copy = sqlite_snapshot._copy_read_only
    made: list[Path] = []

    def copy_then_touch(source: str, target: str) -> None:
        real_copy(source, target)
        made.append(Path(target).parent)
        with open(f"{db}-wal", "ab") as stream:  # a live writer appends meanwhile
            stream.write(b"\0")

    monkeypatch.setattr(sqlite_snapshot, "_copy_read_only", copy_then_touch)
    with pytest.raises(DatabaseSnapshotError, match="kept changing"):
        DatabaseSnapshots().snapshot_path(str(db))
    assert made
    assert not any(directory.exists() for directory in made)


def test_missing_database_is_reported(tmp_path: Path) -> None:
    with pytest.raises(DatabaseSnapshotError, match="not found"):
        DatabaseSnapshots().snapshot_path(str(tmp_path / "absent.db"))


def test_stale_snapshots_of_dead_processes_are_removed(tmp_path: Path) -> None:
    dead = tmp_path / f"{sqlite_snapshot.SNAPSHOT_PREFIX}999999999-abc"
    alive = tmp_path / f"{sqlite_snapshot.SNAPSHOT_PREFIX}{os.getpid()}-def"
    unrelated = tmp_path / "arq-browser-db-notapid-x"
    for directory in (dead, alive, unrelated):
        directory.mkdir()
        (directory / "backupset.db").write_bytes(b"x")
    assert sqlite_snapshot.remove_stale_snapshots(tmp_path) == [dead]
    assert not dead.exists()
    assert alive.exists()
    assert unrelated.exists()


def test_server_shutdown_removes_snapshots(
    agent: AgentFixture, browser_config: BrowserConfig, make_client: ClientFactory
) -> None:
    with make_client(browser_config) as client:
        snapshots(client, agent.plain_set_id)
        made = sqlite_snapshot.SNAPSHOTS.directories()
        assert made
        assert all(d.exists() for d in made)
    assert not any(d.exists() for d in made)


def test_connections_open_while_holding_the_lock(
    agent: AgentFixture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another thread cannot replace and delete a snapshot between choosing and opening it."""
    db = _wal_copy(agent, tmp_path)
    snaps = DatabaseSnapshots()
    real_connect = sqlite3.connect
    held: list[bool] = []

    def checking_connect(
        database: str | Path, *, uri: bool = False, check_same_thread: bool = True
    ) -> sqlite3.Connection:
        if uri:  # opening the snapshot, not folding its WAL
            held.append(snaps._lock.locked())
        return real_connect(database, uri=uri, check_same_thread=check_same_thread)

    monkeypatch.setattr(sqlite3, "connect", checking_connect)
    snaps.connect(str(db)).close()
    snaps.close()
    assert held == [True]
