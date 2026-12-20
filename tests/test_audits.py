"""Each audit against a synthetic set, with expectations derived from the synthetic spec."""

from __future__ import annotations

import shutil
import sqlite3
import time
from dataclasses import replace
from pathlib import Path

import pytest
from arq_purge.crypto import compute_blob_identifier

from arq_browser.audits import (
    AuditCache,
    BackgroundJobManager,
    ProgressCallback,
    run_dbstat_anatomy,
    run_tree_bloat_and_retention_audit,
    run_unpacked_mega_audit,
)
from arq_browser.config import BrowserConfig
from arq_browser.discovery import BackupSetDescriptor, discover_local_sets

from .synthetic_arq import BIG_CHUNKS, FOLDER_UUID, GHOST, PLAIN_PLAN, SNAPSHOT_TIMES, AgentFixture


def _plain_desc(config: BrowserConfig) -> BackupSetDescriptor:
    sets, _ = discover_local_sets(config)
    return next(s for s in sets if s.plan_uuid == PLAIN_PLAN)


def _stored_size(agent: AgentFixture, plaintext: bytes) -> int:
    """Unencrypted, unsalted blob IDs name standalone objects in standardobjects/."""
    blob_id = compute_blob_identifier(plaintext, 2, b"")
    path = agent.plain_root / PLAIN_PLAN / "standardobjects" / blob_id[:2] / blob_id
    return path.stat().st_size


def test_unpacked_audit(browser_config: BrowserConfig, agent: AgentFixture) -> None:
    desc = _plain_desc(browser_config)
    calls: list[tuple[str, float]] = []
    result = run_unpacked_mega_audit(desc, progress_cb=lambda m, f: calls.append((m, f)))
    assert calls[-1] == ("Complete", 1.0)

    big = sum(_stored_size(agent, chunk) for chunk in BIG_CHUNKS)
    ghost = _stored_size(agent, GHOST)
    totals = result["totals"]
    assert totals["unpackedBlobsCount"] == 3
    assert totals["unpackedBlobsBytes"] == big + ghost
    assert (totals["liveBlobsCount"], totals["liveBytes"]) == (2, big)
    assert totals["historicalOnlyBytes"] == ghost
    assert (totals["orphanBlobsCount"], totals["orphanBytes"]) == (0, 0)
    assert totals["uniqueFilePaths"] == 2

    files = {f["path"]: f for f in result["topFilesTotal"]}
    assert files["/media/big.bin"]["liveBytes"] == files["/media/big.bin"]["totalBytes"] == big
    assert files["/media/big.bin"]["uniqueBlobs"] == 2
    assert files["/media/big.bin"]["folderUUID"] == FOLDER_UUID
    assert [f["path"] for f in result["topFilesGhost"]] == ["/old/ghost.bin"]
    assert result["topFilesGhost"][0]["historicalBytes"] == ghost
    assert {d["path"] for d in result["dirsByDepth"]["1"]} == {"/media", "/old"}
    assert result["byFolder"][FOLDER_UUID]["totalBytes"] == big + ghost


def test_unpacked_audit_counts_orphans(
    browser_config: BrowserConfig, agent: AgentFixture, tmp_path: Path
) -> None:
    desc = _plain_desc(browser_config)
    assert desc.db_path is not None
    copy = tmp_path / "backupset.db"
    shutil.copyfile(desc.db_path, copy)
    con = sqlite3.connect(copy)
    con.execute(
        "INSERT INTO unpacked_blobs (relative_dir_id, filename, blob_identifier, length) "
        "VALUES (1, 'orphan', 'orphan', 1234)"
    )
    con.commit()
    con.close()
    totals = run_unpacked_mega_audit(replace(desc, db_path=str(copy)))["totals"]
    assert (totals["orphanBlobsCount"], totals["orphanBytes"]) == (1, 1234)


def test_dbstat_anatomy(browser_config: BrowserConfig) -> None:
    result = run_dbstat_anatomy(_plain_desc(browser_config))
    by_table = {t["tableName"]: t for t in result["byTable"]}
    assert {"trees", "names", "packed_blobs", "unpacked_blobs", "backup_records"} <= set(by_table)
    assert by_table["tree_tree_refs"]["indexBytes"] > 0
    assert result["totalBytes"] == sum(t["totalBytes"] for t in result["byTable"])
    assert any(o["type"] == "index" for o in result["objects"])


def test_tree_bloat_and_retention_audit(browser_config: BrowserConfig, agent: AgentFixture) -> None:
    result = run_tree_bloat_and_retention_audit(_plain_desc(browser_config))
    assert result["folderUUID"] == FOLDER_UUID
    assert result["snapshotCount"] == len(SNAPSHOT_TIMES)
    # Snapshots 1 and 2 are identical; 3 changes docs/ and drops old/.
    assert result["folderReachableTrees"] == result["totalDbTrees"] == 6
    big = sum(_stored_size(agent, chunk) for chunk in BIG_CHUNKS)
    ghost = _stored_size(agent, GHOST)
    assert result["folderReachableUnpackedBytes"] == big + ghost

    curve = result["retentionCurve"]
    assert [p["dateCreated"] for p in curve] == list(SNAPSHOT_TIMES)
    assert [p["newUniqueTreesVsNewer"] for p in curve] == [0, 3, 3]
    assert [p["newUnpackedBytesVsNewer"] for p in curve] == [0, ghost, big]
    assert [p["ifPrunedOlderThanThis"] for p in curve] == [
        {"unpackedBytesFreed": 0, "treesFreed": 0},
        {"unpackedBytesFreed": 0, "treesFreed": 0},
        {"unpackedBytesFreed": ghost, "treesFreed": 3},
    ]
    churn = result["topTreeChurnDirs"]
    assert churn[0] == {
        "path": "/docs",
        "depth": 1,
        "dirRevisions": 2,
        "subtreeTreeNodesToDepth4": 2,
    }
    assert {c["path"] for c in churn} == {"/docs", "/media", "/old"}


def test_audit_cache(browser_config: BrowserConfig, tmp_path: Path) -> None:
    desc = _plain_desc(browser_config)
    cache = AuditCache(tmp_path / "cache")
    first = run_dbstat_anatomy(desc, cache)
    path = cache.path(desc, "dbstat_anatomy_v1")
    assert path.is_file()
    calls: list[str] = []
    cached = run_dbstat_anatomy(desc, cache, progress_cb=lambda m, _f: calls.append(m))
    assert cached == first
    assert calls == []  # served from the cache without touching the database
    run_dbstat_anatomy(desc, cache, progress_cb=lambda m, _f: calls.append(m), use_cache=False)
    assert calls[-1] == "Complete"


def test_missing_database_is_reported(browser_config: BrowserConfig) -> None:
    desc = replace(_plain_desc(browser_config), db_path=None)
    with pytest.raises(RuntimeError, match=r"backupset\.db"):
        run_dbstat_anatomy(desc)


def test_background_job_manager_reports_errors() -> None:
    jobs = BackgroundJobManager()

    def fail(_cb: ProgressCallback) -> object:
        raise ValueError("boom")

    def succeed(cb: ProgressCallback) -> object:
        cb("halfway", 0.5)
        return {"answer": 42}

    for key, fn in (("bad", fail), ("good", succeed)):
        jobs.start_or_get(key, fn)
    deadline = time.monotonic() + 10

    def running(key: str) -> bool:
        job = jobs.get(key)
        return job is not None and job["status"] == "running"

    while running("bad") or running("good"):
        assert time.monotonic() < deadline
        time.sleep(0.01)
    bad, good = jobs.get("bad"), jobs.get("good")
    assert bad is not None
    assert good is not None
    assert (bad["status"], bad["error"]) == ("error", "boom")
    assert (good["status"], good["result"], good["progress"]) == ("done", {"answer": 42}, 1.0)
    assert jobs.start_or_get("good", fail)["status"] == "done"  # finished jobs are reused
