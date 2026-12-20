"""Each audit against a synthetic set, with expectations derived from the synthetic spec."""

from __future__ import annotations

import shutil
import sqlite3
import stat
import time
from dataclasses import replace
from pathlib import Path

import pytest
from arq_purge.crypto import compute_blob_identifier

from arq_browser import audits as audits_module
from arq_browser.audits import (
    AuditCache,
    BackgroundJobManager,
    JobState,
    ProgressCallback,
    run_dbstat_anatomy,
    run_tree_bloat_and_retention_audit,
    run_unpacked_mega_audit,
)
from arq_browser.config import BrowserConfig
from arq_browser.discovery import BackupSetDescriptor, discover_local_sets
from arq_browser.server import custom_descriptor

from .conftest import needs_dbstat
from .synthetic_arq import (
    BIG_CHUNKS,
    FOLDER_UUID,
    GHOST,
    OTHER_FOLDER_UUID,
    PLAIN_PLAN,
    SHARED_PLAN,
    SNAPSHOT_TIMES,
    AgentFixture,
    build_two_folder_set,
)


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


@needs_dbstat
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


@needs_dbstat
def test_audit_cache(browser_config: BrowserConfig, tmp_path: Path) -> None:
    desc = _plain_desc(browser_config)
    cache = AuditCache(tmp_path / "cache", [browser_config.agent_dir])
    first = run_dbstat_anatomy(desc, cache)
    path = cache.path(desc, "dbstat_anatomy_v1")
    assert path.is_file()
    calls: list[str] = []
    cached = run_dbstat_anatomy(desc, cache, progress_cb=lambda m, _f: calls.append(m))
    assert cached == first
    assert calls == []  # served from the cache without touching the database
    run_dbstat_anatomy(desc, cache, progress_cb=lambda m, _f: calls.append(m), use_cache=False)
    assert calls[-1] == "Complete"


@needs_dbstat
def test_audit_cache_is_private(browser_config: BrowserConfig, tmp_path: Path) -> None:
    desc = _plain_desc(browser_config)
    fresh = AuditCache(tmp_path / "new" / "cache", [browser_config.agent_dir])
    run_dbstat_anatomy(desc, fresh)
    assert stat.S_IMODE(fresh.directory.stat().st_mode) == 0o700
    written = fresh.path(desc, "dbstat_anatomy_v1")
    assert stat.S_IMODE(written.stat().st_mode) == 0o600

    loose = tmp_path / "loose"
    loose.mkdir(mode=0o755)
    loose.chmod(0o755)
    run_dbstat_anatomy(desc, AuditCache(loose, [browser_config.agent_dir]))
    assert stat.S_IMODE(loose.stat().st_mode) == 0o700  # tightened before writing


def test_missing_database_is_reported(browser_config: BrowserConfig) -> None:
    desc = replace(_plain_desc(browser_config), db_path=None)
    with pytest.raises(RuntimeError, match=r"backupset\.db"):
        run_dbstat_anatomy(desc)


def _wait(jobs: BackgroundJobManager, job: JobState) -> JobState:
    deadline = time.monotonic() + 10
    current: JobState | None = job
    while current is not None and current["status"] == "running":
        assert time.monotonic() < deadline
        time.sleep(0.01)
        current = jobs.get(job["jobId"])
    assert current is not None
    return current


def test_background_job_manager() -> None:
    jobs = BackgroundJobManager()
    runs: list[int] = []

    def fail(_cb: ProgressCallback) -> object:
        raise ValueError("boom")

    def succeed(cb: ProgressCallback) -> object:
        cb("halfway", 0.5)
        runs.append(1)
        return {"answer": len(runs)}

    bad = _wait(jobs, jobs.start("bad", fail))
    assert (bad["status"], bad["error"], bad["generation"]) == ("error", "boom", 1)
    retried = jobs.start("bad", succeed)  # a failed job is retried as a new generation
    assert (retried["generation"], retried["jobKey"]) == (2, "bad")
    assert retried["jobId"] != bad["jobId"]
    _wait(jobs, retried)

    good = _wait(jobs, jobs.start("good", succeed))
    assert (good["status"], good["result"], good["progress"]) == ("done", {"answer": 2}, 1.0)
    reused = jobs.start("good", fail)
    assert (reused["jobId"], reused["status"]) == (good["jobId"], "done")

    fresh = _wait(jobs, jobs.start("good", succeed, refresh=True))
    assert fresh["generation"] == 2
    assert fresh["jobId"] != good["jobId"]
    assert fresh["result"] == {"answer": 3}
    assert jobs.get(good["jobId"]) is None  # superseded generations are dropped


def test_retention_is_an_upper_bound_with_other_folders(tmp_path: Path) -> None:
    plan_dir = build_two_folder_set(tmp_path)
    desc = custom_descriptor(str(plan_dir), None)
    shared = plan_dir / "files" / SHARED_PLAN / "standardobjects"
    shared_bytes = sum(p.stat().st_size for p in shared.rglob("*") if p.is_file())

    result = run_tree_bloat_and_retention_audit(desc, FOLDER_UUID)
    assert (result["otherFoldersInSet"], result["freedIsUpperBound"]) == (1, True)
    curve = result["retentionCurve"]
    # Folder A no longer references shared.bin after its latest snapshot, but folder B does:
    # pruning A's old snapshot would not free it. The figure is labelled as an upper bound.
    assert curve[-1]["ifPrunedOlderThanThis"]["unpackedBytesFreed"] == shared_bytes
    unpacked = run_unpacked_mega_audit(desc)
    assert unpacked["totals"]["liveBytes"] == shared_bytes  # still live through folder B
    assert unpacked["totals"]["historicalOnlyBytes"] == 0

    only = run_tree_bloat_and_retention_audit(desc, OTHER_FOLDER_UUID)
    assert (only["otherFoldersInSet"], only["freedIsUpperBound"]) == (1, True)


def test_dbstat_unavailable_is_reported_not_cached(
    browser_config: BrowserConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing(_con: sqlite3.Connection) -> list[tuple[str, int, int, int, int]]:
        raise sqlite3.OperationalError("no such table: dbstat")

    monkeypatch.setattr(audits_module, "_dbstat_rows", missing)
    desc = _plain_desc(browser_config)
    cache = AuditCache(tmp_path / "cache", [browser_config.agent_dir])
    result = run_dbstat_anatomy(desc, cache)
    assert result.get("unavailable") == audits_module.DBSTAT_UNAVAILABLE
    assert result["byTable"] == []
    assert not cache.path(desc, "dbstat_anatomy_v1").exists()
