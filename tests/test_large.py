"""Paging and display limits on a set with a 2,500-entry directory, a 450-chunk file and
120 snapshots."""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest

from arq_browser import db_engine
from arq_browser.config import BrowserConfig
from arq_browser.db_engine import FileDetails, browse_tree, resolve_file_content
from arq_browser.discovery import BackupSetDescriptor, discover_local_sets
from arq_browser.reader import BlobSource

from .api_helpers import browse, child_tree, download, get, latest_root, ok, snapshots
from .conftest import ClientFactory
from .synthetic_arq import LARGE_FILE_COUNT, LARGE_PLAN, LARGE_SNAPSHOT_COUNT, MANY_CHUNKS


@pytest.fixture
def large_config(large_agent: tuple[Path, str], tmp_path: Path) -> BrowserConfig:
    return BrowserConfig(
        agent_dir=large_agent[0], cache_dir=tmp_path / "cache", arq6_app_dir=tmp_path / "x"
    )


def test_snapshot_pages(
    large_agent: tuple[Path, str], large_config: BrowserConfig, make_client: ClientFactory
) -> None:
    set_id = large_agent[1]
    with make_client(large_config) as client:
        seen: list[int] = []
        offset = 0
        while True:
            page = snapshots(client, set_id, offset=offset, limit=50)
            assert page["total"] == LARGE_SNAPSHOT_COUNT
            assert len(page["snapshots"]) <= 50
            seen += [s["recordId"] for s in page["snapshots"]]
            offset += 50
            if offset >= page["total"]:
                break
        assert len(seen) == len(set(seen)) == LARGE_SNAPSHOT_COUNT
        bad = get(client, set_id, "snapshots", limit=100_000)
        assert bad.status_code == 422


def test_directory_pages(
    large_agent: tuple[Path, str], large_config: BrowserConfig, make_client: ClientFactory
) -> None:
    set_id = large_agent[1]
    with make_client(large_config) as client:
        many = child_tree(browse(client, set_id, latest_root(client, set_id)), "many")
        names: list[str] = []
        for offset in range(0, LARGE_FILE_COUNT, 1000):
            page = browse(client, set_id, many, offset=offset, limit=1000)
            assert page["decrypted"] is True
            assert page["total"] == LARGE_FILE_COUNT
            assert page["itemCount"] == len(page["items"]) <= 1000
            names += sorted(item["name"] for item in page["items"])
        assert names == [f"file-{i:05d}.txt" for i in range(LARGE_FILE_COUNT)]


def test_index_only_directory_pages(large_config: BrowserConfig) -> None:
    sets, _ = discover_local_sets(large_config)
    desc = replace(next(s for s in sets if s.plan_uuid == LARGE_PLAN), files_root=None)
    root = browse_tree(desc, _root_tree(desc))
    assert root["decrypted"] is False
    many = next(i["treeId"] for i in root["items"] if i["name"] == "many")
    assert many is not None
    first = browse_tree(desc, many, offset=0, limit=700)
    last = browse_tree(desc, many, offset=2100, limit=700)
    assert (first["total"], first["itemCount"], last["itemCount"]) == (2500, 700, 400)
    assert sorted(i["name"] for i in first["items"])[0] == "file-00000.txt"
    assert sorted(i["name"] for i in last["items"])[-1] == "file-02499.txt"


def _root_tree(desc: BackupSetDescriptor) -> int:
    page = db_engine.list_snapshots(desc, limit=1)
    root = page["snapshots"][0]["rootTreeId"]
    assert root is not None
    return root


def test_chunk_lists_are_capped_but_downloads_are_complete(
    large_agent: tuple[Path, str], large_config: BrowserConfig, make_client: ClientFactory
) -> None:
    set_id = large_agent[1]
    with make_client(large_config) as client:
        root = latest_root(client, set_id)
        details: FileDetails = ok(
            get(client, set_id, "file", tree_id=root, name="chunky.bin")
        ).json()
        assert details["chunksCount"] == len(MANY_CHUNKS)
        assert len(details["chunks"]) == db_engine.MAX_CHUNKS_LISTED
        assert details["chunksTruncated"] is True
        assert [c["blobIndex"] for c in details["chunks"]] == list(range(200))
        node = details["decryptedNode"]
        assert node is not None
        assert len(node["dataBlobLocs"]) == db_engine.MAX_CHUNKS_LISTED
        assert (node["dataBlobLocsCount"], node["dataBlobLocsTruncated"]) == (450, True)
        assert ok(download(client, set_id, root, "chunky.bin")).content == b"".join(MANY_CHUNKS)


def test_index_fallback_streams_chunks_in_batches(
    large_config: BrowserConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(db_engine, "SQL_BATCH", 64)
    sets, _ = discover_local_sets(large_config)
    full = next(s for s in sets if s.plan_uuid == LARGE_PLAN)
    desc = replace(full, files_root=None)  # no tree: locations come from backupset.db
    content = resolve_file_content(desc, _root_tree(desc), "chunky.bin", None)
    assert (content.node, content.size, content.empty) == (None, None, False)
    assert full.plan_files_dir is not None
    with BlobSource(full.plan_files_dir, LARGE_PLAN, None) as source:
        assert b"".join(source.plaintext(loc) for loc in content.locs) == b"".join(MANY_CHUNKS)


@pytest.mark.parametrize("drift", [1, -1])
def test_index_fallback_refuses_a_changed_chunk_count(
    large_config: BrowserConfig, monkeypatch: pytest.MonkeyPatch, drift: int
) -> None:
    """If Arq changes the index mid-download, the stream fails instead of ending early."""
    monkeypatch.setattr(db_engine, "SQL_BATCH", 64)
    real_totals = db_engine._chunk_totals

    def drifted(con: sqlite3.Connection, tree_id: int, name_id: int) -> tuple[int, int]:
        count, stored = real_totals(con, tree_id, name_id)
        return count + drift, stored

    monkeypatch.setattr(db_engine, "_chunk_totals", drifted)
    sets, _ = discover_local_sets(large_config)
    desc = replace(next(s for s in sets if s.plan_uuid == LARGE_PLAN), files_root=None)
    content = resolve_file_content(desc, _root_tree(desc), "chunky.bin", None)
    with pytest.raises(db_engine.ArqDatabaseError, match="index changed during the download"):
        for _loc in content.locs:
            pass
