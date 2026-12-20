"""End-to-end API tests against synthetic encrypted and unencrypted sets."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import cast

import pytest
from fastapi.testclient import TestClient

from arq_browser.audits import DBSTAT_UNAVAILABLE, DbstatAnatomy, RetentionAudit, UnpackedAudit
from arq_browser.config import BrowserConfig
from arq_browser.db_engine import FileDetails
from arq_browser.discovery import SetInfo
from arq_browser.server import FilePreview, SetsResponse, content_disposition, scrub_secrets

from .api_helpers import (
    browse,
    child,
    child_tree,
    download,
    get,
    latest_root,
    ok,
    run_audit,
    snapshots,
    start_audit,
    summary,
    unlock,
    url,
    wait_for_job,
)
from .conftest import HAS_DBSTAT, ClientFactory
from .synthetic_arq import (
    BIG_CHUNKS,
    ENCRYPTED_PLAN,
    FOLDER_UUID,
    LARGE,
    LOCAL_PATH,
    PASSWORD,
    PLAIN_PLAN,
    README_V1,
    README_V2,
    SNAPSHOT_TIMES,
    AgentFixture,
    dir_state,
    tree_digest,
)


@pytest.fixture
def client(
    browser_config: BrowserConfig, agent: AgentFixture, make_client: ClientFactory
) -> Iterator[TestClient]:
    before = (dir_state(agent.agent_dir), tree_digest(agent.agent_dir))
    with make_client(browser_config) as test_client:
        yield test_client
    # Read-only: nothing in the agent directory or the sets was created, changed or removed.
    assert (dir_state(agent.agent_dir), tree_digest(agent.agent_dir)) == before


def test_index_never_serves_the_session_token(client: TestClient) -> None:
    token = client.headers["X-Arq-Browser-Token"]
    page = client.get("/")
    assert page.status_code == 200
    assert token not in page.text
    assert "Open the URL printed by <code>arq-browser serve</code>" in page.text
    assert "default-src 'self'" in page.headers["content-security-policy"]
    script = client.get("/static/app.js")
    assert token not in script.text
    # The page takes the token from the startup URL's fragment, then strips it.
    assert "window.location.hash" in script.text
    assert "sessionStorage.setItem" in script.text
    assert "history.replaceState" in script.text


def test_list_sets_remote_and_cache(client: TestClient, agent: AgentFixture) -> None:
    body: SetsResponse = ok(client.get("/api/sets")).json()
    assert [s["setId"] for s in body["sets"]] == [agent.encrypted_set_id, agent.plain_set_id]
    assert body["remote"] == {"configured": True, "label": "backup@nas.example.invalid:/srv/arq"}
    assert body["cache"]["error"] is None
    assert body["cache"]["dir"].endswith("cache")
    refreshed: SetsResponse = ok(client.get("/api/sets", params={"refresh": 1})).json()
    assert refreshed["sets"] == body["sets"]


def test_unlock_rejects_wrong_password(client: TestClient, agent: AgentFixture) -> None:
    response = client.post(url(agent.encrypted_set_id, "unlock"), json={"password": "nope"})
    assert response.status_code == 401
    assert "password" in response.json()["detail"].lower()


def test_locked_set_browses_from_index_only(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    info = summary(client, set_id)
    assert info.get("unlocked") is False
    assert info["folders"][0]["localPath"] is None  # backupfolder.json is still encrypted

    root_tree = latest_root(client, set_id)
    listing = browse(client, set_id, root_tree, compute_sizes=1)
    assert listing["decrypted"] is False
    # empty.txt has no blobs, so only the (still encrypted) tree knows about it.
    assert listing["total"] == 3
    media = child(listing, "media")
    assert media["sizeSource"] == "db_rollup"
    assert (media["storedBytes"] or 0) > 0
    # Extended attributes are attached to their file, not listed as entries.
    assert child(listing, "tagged.txt")["xattrsBytes"] > 0

    preview = get(client, set_id, "file/preview", tree_id=root_tree, name="tagged.txt")
    assert preview.status_code == 401
    assert download(client, set_id, root_tree, "tagged.txt").status_code == 401
    assert get(client, set_id, "decrypt/plan").status_code == 401


def test_unlock_browse_preview_download(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    unlocked = unlock(client, set_id)
    assert unlocked["unlocked"] is True
    assert unlocked["decryptedFoldersCount"] == 1
    assert unlocked["folders"][FOLDER_UUID]["localPath"] == LOCAL_PATH

    info = summary(client, set_id)
    assert info.get("unlocked") is True
    assert info["records"]["total"] == len(SNAPSHOT_TIMES)
    assert info["folders"][0]["localPath"] == LOCAL_PATH
    logs = info.get("logs")
    assert logs is not None
    assert logs["rescanCount"] == 1

    page = snapshots(client, set_id)
    assert page["total"] == len(SNAPSHOT_TIMES)
    snaps = page["snapshots"]
    assert [s["dateCreated"] for s in snaps] == sorted(SNAPSHOT_TIMES, reverse=True)
    latest, oldest = snaps[0], snaps[-1]

    root = browse(client, set_id, latest["rootTreeId"])
    assert root["decrypted"] is True
    assert root["treeVersion"] == 4
    assert (root["total"], root["itemCount"]) == (4, 4)
    assert {item["name"] for item in root["items"]} == {
        "docs",
        "media",
        "tagged.txt",
        "empty.txt",
    }
    media = child(root, "media")
    assert media["itemSize"] == sum(map(len, BIG_CHUNKS)) + len(LARGE)
    assert media["sizeSource"] == "decrypted_tree"
    empty = child(root, "empty.txt")
    assert (empty["itemSize"], empty.get("chunks")) == (0, 0)
    oldest_root = browse(client, set_id, oldest["rootTreeId"])
    assert "old" in {item["name"] for item in oldest_root["items"]}

    docs_tree = child_tree(root, "docs")
    docs = browse(client, set_id, docs_tree)
    assert child(docs, "readme.txt")["itemSize"] == len(README_V2)

    preview: FilePreview = ok(
        get(client, set_id, "file/preview", tree_id=docs_tree, name="readme.txt")
    ).json()
    assert preview["isText"] is True
    assert preview["text"] == README_V2.decode()
    assert (preview["truncated"], preview["size"]) == (False, len(README_V2))

    media_tree = child_tree(root, "media")
    details: FileDetails = ok(
        get(client, set_id, "file", tree_id=media_tree, name="big.bin")
    ).json()
    assert details["chunksCount"] == len(BIG_CHUNKS)
    node = details["decryptedNode"]
    assert node is not None
    assert node["itemSize"] == sum(map(len, BIG_CHUNKS))

    partial: FilePreview = ok(
        get(client, set_id, "file/preview", tree_id=media_tree, name="big.bin", max_bytes=1000)
    ).json()
    assert partial["bytesRead"] == 1000
    assert partial["truncated"] is True
    assert partial["hex"] == BIG_CHUNKS[0][:1000].hex()

    for name, expected in (("big.bin", b"".join(BIG_CHUNKS)), ("large.bin", LARGE)):
        response = ok(download(client, set_id, media_tree, name))
        assert response.content == expected
        assert response.headers["content-disposition"] == content_disposition(name)
        assert response.headers["content-disposition"].startswith("attachment;")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["content-length"] == str(len(expected))

    old_docs_tree = child_tree(oldest_root, "docs")
    assert ok(download(client, set_id, old_docs_tree, "readme.txt")).content == README_V1

    relative_path = latest["relativePath"]
    assert relative_path is not None
    record = ok(get(client, set_id, "decrypt/record", relative_path=relative_path)).json()
    assert record["record"]["backupPlanUUID"] == ENCRYPTED_PLAN
    assert record["record"]["creationDate"] == SNAPSHOT_TIMES[-1]

    assert get(client, set_id, "decrypt/plan").status_code == 404  # no backupplan.json

    assert ok(client.post(url(set_id, "lock"), json={})).json() == {"unlocked": False}
    assert download(client, set_id, media_tree, "big.bin").status_code == 401


def test_empty_missing_and_directory_are_distinct(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    unlock(client, set_id)
    root = latest_root(client, set_id)

    empty = ok(download(client, set_id, root, "empty.txt"))
    assert (empty.content, empty.headers["content-length"]) == (b"", "0")
    preview: FilePreview = ok(
        get(client, set_id, "file/preview", tree_id=root, name="empty.txt")
    ).json()
    assert (preview["bytesRead"], preview["size"], preview["truncated"]) == (0, 0, False)

    for response in (
        download(client, set_id, root, "no-such-file"),
        get(client, set_id, "file/preview", tree_id=root, name="no-such-file"),
        get(client, set_id, "file", tree_id=root, name="no-such-file"),
        download(client, set_id, 999_999, "empty.txt"),
    ):
        assert response.status_code == 404, response.text
    assert download(client, set_id, root, "docs").status_code == 400


def test_missing_tree_pack_makes_content_unavailable(
    agent: AgentFixture, browser_config: BrowserConfig, make_client: ClientFactory, tmp_path: Path
) -> None:
    """Without the tree, an unindexed (empty) file cannot be told from a missing one."""
    plan_dir = tmp_path / PLAIN_PLAN
    shutil.copytree(agent.plain_root.parent, plan_dir)
    shutil.rmtree(plan_dir / "files" / PLAIN_PLAN / "treepacks")
    with make_client(browser_config) as client:
        info: SetInfo = ok(client.post("/api/sets/custom", json={"path": str(plan_dir)})).json()[
            "set"
        ]
        set_id = info["setId"]
        root = latest_root(client, set_id)
        assert browse(client, set_id, root)["decrypted"] is False
        for name in ("empty.txt", "no-such-file"):
            response = download(client, set_id, root, name)
            assert response.status_code == 422, response.text
            assert "cannot be told apart" in response.json()["detail"]
        # Indexed blobs are still recoverable (and checked against their identifiers).
        media = child_tree(browse(client, set_id, root), "media")
        assert ok(download(client, set_id, media, "big.bin")).content == b"".join(BIG_CHUNKS)


def test_download_tickets_are_single_use(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.plain_set_id
    root = latest_root(client, set_id)
    ticket = ok(
        client.post(
            url(set_id, "file/download-ticket"), json={"treeId": root, "name": "tagged.txt"}
        )
    ).json()
    assert ok(client.get(ticket["url"])).content == b"tagged\n"
    assert client.get(ticket["url"]).status_code == 404
    assert client.get("/download/not-a-ticket").status_code == 404


def test_record_paths_are_confined(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    unlock(client, set_id)
    records = f"/{ENCRYPTED_PLAN}/backupfolders/{FOLDER_UUID}"
    for bad in (
        "/../../etc/passwd",
        f"/{ENCRYPTED_PLAN}/backupconfig.json",
        f"{records}/backupfolder.json",
        f"{records}/backuprecords/../../../backupconfig.json",
        f"/OTHER-PLAN/backupfolders/{FOLDER_UUID}/backuprecords/00001/1.backuprecord",
    ):
        assert get(client, set_id, "decrypt/record", relative_path=bad).status_code == 400, bad
    missing = f"{records}/backuprecords/00001/0000000001.backuprecord"
    assert get(client, set_id, "decrypt/record", relative_path=missing).status_code == 404


def test_unencrypted_set_needs_no_password(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.plain_set_id
    assert summary(client, set_id)["folders"][0]["localPath"] == LOCAL_PATH
    root = browse(client, set_id, latest_root(client, set_id))
    assert root["decrypted"] is True
    assert root["treeVersion"] == 3
    media_tree = child_tree(root, "media")
    assert ok(download(client, set_id, media_tree, "big.bin")).content == b"".join(BIG_CHUNKS)
    response = client.post(url(set_id, "unlock"), json={"password": PASSWORD})
    assert response.status_code == 400  # nothing to unlock


def test_audits_via_api(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    unpacked = cast(UnpackedAudit, run_audit(client, set_id, "unpacked"))
    assert unpacked["totals"]["unpackedBlobsCount"] == 3
    dbstat = cast(DbstatAnatomy, run_audit(client, set_id, "dbstat"))
    if HAS_DBSTAT:
        assert {"trees", "names", "backup_records"} <= {r["tableName"] for r in dbstat["byTable"]}
    else:
        assert dbstat.get("unavailable") == DBSTAT_UNAVAILABLE
    retention = cast(RetentionAudit, run_audit(client, set_id, "retention", folder=FOLDER_UUID))
    assert retention["snapshotCount"] == len(SNAPSHOT_TIMES)
    assert (retention["otherFoldersInSet"], retention["freedIsUpperBound"]) == (0, False)
    bad_kind = client.post(url(set_id, "audit/bogus"), json={})
    assert bad_kind.status_code == 422


def test_rerun_fresh_returns_a_new_generation(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.plain_set_id
    first = wait_for_job(client, start_audit(client, set_id, "dbstat"))
    again = start_audit(client, set_id, "dbstat")
    assert (again["jobId"], again["status"]) == (first["jobId"], "done")  # reused

    fresh = start_audit(client, set_id, "dbstat", refresh=True)
    assert fresh["jobId"] != first["jobId"]
    assert fresh["generation"] == first["generation"] + 1
    finished = wait_for_job(client, fresh)
    assert finished["jobId"] == fresh["jobId"]
    assert first["finishedAt"] is not None
    assert finished["startedAt"] >= first["finishedAt"]
    # The superseded job is gone; polling it cannot return a stale result.
    assert client.get(f"/api/jobs/{first['jobId']}").status_code == 404


def test_custom_set_and_unknown_set(client: TestClient, agent: AgentFixture) -> None:
    plan_dir = agent.plain_root.parent
    body = ok(client.post("/api/sets/custom", json={"path": str(plan_dir), "name": "Copy"}))
    info: SetInfo = body.json()["set"]
    assert info["name"] == "Copy"
    assert info["hasDb"] is True
    assert info["isEncrypted"] is False
    assert snapshots(client, info["setId"])["total"] == len(SNAPSHOT_TIMES)
    assert client.get(url("9/NOPE", "summary")).status_code == 404


def test_remote_endpoint_when_not_configured(
    agent: AgentFixture, browser_config: BrowserConfig, make_client: ClientFactory
) -> None:
    config = BrowserConfig(
        agent_dir=agent.agent_dir,
        cache_dir=browser_config.cache_dir,
        arq6_app_dir=browser_config.arq6_app_dir,
    )
    with make_client(config) as local_client:
        sets: SetsResponse = ok(local_client.get("/api/sets")).json()
        assert sets["remote"] == {"configured": False, "label": None}
        remote = ok(local_client.get("/api/remote")).json()
        assert (remote["ok"], remote["configured"]) == (False, False)


def test_scrub_secrets_and_content_disposition() -> None:
    assert scrub_secrets({"a": [{"smbPassword": "x", "keep": 1}], "Token": "y"}) == {
        "a": [{"smbPassword": "<REDACTED>", "keep": 1}],
        "Token": "<REDACTED>",
    }
    assert content_disposition('na"me \u00e9.txt') == (
        "attachment; filename=\"na_me ?.txt\"; filename*=UTF-8''na%22me%20%C3%A9.txt"
    )
    # Control characters (refused in headers) are replaced in the ASCII fallback only.
    assert content_disposition("a\r\nb\tc\x7f.txt") == (
        "attachment; filename=\"a__b_c_.txt\"; filename*=UTF-8''a%0D%0Ab%09c%7F.txt"
    )
