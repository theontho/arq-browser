"""End-to-end API tests against synthetic encrypted and unencrypted sets."""

from __future__ import annotations

import time
from collections.abc import Iterator
from typing import cast
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from httpx2 import Response

from arq_browser.audits import DbstatAnatomy, JobState, RetentionAudit, UnpackedAudit
from arq_browser.config import BrowserConfig
from arq_browser.db_engine import (
    BrowseItem,
    BrowseResult,
    FileDetails,
    SetSummary,
    SnapshotInfo,
)
from arq_browser.discovery import SetInfo
from arq_browser.server import (
    FilePreview,
    SetsResponse,
    UnlockResponse,
    content_disposition,
    create_app,
    scrub_secrets,
)

from .synthetic_arq import (
    BIG_CHUNKS,
    ENCRYPTED_PLAN,
    FOLDER_UUID,
    LARGE,
    LOCAL_PATH,
    PASSWORD,
    README_V1,
    README_V2,
    SNAPSHOT_TIMES,
    AgentFixture,
    tree_digest,
)


def _ok(response: Response) -> Response:
    assert response.status_code == 200, response.text
    return response


@pytest.fixture
def client(browser_config: BrowserConfig, agent: AgentFixture) -> Iterator[TestClient]:
    before = tree_digest(agent.agent_dir)
    with TestClient(create_app(browser_config)) as test_client:
        yield test_client
    # Read-only: nothing in the agent directory or the sets changed.
    assert tree_digest(agent.agent_dir) == before


def _url(set_id: str, suffix: str) -> str:
    return f"/api/sets/{quote(set_id, safe='/')}/{suffix}"


def _unlock(client: TestClient, set_id: str) -> UnlockResponse:
    body: UnlockResponse = _ok(
        client.post(_url(set_id, "unlock"), json={"password": PASSWORD})
    ).json()
    return body


def _summary(client: TestClient, set_id: str) -> SetSummary:
    body: SetSummary = _ok(client.get(_url(set_id, "summary"))).json()
    return body


def _snapshots(client: TestClient, set_id: str) -> list[SnapshotInfo]:
    response = client.get(_url(set_id, "snapshots"), params={"folder_uuid": FOLDER_UUID})
    snaps: list[SnapshotInfo] = _ok(response).json()["snapshots"]
    return snaps


def _browse(client: TestClient, set_id: str, tree_id: int | None, **params: int) -> BrowseResult:
    assert tree_id is not None
    response = client.get(_url(set_id, "browse"), params={"tree_id": tree_id, **params})
    body: BrowseResult = _ok(response).json()
    return body


def _child(listing: BrowseResult, name: str) -> BrowseItem:
    return next(item for item in listing["items"] if item["name"] == name)


def _child_tree(listing: BrowseResult, name: str) -> int | None:
    return _child(listing, name)["treeId"]


def _get(client: TestClient, set_id: str, suffix: str, **params: str | int) -> Response:
    return client.get(_url(set_id, suffix), params=params)


def _job_result(client: TestClient, url: str) -> object:
    deadline = time.monotonic() + 30
    while True:
        job: JobState = _ok(client.get(url)).json()
        if job["status"] != "running":
            assert job["status"] == "done", job["error"]
            return job["result"]
        assert time.monotonic() < deadline
        time.sleep(0.05)


def test_index_and_static(client: TestClient) -> None:
    assert "Arq Backup Browser" in client.get("/").text
    assert client.get("/static/app.js").status_code == 200


def test_list_sets_and_remote_status(client: TestClient, agent: AgentFixture) -> None:
    body: SetsResponse = _ok(client.get("/api/sets")).json()
    assert [s["setId"] for s in body["sets"]] == [agent.encrypted_set_id, agent.plain_set_id]
    assert body["remote"] == {"configured": True, "label": "backup@nas.example.invalid:/srv/arq"}
    refreshed: SetsResponse = _ok(client.get("/api/sets", params={"refresh": 1})).json()
    assert refreshed["sets"] == body["sets"]


def test_unlock_rejects_wrong_password(client: TestClient, agent: AgentFixture) -> None:
    response = client.post(_url(agent.encrypted_set_id, "unlock"), json={"password": "nope"})
    assert response.status_code == 401
    assert "password" in response.json()["detail"].lower()


def test_locked_set_browses_from_index_only(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    summary = _summary(client, set_id)
    assert summary.get("unlocked") is False
    assert summary["folders"][0]["localPath"] is None  # backupfolder.json is still encrypted

    root_tree = _snapshots(client, set_id)[0]["rootTreeId"]
    listing = _browse(client, set_id, root_tree, compute_sizes=1)
    assert listing["decrypted"] is False
    media = _child(listing, "media")
    assert media["sizeSource"] == "db_rollup"
    assert (media["storedBytes"] or 0) > 0

    assert root_tree is not None
    preview = _get(client, set_id, "file/preview", tree_id=root_tree, name="tagged.txt")
    assert preview.status_code == 401
    assert _get(client, set_id, "decrypt/plan").status_code == 401


def test_unlock_browse_preview_download(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    unlocked = _unlock(client, set_id)
    assert unlocked["unlocked"] is True
    assert unlocked["decryptedFoldersCount"] == 1
    assert unlocked["folders"][FOLDER_UUID]["localPath"] == LOCAL_PATH

    summary = _summary(client, set_id)
    assert summary.get("unlocked") is True
    assert summary["records"]["total"] == len(SNAPSHOT_TIMES)
    assert summary["folders"][0]["localPath"] == LOCAL_PATH
    logs = summary.get("logs")
    assert logs is not None
    assert logs["rescanCount"] == 1

    snaps = _snapshots(client, set_id)
    assert [s["dateCreated"] for s in snaps] == sorted(SNAPSHOT_TIMES, reverse=True)
    latest, oldest = snaps[0], snaps[-1]

    root = _browse(client, set_id, latest["rootTreeId"])
    assert root["decrypted"] is True
    assert root["treeVersion"] == 4
    assert {item["name"] for item in root["items"]} == {
        "docs",
        "media",
        "tagged.txt",
        "empty.txt",
    }
    media = _child(root, "media")
    assert media["itemSize"] == sum(map(len, BIG_CHUNKS)) + len(LARGE)
    assert media["sizeSource"] == "decrypted_tree"
    assert _child(root, "tagged.txt")["xattrsBytes"] > 0
    empty = _child(root, "empty.txt")
    assert (empty["itemSize"], empty.get("chunks")) == (0, 0)
    oldest_root = _browse(client, set_id, oldest["rootTreeId"])
    assert "old" in {item["name"] for item in oldest_root["items"]}

    docs_tree = _child_tree(root, "docs")
    assert docs_tree is not None
    docs = _browse(client, set_id, docs_tree)
    assert _child(docs, "readme.txt")["itemSize"] == len(README_V2)

    preview: FilePreview = _ok(
        _get(client, set_id, "file/preview", tree_id=docs_tree, name="readme.txt")
    ).json()
    assert preview["isText"] is True
    assert preview["text"] == README_V2.decode()
    assert preview["truncated"] is False

    media_tree = media["treeId"]
    assert media_tree is not None
    details: FileDetails = _ok(
        _get(client, set_id, "file", tree_id=media_tree, name="big.bin")
    ).json()
    assert details["chunksCount"] == len(BIG_CHUNKS)
    node = details["decryptedNode"]
    assert node is not None
    assert node["itemSize"] == sum(map(len, BIG_CHUNKS))

    partial: FilePreview = _ok(
        _get(client, set_id, "file/preview", tree_id=media_tree, name="big.bin", max_bytes=1000)
    ).json()
    assert partial["bytesRead"] == 1000
    assert partial["truncated"] is True
    assert partial["hex"] == BIG_CHUNKS[0][:1000].hex()

    for name, expected in (("big.bin", b"".join(BIG_CHUNKS)), ("large.bin", LARGE)):
        download = _ok(_get(client, set_id, "file/download", tree_id=media_tree, name=name))
        assert download.content == expected
        assert download.headers["content-disposition"] == content_disposition(name)

    old_docs_tree = _child_tree(oldest_root, "docs")
    assert old_docs_tree is not None
    old_readme = _get(client, set_id, "file/download", tree_id=old_docs_tree, name="readme.txt")
    assert _ok(old_readme).content == README_V1

    relative_path = latest["relativePath"]
    assert relative_path is not None
    record = _ok(_get(client, set_id, "decrypt/record", relative_path=relative_path)).json()
    assert record["record"]["backupPlanUUID"] == ENCRYPTED_PLAN
    assert record["record"]["creationDate"] == SNAPSHOT_TIMES[-1]

    assert _get(client, set_id, "decrypt/plan").status_code == 404  # no backupplan.json

    assert _ok(client.post(_url(set_id, "lock"))).json() == {"unlocked": False}
    locked = _get(client, set_id, "file/download", tree_id=media_tree, name="big.bin")
    assert locked.status_code == 401


def test_record_paths_are_confined(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    _unlock(client, set_id)
    records = f"/{ENCRYPTED_PLAN}/backupfolders/{FOLDER_UUID}"
    for bad in (
        "/../../etc/passwd",
        f"/{ENCRYPTED_PLAN}/backupconfig.json",
        f"{records}/backupfolder.json",
        f"{records}/backuprecords/../../../backupconfig.json",
        f"/OTHER-PLAN/backupfolders/{FOLDER_UUID}/backuprecords/00001/1.backuprecord",
    ):
        assert _get(client, set_id, "decrypt/record", relative_path=bad).status_code == 400, bad
    missing = f"{records}/backuprecords/00001/0000000001.backuprecord"
    assert _get(client, set_id, "decrypt/record", relative_path=missing).status_code == 404


def test_unencrypted_set_needs_no_password(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.plain_set_id
    assert _summary(client, set_id)["folders"][0]["localPath"] == LOCAL_PATH
    root = _browse(client, set_id, _snapshots(client, set_id)[0]["rootTreeId"])
    assert root["decrypted"] is True
    assert root["treeVersion"] == 3
    media_tree = _child_tree(root, "media")
    assert media_tree is not None
    download = _get(client, set_id, "file/download", tree_id=media_tree, name="big.bin")
    assert _ok(download).content == b"".join(BIG_CHUNKS)
    response = client.post(_url(set_id, "unlock"), json={"password": PASSWORD})
    assert response.status_code == 400  # nothing to unlock


def test_audits_via_api(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.encrypted_set_id
    unpacked = cast(UnpackedAudit, _job_result(client, _url(set_id, "audit/unpacked")))
    assert unpacked["totals"]["unpackedBlobsCount"] == 3
    dbstat = cast(DbstatAnatomy, _job_result(client, _url(set_id, "audit/dbstat")))
    assert {"trees", "names", "backup_records"} <= {row["tableName"] for row in dbstat["byTable"]}
    retention = cast(
        RetentionAudit,
        _job_result(client, _url(set_id, "audit/retention") + f"?folder_uuid={FOLDER_UUID}"),
    )
    assert retention["snapshotCount"] == len(SNAPSHOT_TIMES)


def test_custom_set_and_unknown_set(client: TestClient, agent: AgentFixture) -> None:
    plan_dir = agent.plain_root.parent
    body = _ok(client.post("/api/sets/custom", json={"path": str(plan_dir), "name": "Copy"}))
    info: SetInfo = body.json()["set"]
    assert info["name"] == "Copy"
    assert info["hasDb"] is True
    assert info["isEncrypted"] is False
    assert len(_snapshots(client, info["setId"])) == len(SNAPSHOT_TIMES)
    assert client.post("/api/sets/custom", json={"path": "/nonexistent/x"}).status_code == 400
    assert client.get(_url("9/NOPE", "summary")).status_code == 404


def test_remote_endpoint_when_not_configured(
    agent: AgentFixture, browser_config: BrowserConfig
) -> None:
    config = BrowserConfig(
        agent_dir=agent.agent_dir,
        cache_dir=browser_config.cache_dir,
        arq6_app_dir=browser_config.arq6_app_dir,
    )
    with TestClient(create_app(config)) as local_client:
        sets: SetsResponse = _ok(local_client.get("/api/sets")).json()
        assert sets["remote"] == {"configured": False, "label": None}
        remote = _ok(local_client.get("/api/remote")).json()
        assert (remote["ok"], remote["configured"]) == (False, False)


def test_scrub_secrets_and_content_disposition() -> None:
    assert scrub_secrets({"a": [{"smbPassword": "x", "keep": 1}], "Token": "y"}) == {
        "a": [{"smbPassword": "<REDACTED>", "keep": 1}],
        "Token": "<REDACTED>",
    }
    assert content_disposition('na"me \u00e9.txt') == (
        "attachment; filename=\"na_me ?.txt\"; filename*=UTF-8''na%22me%20%C3%A9.txt"
    )
