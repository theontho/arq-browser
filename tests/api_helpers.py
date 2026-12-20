"""Typed helpers for API tests, mirroring what the served page does."""

from __future__ import annotations

import time
from typing import cast
from urllib.parse import quote

from fastapi.testclient import TestClient
from httpx2 import Response

from arq_browser.audits import JobState
from arq_browser.db_engine import BrowseItem, BrowseResult, SetSummary, SnapshotPage
from arq_browser.server import DownloadTicketResponse, UnlockResponse

from .synthetic_arq import FOLDER_UUID, PASSWORD


def ok(response: Response) -> Response:
    assert response.status_code == 200, response.text
    return response


def url(set_id: str, suffix: str) -> str:
    return f"/api/sets/{quote(set_id, safe='/')}/{suffix}"


def unlock(client: TestClient, set_id: str) -> UnlockResponse:
    body: UnlockResponse = ok(
        client.post(url(set_id, "unlock"), json={"password": PASSWORD})
    ).json()
    return body


def summary(client: TestClient, set_id: str) -> SetSummary:
    body: SetSummary = ok(client.get(url(set_id, "summary"))).json()
    return body


def snapshots(
    client: TestClient, set_id: str, *, offset: int = 0, limit: int = 500
) -> SnapshotPage:
    response = client.get(
        url(set_id, "snapshots"),
        params={"folder_uuid": FOLDER_UUID, "offset": offset, "limit": limit},
    )
    body: SnapshotPage = ok(response).json()
    return body


def latest_root(client: TestClient, set_id: str) -> int:
    root = snapshots(client, set_id)["snapshots"][0]["rootTreeId"]
    assert root is not None
    return root


def browse(client: TestClient, set_id: str, tree_id: int | None, **params: int) -> BrowseResult:
    assert tree_id is not None
    response = client.get(url(set_id, "browse"), params={"tree_id": tree_id, **params})
    body: BrowseResult = ok(response).json()
    return body


def child(listing: BrowseResult, name: str) -> BrowseItem:
    return next(item for item in listing["items"] if item["name"] == name)


def child_tree(listing: BrowseResult, name: str) -> int:
    tree_id = child(listing, name)["treeId"]
    assert tree_id is not None
    return tree_id


def get(client: TestClient, set_id: str, suffix: str, **params: str | int) -> Response:
    return client.get(url(set_id, suffix), params=params)


def download(client: TestClient, set_id: str, tree_id: int, name: str) -> Response:
    """Ticket through the API, then a plain GET like a browser download."""
    ticket = client.post(
        url(set_id, "file/download-ticket"), json={"treeId": tree_id, "name": name}
    )
    if ticket.status_code != 200:
        return ticket
    body: DownloadTicketResponse = ticket.json()
    return client.get(body["url"])


def start_audit(
    client: TestClient, set_id: str, kind: str, *, refresh: bool = False, folder: str | None = None
) -> JobState:
    response = client.post(
        url(set_id, f"audit/{kind}"), json={"refresh": refresh, "folderUuid": folder}
    )
    job: JobState = ok(response).json()
    return job


def wait_for_job(client: TestClient, job: JobState) -> JobState:
    deadline = time.monotonic() + 30
    while job["status"] == "running":
        assert time.monotonic() < deadline
        time.sleep(0.02)
        job = cast(JobState, ok(client.get(f"/api/jobs/{job['jobId']}")).json())
    assert job["status"] == "done", job["error"]
    return job


def run_audit(client: TestClient, set_id: str, kind: str, **kwargs: bool | str | None) -> object:
    refresh = kwargs.get("refresh") is True
    folder = kwargs.get("folder")
    job = start_audit(
        client, set_id, kind, refresh=refresh, folder=folder if isinstance(folder, str) else None
    )
    return wait_for_job(client, job)["result"]
