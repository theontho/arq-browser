"""Host checks, session token, JSON-only same-origin state changes, no CORS, nosniff, and
validation of custom set paths."""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from arq_browser.config import BrowserConfig
from arq_browser.server import TOKEN_HEADER, create_app, host_name, startup_url

from .api_helpers import latest_root, ok, url
from .conftest import BASE_URL, ClientFactory
from .synthetic_arq import PLAIN_PLAN, AgentFixture


@pytest.fixture
def client(browser_config: BrowserConfig, make_client: ClientFactory) -> Iterator[TestClient]:
    with make_client(browser_config) as test_client:
        yield test_client


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("127.0.0.1:8799", "127.0.0.1"),
        ("LOCALHOST", "localhost"),
        ("[::1]:80", "::1"),
        ("[::1]", "::1"),
        ("evil.example:80", "evil.example"),
        ("", ""),
    ],
)
def test_host_name(header: str, expected: str) -> None:
    assert host_name(header) == expected


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost:1234", "[::1]:8080", "LocalHost"])
def test_loopback_hosts_are_accepted(client: TestClient, host: str) -> None:
    assert client.get("/api/sets", headers={"host": host}).status_code == 200


@pytest.mark.parametrize(
    "host",
    ["evil.example", "evil.example:8799", "192.168.1.5", "0.0.0.0"],  # noqa: S104 - a Host header
)
def test_other_hosts_are_rejected(client: TestClient, host: str) -> None:
    for path in ("/", "/api/sets", "/static/app.js", "/download/x"):
        response = client.get(path, headers={"host": host})
        assert response.status_code == 400, path
        assert response.json() == {"detail": "Host not allowed"}


def test_operator_listed_hosts(browser_config: BrowserConfig) -> None:
    app = create_app(browser_config, allowed_hosts=["Backup-Box.lan"])
    with TestClient(app, base_url="http://backup-box.lan:8799") as listed:
        assert listed.get("/").status_code == 200
        assert listed.get("/", headers={"host": "other.lan"}).status_code == 400
    with TestClient(create_app(browser_config), base_url="http://backup-box.lan") as default:
        assert default.get("/").status_code == 400


def test_api_requires_the_session_token(browser_config: BrowserConfig) -> None:
    app = create_app(browser_config, allowed_hosts=())
    with TestClient(app, base_url=BASE_URL) as anonymous:
        assert anonymous.get("/").status_code == 200  # the page, which never contains the token
        assert anonymous.get("/static/app.js").status_code == 200
        for headers in ({}, {TOKEN_HEADER: "wrong"}, {TOKEN_HEADER: ""}):
            response = anonymous.get("/api/sets", headers=headers)
            assert response.status_code == 403
            assert response.json() == {"detail": "Missing session token"}
        token: str = app.state.session_token
        assert anonymous.get("/api/sets", headers={TOKEN_HEADER: token}).status_code == 200
    other = create_app(browser_config, allowed_hosts=())
    assert other.state.session_token != token  # per process (per app)
    chosen = create_app(browser_config, session_token="chosen-by-cli")
    assert chosen.state.session_token == "chosen-by-cli"


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", "http://127.0.0.1:8799/#token=t0k"),
        ("localhost", "http://localhost:8799/#token=t0k"),
        ("::1", "http://[::1]:8799/#token=t0k"),
    ],
)
def test_startup_url_carries_the_token_in_the_fragment(host: str, expected: str) -> None:
    assert startup_url(host, 8799, "t0k") == expected


def _state_changing(agent: AgentFixture, root: int) -> list[tuple[str, dict[str, object]]]:
    return [
        (url(agent.encrypted_set_id, "unlock"), {"password": "x"}),
        (url(agent.encrypted_set_id, "lock"), {}),
        ("/api/sets/custom", {"path": "/nonexistent"}),
        (url(agent.plain_set_id, "audit/dbstat"), {}),
        (url(agent.plain_set_id, "file/download-ticket"), {"treeId": root, "name": "tagged.txt"}),
        ("/api/remote/refresh", {}),
    ]


def test_state_changes_need_json(client: TestClient, agent: AgentFixture) -> None:
    root = latest_root(client, agent.plain_set_id)
    for path, body in _state_changing(agent, root):
        for content_type in ("text/plain", "application/x-www-form-urlencoded", None):
            headers = {"content-type": content_type} if content_type else {}
            response = client.post(path, content=b"{}", headers=headers)
            assert response.status_code == 415, (path, content_type)
        assert client.post(path, json=body).status_code != 415


def test_state_changes_refuse_cross_origin(client: TestClient, agent: AgentFixture) -> None:
    root = latest_root(client, agent.plain_set_id)
    for path, body in _state_changing(agent, root):
        for origin in (
            "http://evil.example",
            "null",
            "http://127.0.0.1:1",
            "https://127.0.0.1:8799",
        ):
            response = client.post(path, json=body, headers={"origin": origin})
            assert response.status_code == 403, (path, origin)
            assert response.json() == {"detail": "Cross-origin request refused"}
        same = client.post(path, json=body, headers={"origin": BASE_URL})
        assert same.status_code not in (403, 415), path


def test_no_cors_headers(client: TestClient) -> None:
    preflight = client.options(
        "/api/sets",
        headers={"origin": "http://evil.example", "access-control-request-method": "POST"},
    )
    responses = [preflight, client.get("/api/sets", headers={"origin": "http://evil.example"})]
    for response in responses:
        assert not any(h.lower().startswith("access-control-") for h in response.headers)


def test_content_responses_are_nosniff(client: TestClient, agent: AgentFixture) -> None:
    set_id = agent.plain_set_id
    root = latest_root(client, set_id)
    preview = ok(
        client.get(url(set_id, "file/preview"), params={"tree_id": root, "name": "tagged.txt"})
    )
    ticket = ok(
        client.post(
            url(set_id, "file/download-ticket"), json={"treeId": root, "name": "tagged.txt"}
        )
    ).json()
    file = ok(client.get(ticket["url"]))
    for response in (preview, file):
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["cache-control"] == "no-store"
    assert file.headers["content-type"] == "application/octet-stream"
    assert file.headers["content-disposition"].startswith("attachment;")


def _register(client: TestClient, path: str) -> tuple[int, str]:
    response = client.post("/api/sets/custom", json={"path": path})
    detail = response.json().get("detail", "") if response.status_code != 200 else ""
    return response.status_code, str(detail)


def test_custom_paths_must_be_absolute_existing_arq_sets(
    client: TestClient, agent: AgentFixture, tmp_path: Path
) -> None:
    plan_dir = agent.plain_root.parent
    assert _register(client, "relative/path")[0] == 400
    assert _register(client, "~/backups")[0] == 400
    assert _register(client, str(tmp_path / "absent"))[0] == 400
    empty = tmp_path / "EMPTY-PLAN"
    empty.mkdir()
    assert _register(client, str(empty)) == (
        400,
        "This does not look like an Arq 7 backup set or backupset.db",
    )
    fake_db = tmp_path / "fake.db"
    fake_db.write_text("not sqlite")
    assert _register(client, str(fake_db)) == (400, "Not an SQLite backupset.db file")
    bad_config = tmp_path / "BAD-PLAN"
    bad_config.mkdir()
    (bad_config / "backupconfig.json").write_text("{}")
    assert _register(client, str(bad_config))[0] == 400

    assert _register(client, str(plan_dir))[0] == 200
    assert _register(client, str(plan_dir / "backupset.db"))[0] == 200
    assert _register(client, str(agent.plain_root / PLAIN_PLAN))[0] == 200


def test_custom_paths_refuse_symlinks_out_of_the_directory(
    client: TestClient, agent: AgentFixture, tmp_path: Path
) -> None:
    source = agent.plain_root.parent
    escaping_db = tmp_path / "a" / PLAIN_PLAN
    escaping_db.mkdir(parents=True)
    (escaping_db / "backupset.db").symlink_to(source / "backupset.db")
    status, detail = _register(client, str(escaping_db))
    assert (status, detail) == (400, "backupset.db is a symlink out of the chosen directory")

    escaping_files = tmp_path / "b" / PLAIN_PLAN
    (escaping_files / "files").mkdir(parents=True)
    shutil.copyfile(source / "backupset.db", escaping_files / "backupset.db")
    (escaping_files / "files" / PLAIN_PLAN).symlink_to(agent.plain_root / PLAIN_PLAN)
    status, detail = _register(client, str(escaping_files))
    assert (status, detail) == (400, f"{PLAIN_PLAN} is a symlink out of the chosen directory")

    # A symlink that stays inside the chosen directory is fine.
    inside = tmp_path / "c" / PLAIN_PLAN
    inside.mkdir(parents=True)
    shutil.copyfile(source / "backupset.db", inside / "real.db")
    (inside / "backupset.db").symlink_to("real.db")
    assert _register(client, str(inside))[0] == 200

    # The chosen path itself may be reached through a symlink.
    alias = tmp_path / "alias"
    alias.symlink_to(source)
    assert _register(client, str(alias))[0] == 200
    assert os.path.islink(alias)
