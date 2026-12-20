from __future__ import annotations

import os
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from arq_browser import audits
from arq_browser.config import BrowserConfig, RemoteConfig
from arq_browser.server import TOKEN_HEADER, create_app

from .synthetic_arq import AgentFixture, build_agent_dir, build_large_agent_dir

REMOTE = RemoteConfig(
    ssh_host="backup@nas.example.invalid",
    root="/srv/arq",
    match=("nas.example.invalid", "/srv/arq"),
)
BASE_URL = "http://127.0.0.1:8799"

ClientFactory = Callable[[BrowserConfig], AbstractContextManager[TestClient]]


@pytest.fixture(scope="session")
def agent(tmp_path_factory: pytest.TempPathFactory) -> AgentFixture:
    """Shared across tests: every test must leave it unchanged (see test_server)."""
    return build_agent_dir(tmp_path_factory.mktemp("agent"))


@pytest.fixture(scope="session")
def large_agent(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    return build_large_agent_dir(tmp_path_factory.mktemp("large"))


@pytest.fixture
def browser_config(agent: AgentFixture, tmp_path: Path) -> BrowserConfig:
    return BrowserConfig(
        agent_dir=agent.agent_dir,
        cache_dir=tmp_path / "cache",
        arq6_app_dir=tmp_path / "no-arq6",
        remote=REMOTE,
    )


@contextmanager
def _client(config: BrowserConfig) -> Iterator[TestClient]:
    """A client that behaves like the served page: loopback Host and the session token."""
    app = create_app(config, allowed_hosts=())
    token: str = app.state.session_token
    with TestClient(app, base_url=BASE_URL, headers={TOKEN_HEADER: token}) as client:
        yield client


@pytest.fixture
def make_client() -> ClientFactory:
    return _client


def _sqlite_has_dbstat() -> bool:
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE TABLE t(x)")
        con.execute("SELECT count(*) FROM dbstat").fetchall()
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        con.close()


# ARQ_BROWSER_TEST_NO_DBSTAT=1 simulates a SQLite build without dbstat (as on some CI Pythons).
SIMULATE_NO_DBSTAT = os.environ.get("ARQ_BROWSER_TEST_NO_DBSTAT") == "1"
HAS_DBSTAT = _sqlite_has_dbstat() and not SIMULATE_NO_DBSTAT
needs_dbstat = pytest.mark.skipif(not HAS_DBSTAT, reason="SQLite built without dbstat")


@pytest.fixture(autouse=True)
def _simulate_missing_dbstat(monkeypatch: pytest.MonkeyPatch) -> None:
    if SIMULATE_NO_DBSTAT:

        def missing(_con: sqlite3.Connection) -> list[tuple[str, int, int, int, int]]:
            raise sqlite3.OperationalError("no such table: dbstat")

        monkeypatch.setattr(audits, "_dbstat_rows", missing)
