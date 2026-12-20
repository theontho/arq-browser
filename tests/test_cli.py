from __future__ import annotations

from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient

from arq_browser import __main__ as cli
from arq_browser.config import AGENT_DIR_ENV, CACHE_DIR_ENV, CONFIG_ENV
from arq_browser.server import TOKEN_HEADER

from .conftest import HAS_DBSTAT
from .synthetic_arq import AgentFixture


@pytest.fixture
def isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, agent: AgentFixture) -> Path:
    """No config file from the repository, no real home or ArqAgent directory."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv(AGENT_DIR_ENV, str(agent.agent_dir))
    monkeypatch.setenv(CACHE_DIR_ENV, str(tmp_path / "cache"))
    for name in (CONFIG_ENV, "ARQ_BROWSER_SSH_HOST", "ARQ_BROWSER_SSH_ROOT"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def test_audit_command(isolated_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["audit", "--set", "Plain"])
    out = capsys.readouterr().out
    assert "Plain Example" in out
    assert "Encrypted Example" not in out
    assert "Unpacked total=" in out
    assert ("tree_tree_refs" in out) if HAS_DBSTAT else ("dbstat" in out)
    assert "Top 15 Tree-Churn Directories" in out
    assert any((isolated_env / "cache").iterdir())


def test_serve_defaults_to_loopback_and_prints_a_token_url(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[tuple[FastAPI, dict[str, object]]] = []

    def fake_run(app: FastAPI, **kwargs: object) -> None:
        calls.append((app, kwargs))

    monkeypatch.setattr(uvicorn, "run", fake_run)
    cli.main(["serve", "--port", "8799"])
    app, kwargs = calls[-1]
    assert kwargs == {"host": "127.0.0.1", "port": 8799, "log_level": "warning"}
    token: str = app.state.session_token
    out, err = capsys.readouterr()
    assert f"http://127.0.0.1:8799/#token={token}" in out
    assert "WARNING" not in err
    with TestClient(app, base_url="http://127.0.0.1:8799") as client:
        assert token not in client.get("/").text
        assert client.get("/api/sets").status_code == 403
        assert client.get("/api/sets", headers={TOKEN_HEADER: token}).status_code == 200

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["serve", "--host", "0.0.0.0"])  # noqa: S104 - checking the refusal
    assert excinfo.value.code == 2
    assert "--allowed-host" in capsys.readouterr().err
    assert len(calls) == 1

    cli.main(["serve", "--host", "0.0.0.0", "--allowed-host", "box.lan"])  # noqa: S104
    err = capsys.readouterr().err
    assert "WARNING" in err
    assert "only stops other websites" in err
    with TestClient(calls[-1][0], base_url="http://box.lan") as listed:
        assert listed.get("/").status_code == 200

    # A loopback bind ignores --allowed-host.
    cli.main(["serve", "--allowed-host", "box.lan"])
    with TestClient(calls[-1][0], base_url="http://box.lan") as unlisted:
        assert unlisted.get("/").status_code == 400
    assert calls[-1][0].state.session_token != token  # a new token per run


def test_audit_prints_cache_location(
    isolated_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cli.main(["audit", "--dbstat", "--set", "Plain"])
    assert f"Audit cache: {(isolated_env / 'cache').resolve()}" in capsys.readouterr().out


def test_bad_config_exits(isolated_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--config", str(isolated_env / "missing.toml"), "audit"])
    assert excinfo.value.code == 2
    assert "does not name a file" in capsys.readouterr().err
