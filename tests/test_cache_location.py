"""Audit results are never written inside Arq's agent directory or any backup set."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from arq_browser import __main__ as cli
from arq_browser.audits import AuditCache, CacheLocationError, validate_cache_dir
from arq_browser.config import AGENT_DIR_ENV, CACHE_DIR_ENV, CONFIG_ENV, BrowserConfig
from arq_browser.server import SetsResponse

from .api_helpers import ok, url
from .conftest import ClientFactory
from .synthetic_arq import PLAIN_PLAN, AgentFixture, dir_state


def test_validate_cache_dir(tmp_path: Path) -> None:
    protected = tmp_path / "ArqAgent"
    (protected / "cache.noindex").mkdir(parents=True)
    outside = tmp_path / "cache"
    assert validate_cache_dir(outside, [protected]) == outside.resolve()
    for bad in (
        protected,
        protected / "cache.noindex",
        protected / "not" / "yet" / "created",
        tmp_path / "arqagent" / "x",  # case-insensitive, like the default macOS file system
    ):
        with pytest.raises(CacheLocationError, match="inside"):
            validate_cache_dir(bad, [protected])
    link = tmp_path / "sneaky"
    link.symlink_to(protected / "cache.noindex")
    with pytest.raises(CacheLocationError):
        validate_cache_dir(link / "results", [protected])
    with pytest.raises(CacheLocationError):
        AuditCache(protected / "results", [protected])


def test_cli_refuses_cache_inside_agent_dir(
    agent: AgentFixture,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv(CONFIG_ENV, raising=False)
    monkeypatch.setenv(AGENT_DIR_ENV, str(agent.agent_dir))
    monkeypatch.setenv(CACHE_DIR_ENV, str(agent.agent_dir / "audit-cache"))
    before = dir_state(agent.agent_dir)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["audit", "--all"])
    assert excinfo.value.code == 2
    assert "inside" in capsys.readouterr().err
    assert dir_state(agent.agent_dir) == before


def test_web_refuses_cache_inside_a_set(
    agent: AgentFixture, tmp_path: Path, make_client: ClientFactory
) -> None:
    config = BrowserConfig(
        agent_dir=agent.agent_dir,
        cache_dir=agent.plain_root / "results",
        arq6_app_dir=tmp_path / "none",
    )
    before = dir_state(agent.agent_dir)
    with make_client(config) as client:
        sets: SetsResponse = ok(client.get("/api/sets")).json()
        assert sets["cache"]["error"] is not None
        assert "inside" in sets["cache"]["error"]
        response = client.post(url(agent.plain_set_id, "audit/dbstat"), json={})
        assert response.status_code == 400
        assert "inside" in response.json()["detail"]
    assert dir_state(agent.agent_dir) == before


def test_registering_a_custom_set_rechecks_the_cache(
    agent: AgentFixture, tmp_path: Path, make_client: ClientFactory
) -> None:
    copy = tmp_path / PLAIN_PLAN
    shutil.copytree(agent.plain_root.parent, copy)
    config = BrowserConfig(
        agent_dir=agent.agent_dir, cache_dir=copy / "files" / "cache", arq6_app_dir=tmp_path / "x"
    )
    before = dir_state(copy)
    with make_client(config) as client:
        response = client.post("/api/sets/custom", json={"path": str(copy)})
        assert response.status_code == 400
        assert "inside" in response.json()["detail"]
        sets: SetsResponse = ok(client.get("/api/sets")).json()
        assert all(s["sourceKind"] != "custom" for s in sets["sets"])
    assert dir_state(copy) == before


def test_arq6_app_dir_is_protected(
    agent: AgentFixture, tmp_path: Path, make_client: ClientFactory
) -> None:
    arq6 = tmp_path / "Arq 6"
    arq6.mkdir()
    config = BrowserConfig(agent_dir=agent.agent_dir, cache_dir=arq6 / "cache", arq6_app_dir=arq6)
    with make_client(config) as client:
        sets: SetsResponse = ok(client.get("/api/sets")).json()
        assert sets["cache"]["error"] is not None
        assert "Arq 6" in sets["cache"]["error"]
        assert client.post(url(agent.plain_set_id, "audit/dbstat"), json={}).status_code == 400
    assert list(arq6.iterdir()) == []
