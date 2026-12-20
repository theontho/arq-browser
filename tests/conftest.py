from __future__ import annotations

from pathlib import Path

import pytest

from arq_browser.config import BrowserConfig, RemoteConfig

from .synthetic_arq import AgentFixture, build_agent_dir

REMOTE = RemoteConfig(
    ssh_host="backup@nas.example.invalid",
    root="/srv/arq",
    match=("nas.example.invalid", "/srv/arq"),
)


@pytest.fixture(scope="session")
def agent(tmp_path_factory: pytest.TempPathFactory) -> AgentFixture:
    """Shared across tests: every test must leave it unchanged (see test_server)."""
    return build_agent_dir(tmp_path_factory.mktemp("agent"))


@pytest.fixture
def browser_config(agent: AgentFixture, tmp_path: Path) -> BrowserConfig:
    return BrowserConfig(
        agent_dir=agent.agent_dir,
        cache_dir=tmp_path / "cache",
        arq6_app_dir=tmp_path / "no-arq6",
        remote=REMOTE,
    )
