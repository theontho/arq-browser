from __future__ import annotations

import os
from pathlib import Path

import pytest
import uvicorn

from arq_browser import __main__ as cli
from arq_browser.config import AGENT_DIR_ENV, ALLOWED_HOSTS_ENV, CACHE_DIR_ENV, CONFIG_ENV

from .synthetic_arq import AgentFixture


@pytest.fixture
def isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, agent: AgentFixture) -> Path:
    """No config file from the repository, no real home or ArqAgent directory."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv(AGENT_DIR_ENV, str(agent.agent_dir))
    monkeypatch.setenv(CACHE_DIR_ENV, str(tmp_path / "cache"))
    for name in (CONFIG_ENV, ALLOWED_HOSTS_ENV, "ARQ_BROWSER_SSH_HOST", "ARQ_BROWSER_SSH_ROOT"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def test_audit_command(isolated_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["audit", "--set", "Plain"])
    out = capsys.readouterr().out
    assert "Plain Example" in out
    assert "Encrypted Example" not in out
    assert "Unpacked total=" in out
    assert "tree_tree_refs" in out
    assert "Top 15 Tree-Churn Directories" in out
    assert any((isolated_env / "cache").iterdir())


def test_serve_defaults_to_loopback(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_run(app: str, **kwargs: object) -> None:
        calls.append((app, kwargs))

    monkeypatch.setattr(uvicorn, "run", fake_run)
    cli.main(["serve", "--port", "8799"])
    assert calls == [
        (
            "arq_browser.server:create_app",
            {"factory": True, "host": "127.0.0.1", "port": 8799, "log_level": "warning"},
        )
    ]
    assert "WARNING" not in capsys.readouterr().err

    assert os.environ.get(ALLOWED_HOSTS_ENV) is None

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["serve", "--host", "0.0.0.0"])  # noqa: S104 - checking the refusal
    assert excinfo.value.code == 2
    assert "--allowed-host" in capsys.readouterr().err
    assert len(calls) == 1

    cli.main(["serve", "--host", "0.0.0.0", "--allowed-host", "box.lan"])  # noqa: S104
    assert "WARNING" in capsys.readouterr().err
    assert os.environ[ALLOWED_HOSTS_ENV] == "box.lan"

    # A loopback bind ignores any allowed hosts left in the environment.
    cli.main(["serve", "--allowed-host", "box.lan"])
    assert os.environ.get(ALLOWED_HOSTS_ENV) is None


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
