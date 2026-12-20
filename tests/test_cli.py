from __future__ import annotations

from pathlib import Path

import pytest
import uvicorn

from arq_browser import __main__ as cli
from arq_browser.config import AGENT_DIR_ENV, CACHE_DIR_ENV, CONFIG_ENV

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

    cli.main(["serve", "--host", "0.0.0.0"])  # noqa: S104 - checking the warning
    assert "WARNING" in capsys.readouterr().err


def test_bad_config_exits(isolated_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--config", str(isolated_env / "missing.toml"), "audit"])
    assert excinfo.value.code == 2
    assert "does not name a file" in capsys.readouterr().err
