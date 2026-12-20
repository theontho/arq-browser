from __future__ import annotations

from pathlib import Path

import pytest

from arq_browser.config import (
    AGENT_DIR_ENV,
    CACHE_DIR_ENV,
    CONFIG_ENV,
    DEFAULT_AGENT_DIR,
    DEFAULT_CONFIG_NAME,
    SSH_HOST_ENV,
    SSH_ROOT_ENV,
    ConfigError,
    load_config,
)


def test_defaults_have_no_remote_and_no_machine_specific_paths(tmp_path: Path) -> None:
    config = load_config(env={"HOME": str(tmp_path)}, cwd=tmp_path)
    assert config.remote is None
    assert config.agent_dir == DEFAULT_AGENT_DIR
    assert config.source is None
    assert dict(config.lasts_overrides) == {}


def test_xdg_cache_home_sets_default_cache_dir(tmp_path: Path) -> None:
    config = load_config(env={"XDG_CACHE_HOME": str(tmp_path / "xdg")}, cwd=tmp_path)
    assert config.cache_dir == tmp_path / "xdg" / "arq-browser"


def test_local_toml_in_working_directory(tmp_path: Path) -> None:
    (tmp_path / DEFAULT_CONFIG_NAME).write_text(
        """
[arq]
agent_dir = "agent"
cache_dir = "/var/empty/cache"

[remote]
ssh_host = "backup@nas.example.invalid"
root = "/srv/arq/"
match = ["nas.example.invalid"]

[lasts_overrides]
"3" = "1"
"""
    )
    config = load_config(env={}, cwd=tmp_path)
    assert config.source == tmp_path / DEFAULT_CONFIG_NAME
    assert config.agent_dir == tmp_path / "agent"
    assert config.cache_dir == Path("/var/empty/cache")
    assert config.remote is not None
    assert config.remote.ssh_host == "backup@nas.example.invalid"
    assert config.remote.root == "/srv/arq"
    assert config.remote.match == ("nas.example.invalid",)
    assert config.remote.label == "backup@nas.example.invalid:/srv/arq"
    assert dict(config.lasts_overrides) == {"3": "1"}


def test_environment_overrides_file(tmp_path: Path) -> None:
    other = tmp_path / "elsewhere.toml"
    other.write_text('[remote]\nssh_host = "file-host"\nroot = "/file/root"\n')
    config = load_config(
        env={
            CONFIG_ENV: str(other),
            SSH_HOST_ENV: "env-host",
            SSH_ROOT_ENV: "/env/root",
            AGENT_DIR_ENV: "agent-from-env",
            CACHE_DIR_ENV: "cache-from-env",
        },
        cwd=tmp_path / "cwd",
    )
    assert config.source == other
    assert config.remote is not None
    assert (config.remote.ssh_host, config.remote.root) == ("env-host", "/env/root")
    # Without an explicit match list a set is wired when its location mentions the root.
    assert config.remote.match == ("/env/root",)
    assert config.agent_dir == tmp_path / "cwd" / "agent-from-env"
    assert config.cache_dir == tmp_path / "cwd" / "cache-from-env"


def test_remote_from_environment_only(tmp_path: Path) -> None:
    config = load_config(env={SSH_HOST_ENV: "nas", SSH_ROOT_ENV: "/srv/arq"}, cwd=tmp_path)
    assert config.remote is not None
    assert config.remote.label == "nas:/srv/arq"


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({SSH_HOST_ENV: "nas"}, "both"),
        ({SSH_ROOT_ENV: "/srv/arq"}, "both"),
        ({SSH_HOST_ENV: "-oProxyCommand=touch", SSH_ROOT_ENV: "/srv"}, "SSH host"),
        ({SSH_HOST_ENV: "two words", SSH_ROOT_ENV: "/srv"}, "SSH host"),
        ({SSH_HOST_ENV: "nas", SSH_ROOT_ENV: "relative/root"}, "absolute"),
        ({SSH_HOST_ENV: "nas", SSH_ROOT_ENV: "/srv/../etc"}, "absolute"),
        ({CONFIG_ENV: "/nonexistent/arq-browser.toml"}, "does not name a file"),
    ],
)
def test_invalid_configuration_is_rejected(
    tmp_path: Path, env: dict[str, str], message: str
) -> None:
    with pytest.raises(ConfigError, match=message):
        load_config(env=env, cwd=tmp_path)


@pytest.mark.parametrize(
    "content",
    [
        "not toml = = =",
        "arq = 3",
        '[remote]\nssh_host = "nas"\nroot = "/srv"\nmatch = "nas"\n',
        '[lasts_overrides]\n"3" = 1\n',
        "[arq]\nagent_dir = 5\n",
    ],
)
def test_invalid_file_is_rejected(tmp_path: Path, content: str) -> None:
    (tmp_path / DEFAULT_CONFIG_NAME).write_text(content)
    with pytest.raises(ConfigError):
        load_config(env={}, cwd=tmp_path)
