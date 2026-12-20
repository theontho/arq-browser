"""Optional local configuration from a TOML file and ARQ_BROWSER_* environment variables.

Nothing machine-specific is built in. Remote (SSH) inspection stays off unless both an SSH
host and a remote root are configured.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

CONFIG_ENV = "ARQ_BROWSER_CONFIG"
AGENT_DIR_ENV = "ARQ_BROWSER_AGENT_DIR"
CACHE_DIR_ENV = "ARQ_BROWSER_CACHE_DIR"
SSH_HOST_ENV = "ARQ_BROWSER_SSH_HOST"
SSH_ROOT_ENV = "ARQ_BROWSER_SSH_ROOT"
# Extra Host names the web server accepts; only honoured for non-loopback binds (see CLI).
ALLOWED_HOSTS_ENV = "ARQ_BROWSER_ALLOWED_HOSTS"

DEFAULT_CONFIG_NAME = "arq-browser.local.toml"
DEFAULT_AGENT_DIR = Path("/Library/Application Support/ArqAgent")


class ConfigError(ValueError):
    """The configuration file or environment is invalid."""


@dataclass(frozen=True, slots=True)
class RemoteConfig:
    """Read-only SSH access to the storage location that holds Arq backup sets."""

    ssh_host: str
    root: str
    # A local set is wired to this remote when its storage location description (from the
    # Arq backup logs) contains every one of these substrings.
    match: tuple[str, ...]

    @property
    def label(self) -> str:
        return f"{self.ssh_host}:{self.root}"


@dataclass(frozen=True, slots=True)
class BrowserConfig:
    agent_dir: Path = DEFAULT_AGENT_DIR
    cache_dir: Path = field(default_factory=lambda: _default_cache_dir(os.environ))
    arq6_app_dir: Path = field(
        default_factory=lambda: Path.home() / "Library" / "Application Support" / "Arq 6"
    )
    remote: RemoteConfig | None = None
    # Maps a set ID ("<storage location id>/<plan UUID>") or a storage location ID to the
    # stem of a file in <agent_dir>/lasts/, for when the plan UUID alone does not identify it.
    lasts_overrides: Mapping[str, str] = field(default_factory=dict)
    source: Path | None = None


def _default_cache_dir(env: Mapping[str, str]) -> Path:
    base = env.get("XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / ".cache") / "arq-browser"


def validate_ssh_host(host: str) -> str:
    # The host is passed to ssh as a single argument; refuse anything ssh could read as an option.
    if not host or host.startswith("-") or any(ch.isspace() for ch in host) or "\x00" in host:
        raise ConfigError("Invalid SSH host")
    return host


def validate_remote_root(root: str) -> str:
    path = PurePosixPath(root)
    if not path.is_absolute() or ".." in path.parts or "\x00" in root:
        raise ConfigError("Remote root must be an absolute POSIX path")
    return str(path)


def _table(doc: Mapping[str, object], name: str) -> Mapping[str, object]:
    value = doc.get(name, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{name}] must be a table")
    return {str(k): v for k, v in value.items()}


def _optional_str(table: Mapping[str, object], key: str, section: str) -> str | None:
    value = table.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{section}.{key} must be a non-empty string")
    return value


def _path(value: str, base: Path) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else base / path


def _match_list(table: Mapping[str, object]) -> tuple[str, ...] | None:
    value = table.get("match")
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError("remote.match must be a list of non-empty strings")
    return tuple(str(v) for v in value)


def _read_file(path: Path) -> Mapping[str, object]:
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {path}: {exc}") from exc


def config_path(env: Mapping[str, str], cwd: Path) -> Path | None:
    explicit = env.get(CONFIG_ENV)
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise ConfigError(f"{CONFIG_ENV} does not name a file: {path}")
        return path
    candidate = cwd / DEFAULT_CONFIG_NAME
    return candidate if candidate.is_file() else None


def load_config(env: Mapping[str, str] | None = None, cwd: Path | None = None) -> BrowserConfig:
    """Read `$ARQ_BROWSER_CONFIG` or `./arq-browser.local.toml`; environment variables win."""
    env = os.environ if env is None else env
    cwd = Path.cwd() if cwd is None else cwd
    source = config_path(env, cwd)
    doc: Mapping[str, object] = _read_file(source) if source else {}
    base = source.parent if source else cwd

    arq = _table(doc, "arq")
    remote_table = _table(doc, "remote")
    lasts = _table(doc, "lasts_overrides")

    host = env.get(SSH_HOST_ENV) or _optional_str(remote_table, "ssh_host", "remote")
    root = env.get(SSH_ROOT_ENV) or _optional_str(remote_table, "root", "remote")
    remote: RemoteConfig | None = None
    if host or root:
        if not (host and root):
            raise ConfigError("Remote inspection needs both an SSH host and a remote root")
        root = validate_remote_root(root)
        remote = RemoteConfig(
            ssh_host=validate_ssh_host(host),
            root=root,
            match=_match_list(remote_table) or (root,),
        )

    overrides: dict[str, str] = {}
    for key, value in lasts.items():
        if not isinstance(value, str) or not value:
            raise ConfigError("lasts_overrides values must be non-empty strings")
        overrides[key] = value

    def resolve(env_name: str, key: str) -> Path | None:
        # Relative paths: environment values from the working directory, file values from
        # the directory holding the config file.
        from_env = env.get(env_name)
        if from_env:
            return _path(from_env, cwd)
        from_file = _optional_str(arq, key, "arq")
        return _path(from_file, base) if from_file else None

    agent = resolve(AGENT_DIR_ENV, "agent_dir")
    cache = resolve(CACHE_DIR_ENV, "cache_dir")
    arq6 = _optional_str(arq, "arq6_app_dir", "arq")
    defaults = BrowserConfig()
    return BrowserConfig(
        agent_dir=agent or defaults.agent_dir,
        cache_dir=cache or _default_cache_dir(env),
        arq6_app_dir=_path(arq6, base) if arq6 else defaults.arq6_app_dir,
        remote=remote,
        lasts_overrides=overrides,
        source=source,
    )
