from __future__ import annotations

from pathlib import Path

from arq_purge.model import JsonObject

from arq_browser.config import BrowserConfig, RemoteConfig
from arq_browser.discovery import (
    discover_local_sets,
    match_last_info,
    parse_recent_backup_logs,
    remote_for_location,
)

from .conftest import REMOTE
from .synthetic_arq import (
    ENCRYPTED_PLAN,
    PLAIN_PLAN,
    STORAGE_LOCATION_DESC,
    AgentFixture,
)


def test_discovers_cached_sets(browser_config: BrowserConfig, agent: AgentFixture) -> None:
    sets, system = discover_local_sets(browser_config)
    by_id = {s.set_id: s for s in sets}
    assert set(by_id) == {agent.encrypted_set_id, agent.plain_set_id}
    # Active sets with a database sort first.
    assert sets[0].set_id == agent.encrypted_set_id

    enc = by_id[agent.encrypted_set_id]
    assert enc.name == "Encrypted Example"
    assert enc.computer_name == "example-host"
    assert enc.is_encrypted
    assert enc.active
    assert enc.keyset_path is not None
    assert enc.db_path is not None
    assert enc.plan_files_dir == str(agent.encrypted_root / ENCRYPTED_PLAN)
    assert enc.storage_location_desc == STORAGE_LOCATION_DESC
    assert (enc.ssh_host, enc.ssh_root) == (REMOTE.ssh_host, REMOTE.root)
    assert enc.last_info == {"planUUID": ENCRYPTED_PLAN, "lastRetentionOutcome": "applied"}
    assert enc.local_treepacks_bytes > 0
    assert enc.local_backupfolders_bytes > 0

    plain = by_id[agent.plain_set_id]
    assert plain.name == "Plain Example"
    assert not plain.is_encrypted
    assert not plain.active
    assert plain.keyset_path is None
    assert plain.ssh_host is None  # no log names its storage location
    assert plain.last_info == {}

    info = enc.to_dict(unlocked=False)
    assert info["canUnlock"]
    assert info["hasDb"]
    assert info["localSsd"]["totalBytes"] == (
        enc.local_db_bytes
        + enc.local_wal_bytes
        + enc.local_treepacks_bytes
        + enc.local_backupfolders_bytes
    )

    assert system["arqAgentDir"] == str(agent.agent_dir)
    assert system["logsBackupCount"] == 1
    assert system["legacyArq6AppBytes"] == 0


def test_no_remote_configured_means_no_ssh(
    browser_config: BrowserConfig, agent: AgentFixture
) -> None:
    config = BrowserConfig(
        agent_dir=agent.agent_dir,
        cache_dir=browser_config.cache_dir,
        arq6_app_dir=browser_config.arq6_app_dir,
    )
    sets, _ = discover_local_sets(config)
    assert all(s.ssh_host is None and s.ssh_root is None for s in sets)


def test_lasts_override_wins(browser_config: BrowserConfig, agent: AgentFixture) -> None:
    config = BrowserConfig(
        agent_dir=agent.agent_dir,
        cache_dir=browser_config.cache_dir,
        arq6_app_dir=browser_config.arq6_app_dir,
        lasts_overrides={"4": "2"},
    )
    sets, _ = discover_local_sets(config)
    plain = next(s for s in sets if s.plan_uuid == PLAIN_PLAN)
    assert plain.last_info == {"lastRetentionOutcome": "skippedBackupErrors"}


def test_missing_agent_dir_finds_nothing(tmp_path: Path) -> None:
    config = BrowserConfig(
        agent_dir=tmp_path / "absent", cache_dir=tmp_path, arq6_app_dir=tmp_path / "absent"
    )
    sets, system = discover_local_sets(config)
    assert sets == []
    assert system["logsBackupCount"] == 0


def test_parse_backup_logs(agent: AgentFixture) -> None:
    summary = parse_recent_backup_logs(agent.agent_dir / "logs" / "backup")
    plan = summary["byPlanUUID"][ENCRYPTED_PLAN]
    assert plan["planName"] == "Encrypted Example"
    assert plan["rescanCount"] == 1
    assert plan["topErrors"] == [
        {
            "path": "/Users/example/locked.db",
            "count": 1,
            "sampleMessage": "Operation not permitted",
        }
    ]
    assert plan["recentRuns"][0]["hasCompletion"]


def test_match_last_info_by_set_storage_or_plan() -> None:
    lasts: dict[str, JsonObject] = {"1": {"plan": "abc-PLAN"}, "2": {"x": 1}}
    assert match_last_info("9/OTHER", "9", "OTHER", lasts) == {}
    assert match_last_info("9/ABC-plan", "9", "ABC-plan", lasts) == {"plan": "abc-PLAN"}
    assert match_last_info("9/OTHER", "9", "OTHER", lasts, {"9": "2"}) == {"x": 1}
    assert match_last_info("9/OTHER", "9", "OTHER", lasts, {"9/OTHER": "1", "9": "2"}) == {
        "plan": "abc-PLAN"
    }


def test_remote_for_location_requires_every_match() -> None:
    remote = RemoteConfig("nas", "/srv/arq", ("nas", "/srv/arq"))
    assert remote_for_location(remote, "SFTP nas:/srv/arq") is remote
    assert remote_for_location(remote, "SFTP other:/srv/arq") is None
    assert remote_for_location(remote, None) is None
    assert remote_for_location(None, "SFTP nas:/srv/arq") is None
