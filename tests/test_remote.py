"""Optional SSH access, with ssh replaced by a local runner of the same remote command."""

from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from arq_purge.errors import ArqFormatError

from arq_browser.config import BrowserConfig, RemoteConfig
from arq_browser.db_engine import resolve_file_content
from arq_browser.discovery import BackupSetDescriptor
from arq_browser.reader import BlobSource, unlock_keyset
from arq_browser.remote import (
    RemoteError,
    inspect_remote_sets,
    read_remote_object,
    ssh_python_command,
)
from arq_browser.sqlite_snapshot import SNAPSHOTS

from .conftest import ClientFactory
from .synthetic_arq import BIG_CHUNKS, ENCRYPTED_PLAN, PASSWORD, PLAIN_PLAN, AgentFixture

HOST = "backup@nas.example.invalid"
_real_run = subprocess.run
SSH_PREFIX = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "--", HOST]


class FakeSsh:
    """Runs the remote command locally, parsing its arguments like the remote shell would."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.fail = False

    def __call__(
        self,
        command: list[str],
        *,
        input: bytes,
        capture_output: bool,
        timeout: float,
        check: bool,
    ) -> subprocess.CompletedProcess[bytes]:
        assert command[: len(SSH_PREFIX)] == SSH_PREFIX
        assert capture_output
        assert not check
        self.calls.append(command)
        if self.fail:
            return subprocess.CompletedProcess(command, 255, b"", b"Permission denied")
        remote_argv = shlex.split(" ".join(command[len(SSH_PREFIX) :]))
        assert remote_argv[:2] == ["python3", "-"]
        return _real_run(
            [sys.executable, "-", *remote_argv[2:]],
            input=input,
            capture_output=True,
            timeout=timeout,
            check=False,
        )


@pytest.fixture
def fake_ssh(monkeypatch: pytest.MonkeyPatch) -> FakeSsh:
    fake = FakeSsh()
    monkeypatch.setattr(subprocess, "run", fake)
    return fake


def test_command_is_an_argument_list_with_safe_options() -> None:
    command = ssh_python_command(HOST, ["/srv/arq"])
    assert all(isinstance(part, str) for part in command)
    assert command[:5] == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
    assert not any("StrictHostKeyChecking" in part for part in command)
    assert not any("UserKnownHostsFile" in part for part in command)


def test_shell_metacharacters_in_remote_paths_stay_literal(
    fake_ssh: FakeSsh, tmp_path: Path
) -> None:
    name = "we ird $(touch pwned) `x` 'q' \"d\";.bin"
    (tmp_path / name).write_bytes(b"payload")
    assert read_remote_object(HOST, str(tmp_path), "/" + name, 0, None) == b"payload"
    assert not (tmp_path / "pwned").exists()
    sent = fake_ssh.calls[-1]
    assert shlex.quote(str(tmp_path / name)) in sent


def test_command_quotes_remote_arguments() -> None:
    command = ssh_python_command(HOST, ["/srv/my backups/x'y", "0", "-1"])
    assert command[: len(SSH_PREFIX)] == SSH_PREFIX
    assert shlex.split(" ".join(command[len(SSH_PREFIX) :])) == [
        "python3",
        "-",
        "/srv/my backups/x'y",
        "0",
        "-1",
    ]
    with pytest.raises(ValueError, match="SSH host"):
        ssh_python_command("-oProxyCommand=x", [])


def _local_copy_without_objects(root: Path, tmp_path: Path) -> Path:
    local = tmp_path / "local"
    shutil.copytree(
        root, local, ignore=shutil.ignore_patterns("blobpacks", "largeblobpacks", "standardobjects")
    )
    return local


@pytest.mark.parametrize("encrypted", [True, False])
def test_blobs_missing_locally_are_read_over_ssh(
    agent: AgentFixture, tmp_path: Path, fake_ssh: FakeSsh, *, encrypted: bool
) -> None:
    plan = ENCRYPTED_PLAN if encrypted else PLAIN_PLAN
    set_root = agent.encrypted_root if encrypted else agent.plain_root
    set_id = agent.encrypted_set_id if encrypted else agent.plain_set_id
    local = _local_copy_without_objects(set_root, tmp_path)
    keyset = (
        unlock_keyset(str(local / plan / "encryptedkeyset.dat"), PASSWORD) if encrypted else None
    )
    desc = BackupSetDescriptor(
        set_id=set_id,
        storage_location_id=set_id.split("/")[0],
        plan_uuid=plan,
        name="copy",
        computer_name="example-host",
        is_encrypted=encrypted,
        chunker_version=None,
        db_path=str(set_root.parent / "backupset.db"),
        files_root=str(local),
        plan_files_dir=str(local / plan),
        keyset_path=None,
        active=False,
        source_kind="custom",
    )
    content = resolve_file_content(desc, _media_tree_id(desc), "big.bin", keyset)
    assert content.node is not None
    locs = tuple(content.locs)
    with BlobSource(
        str(local / plan), plan, keyset, ssh_host=HOST, ssh_root=str(set_root)
    ) as source:
        assert [source.plaintext(loc) for loc in locs] == list(BIG_CHUNKS)
    assert len(fake_ssh.calls) == len(locs)

    with (
        BlobSource(str(local / plan), plan, keyset) as no_remote,
        pytest.raises(ArqFormatError, match="no remote is configured"),
    ):
        no_remote.plaintext(locs[0])


def _media_tree_id(desc: BackupSetDescriptor) -> int:
    assert desc.db_path is not None
    con = SNAPSHOTS.connect(desc.db_path)  # never open the fixture database directly
    try:
        row = con.execute(
            "SELECT ttr.referred_to_tree_id FROM tree_tree_refs ttr "
            "JOIN names n ON n.id = ttr.name_id WHERE n.name = 'media' LIMIT 1"
        ).fetchone()
    finally:
        con.close()
    assert row is not None
    tree_id: int = row[0]
    return tree_id


def test_remote_errors(fake_ssh: FakeSsh, tmp_path: Path) -> None:
    target = tmp_path / "object"
    target.write_bytes(b"0123456789")
    assert read_remote_object(HOST, str(tmp_path), "/object", 2, 3) == b"234"
    assert read_remote_object(HOST, str(tmp_path), "/object", 0, None) == b"0123456789"
    with pytest.raises(RemoteError, match="Truncated"):
        read_remote_object(HOST, str(tmp_path), "/object", 8, 5)
    fake_ssh.fail = True
    with pytest.raises(RemoteError, match="Permission denied"):
        read_remote_object(HOST, str(tmp_path), "/object", 0, 1)


def test_inspect_remote_sets(agent: AgentFixture, fake_ssh: FakeSsh) -> None:
    config = RemoteConfig(HOST, str(agent.plain_root), (str(agent.plain_root),))
    result = inspect_remote_sets(config)
    assert result["ok"] is True
    assert result["label"] == f"{HOST}:{agent.plain_root}"
    sets = result["sets"]
    assert isinstance(sets, list)
    assert len(sets) == 1
    entry = sets[0]
    assert isinstance(entry, dict)
    assert entry["uuid"] == PLAIN_PLAN
    assert entry["backupFoldersCount"] == 1
    assert entry["hasEncryptedKeyset"] is False
    config_json = entry["config"]
    assert isinstance(config_json, dict)
    assert config_json["backupName"] == "Plain Example"

    fake_ssh.fail = True
    failed = inspect_remote_sets(config)
    assert (failed["ok"], failed["configured"]) == (False, True)
    assert failed["error"] == "Permission denied"


def test_inspect_without_remote_runs_nothing(fake_ssh: FakeSsh) -> None:
    assert inspect_remote_sets(None) == {
        "ok": False,
        "configured": False,
        "error": "No remote storage is configured",
    }
    assert fake_ssh.calls == []


def test_remote_get_never_runs_ssh_and_refresh_is_a_post(
    browser_config: BrowserConfig, make_client: ClientFactory, fake_ssh: FakeSsh
) -> None:
    with make_client(browser_config) as client:
        for _ in range(2):
            pending = client.get("/api/remote", params={"refresh": 1})
            assert pending.json() == {"ok": False, "configured": True, "inspected": False}
        assert fake_ssh.calls == []
        assert client.get("/api/remote/refresh").status_code == 405
        assert client.post("/api/remote/refresh", content=b"{}").status_code == 415
        refreshed = client.post("/api/remote/refresh", json={})
        assert refreshed.status_code == 200
        assert len(fake_ssh.calls) == 1
        assert client.get("/api/remote").json() == refreshed.json()  # the stored result
        assert len(fake_ssh.calls) == 1
