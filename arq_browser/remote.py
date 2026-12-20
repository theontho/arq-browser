"""Optional read-only SSH access to the storage location of Arq backup sets.

Only used when a remote is configured (see config.py). Every command runs a short Python
script, sent on stdin, that opens files read-only. Nothing on the remote host is modified.
"""

from __future__ import annotations

import json
import shlex
import subprocess
from typing import TypedDict

from arq_purge.model import JsonObject, JsonValue

from .config import RemoteConfig, validate_remote_root, validate_ssh_host

SSH_TIMEOUT_SECONDS = 30
MAX_REMOTE_OBJECT_BYTES = 1_000_000_000

_READ_OBJECT_SCRIPT = """
import sys
path, offset, length, limit = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
with open(path, "rb") as stream:
    if length < 0:
        data = stream.read(limit + 1)
    else:
        stream.seek(offset)
        data = stream.read(length)
sys.stdout.buffer.write(data)
"""

_INSPECT_SCRIPT = r"""
import json, os, subprocess, sys

root = sys.argv[1]
out = {"root": root, "df": None, "sets": [], "tempFiles": 0, "tempBytes": 0}

try:
    df_out = subprocess.check_output(["df", "-B1", root], text=True).splitlines()
    if len(df_out) >= 2:
        parts = df_out[1].split()
        out["df"] = {
            "filesystem": parts[0],
            "totalBytes": int(parts[1]),
            "usedBytes": int(parts[2]),
            "availBytes": int(parts[3]),
            "usePct": parts[4],
            "mount": parts[5],
        }
except Exception as e:
    out["dfError"] = str(e)

for name in sorted(os.listdir(root)):
    full = os.path.join(root, name)
    if name == "temp" and os.path.isdir(full):
        cnt = 0
        sz = 0
        for e in os.scandir(full):
            if e.is_file(follow_symlinks=False):
                cnt += 1
                sz += e.stat(follow_symlinks=False).st_size
        out["tempFiles"] = cnt
        out["tempBytes"] = sz
        continue
    if not os.path.isdir(full):
        continue
    cfg = {}
    cfg_path = os.path.join(full, "backupconfig.json")
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path) as f:
                cfg = json.load(f)
        except Exception:
            pass
    bf_dir = os.path.join(full, "backupfolders")
    bf_uuids = sorted(
        [d for d in os.listdir(bf_dir) if os.path.isdir(os.path.join(bf_dir, d))]
    ) if os.path.isdir(bf_dir) else []
    subdirs = []
    for sub in sorted(os.listdir(full)):
        sp = os.path.join(full, sub)
        if os.path.isdir(sp):
            try:
                subdirs.append({"name": sub, "mtime": os.stat(sp).st_mtime})
            except OSError:
                pass
    out["sets"].append({
        "uuid": name,
        "path": full,
        "mtime": os.stat(full).st_mtime,
        "hasArq5Objects": os.path.isdir(os.path.join(full, "objects")),
        "hasEncryptionV2": os.path.isfile(os.path.join(full, "encryptionv2.dat")),
        "hasEncryptedKeyset": os.path.isfile(os.path.join(full, "encryptedkeyset.dat")),
        "backupFoldersCount": len(bf_uuids),
        "backupFolderUUIDs": bf_uuids,
        "subdirs": subdirs,
        "config": cfg,
    })

print(json.dumps(out))
"""


class RemoteError(RuntimeError):
    """An SSH command failed or returned unexpected data."""


class RemoteStatus(TypedDict):
    configured: bool
    label: str | None


def remote_status(remote: RemoteConfig | None) -> RemoteStatus:
    return {"configured": remote is not None, "label": remote.label if remote else None}


def ssh_python_command(host: str, script_args: list[str]) -> list[str]:
    """Build `ssh host python3 - ARGS`; the remote shell re-parses ARGS, so each is quoted."""
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "--",
        validate_ssh_host(host),
        "python3",
        "-",
        *(shlex.quote(arg) for arg in script_args),
    ]


def _run_ssh_python(host: str, script: str, script_args: list[str]) -> bytes:
    command = ssh_python_command(host, script_args)
    try:
        # Arguments are a fixed list with a validated host and quoted remote arguments.
        proc = subprocess.run(  # noqa: S603
            command,
            input=script.encode("utf-8"),
            capture_output=True,
            timeout=SSH_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RemoteError(f"SSH to {host} failed: {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RemoteError(stderr or f"SSH exited with status {proc.returncode}")
    return proc.stdout


def read_remote_object(
    remote_host: str, remote_root: str, relative_path: str, offset: int, length: int | None
) -> bytes:
    """Read a pack range, or a whole unpacked object when `length` is None.

    `relative_path` must already be validated as an Arq storage path ("/<plan>/<ns>/...").
    """
    root = validate_remote_root(remote_root)
    path = root.rstrip("/") + relative_path
    want = -1 if length is None else length
    data = _run_ssh_python(
        remote_host,
        _READ_OBJECT_SCRIPT,
        [path, str(offset), str(want), str(MAX_REMOTE_OBJECT_BYTES)],
    )
    if length is not None and len(data) != length:
        raise RemoteError("Truncated remote object")
    if length is None and len(data) > MAX_REMOTE_OBJECT_BYTES:
        raise RemoteError("Remote object exceeds size limit")
    return data


def inspect_remote_sets(remote: RemoteConfig | None) -> JsonObject:
    """List backup sets under the remote root: configs, folder counts, `df` and temp files.

    Avoids recursive `du` on multi-terabyte directories.
    """
    if remote is None:
        return {"ok": False, "configured": False, "error": "No remote storage is configured"}
    try:
        raw = _run_ssh_python(remote.ssh_host, _INSPECT_SCRIPT, [remote.root])
        parsed: JsonValue = json.loads(raw)
    except (RemoteError, ValueError) as exc:
        return {"ok": False, "configured": True, "error": str(exc), "label": remote.label}
    if not isinstance(parsed, dict):
        return {
            "ok": False,
            "configured": True,
            "error": "Unexpected output",
            "label": remote.label,
        }
    parsed.update({"ok": True, "configured": True, "label": remote.label})
    return parsed
