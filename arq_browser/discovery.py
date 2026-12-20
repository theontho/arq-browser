"""Discovery of local Arq 7 agent caches, backup logs and `lasts` metadata.

Strictly read-only; never reads or exposes passwords or secret files. All locations come
from BrowserConfig (default agent directory: /Library/Application Support/ArqAgent).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

from arq_purge.errors import ArqPurgeError
from arq_purge.format import parse_json_strict
from arq_purge.model import JsonObject, JsonValue

from .config import BrowserConfig, RemoteConfig


class LocalSsdInfo(TypedDict):
    dbBytes: int
    walBytes: int
    treepacksBytes: int
    backupfoldersBytes: int
    totalBytes: int


class SetInfo(TypedDict):
    setId: str
    storageLocationId: str
    planUUID: str
    name: str
    computerName: str
    isEncrypted: bool
    unlocked: bool
    canUnlock: bool
    chunkerVersion: int | None
    dbPath: str | None
    hasDb: bool
    filesRoot: str | None
    active: bool
    sourceKind: str
    sshHost: str | None
    sshRoot: str | None
    storageLocationDesc: str | None
    localSsd: LocalSsdInfo
    lastInfo: JsonObject
    config: JsonObject


class LogError(TypedDict):
    path: str
    message: str


class LogErrorCount(TypedDict):
    path: str
    count: int
    sampleMessage: str


class LogRun(TypedDict):
    logFile: str
    mtime: float
    firstLine: str
    lastLine: str
    errorCount: int
    hadFullRescan: bool
    hasCompletion: bool
    errors: list[LogError]


class PlanLogSummary(TypedDict):
    planName: str
    storageLocationDesc: str | None
    recentRuns: list[LogRun]
    topErrors: list[LogErrorCount]
    rescanCount: int


class LogsSummary(TypedDict):
    totalLogFiles: int
    byPlanUUID: dict[str, PlanLogSummary]


class SystemInfo(TypedDict):
    arqAgentDir: str
    logsBackupCount: int
    logsDirBytes: int
    logsByPlanUUID: dict[str, PlanLogSummary]
    cacheCleanup: JsonObject
    legacyArq6AppBytes: int


@dataclass
class BackupSetDescriptor:
    set_id: str  # "<storage location id>/<plan UUID>", "custom/<plan UUID>" or "legacy/<id>"
    storage_location_id: str
    plan_uuid: str
    name: str
    computer_name: str
    is_encrypted: bool
    chunker_version: int | None
    db_path: str | None
    files_root: str | None  # parent containing <plan_uuid>/...
    plan_files_dir: str | None  # .../<plan_uuid>
    keyset_path: str | None
    active: bool
    source_kind: str  # "local_cache", "custom", "legacy_cache"
    ssh_host: str | None = None
    ssh_root: str | None = None
    local_db_bytes: int = 0
    local_wal_bytes: int = 0
    local_treepacks_bytes: int = 0
    local_backupfolders_bytes: int = 0
    storage_location_desc: str | None = None
    last_info: JsonObject = field(default_factory=dict)
    config: JsonObject = field(default_factory=dict)

    def protected_roots(self) -> list[Path]:
        """Directories of this set that audit output must never be written into."""
        roots = [r for r in (self.files_root, self.plan_files_dir) if r]
        if self.db_path:
            roots.append(os.path.dirname(os.path.abspath(self.db_path)))
        return [Path(r) for r in roots]

    def to_dict(self, unlocked: bool = False) -> SetInfo:
        return {
            "setId": self.set_id,
            "storageLocationId": self.storage_location_id,
            "planUUID": self.plan_uuid,
            "name": self.name,
            "computerName": self.computer_name,
            "isEncrypted": self.is_encrypted,
            "unlocked": unlocked,
            "canUnlock": bool(self.keyset_path and os.path.isfile(self.keyset_path)),
            "chunkerVersion": self.chunker_version,
            "dbPath": self.db_path,
            "hasDb": bool(self.db_path and os.path.isfile(self.db_path)),
            "filesRoot": self.files_root,
            "active": self.active,
            "sourceKind": self.source_kind,
            "sshHost": self.ssh_host,
            "sshRoot": self.ssh_root,
            "storageLocationDesc": self.storage_location_desc,
            "localSsd": {
                "dbBytes": self.local_db_bytes,
                "walBytes": self.local_wal_bytes,
                "treepacksBytes": self.local_treepacks_bytes,
                "backupfoldersBytes": self.local_backupfolders_bytes,
                "totalBytes": (
                    self.local_db_bytes
                    + self.local_wal_bytes
                    + self.local_treepacks_bytes
                    + self.local_backupfolders_bytes
                ),
            },
            "lastInfo": self.last_info,
            "config": self.config,
        }


def protected_locations(config: BrowserConfig, sets: Iterable[BackupSetDescriptor]) -> list[Path]:
    """Arq's agent and Arq 6 application directories plus the roots of every known set."""
    return [
        config.agent_dir,
        config.arq6_app_dir,
        *(root for desc in sets for root in desc.protected_roots()),
    ]


def fast_dir_size(path: Path | str | None) -> int:
    """Directory size sum using os.scandir (no subprocess, no symlink following)."""
    if not path or not os.path.isdir(path):
        return 0
    total = 0
    stack = [str(path)]
    while stack:
        cur = stack.pop()
        with suppress(OSError), os.scandir(cur) as it:
            for entry in it:
                with suppress(OSError):
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
    return total


def _file_size(path: str | None) -> int:
    if not path:
        return 0
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _load_json_object(path: Path) -> JsonObject:
    """Lenient JSON for ArqAgent's own bookkeeping files (not part of the backup format)."""
    try:
        with path.open(encoding="utf-8") as stream:
            value: JsonValue = json.load(stream)
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def read_backup_config_json(plan_files_dir: str | None) -> JsonObject:
    """Plaintext backupconfig.json, strictly parsed by arq-purge; {} when absent or invalid."""
    if not plan_files_dir:
        return {}
    try:
        with open(os.path.join(plan_files_dir, "backupconfig.json"), "rb") as stream:
            value = parse_json_strict(stream.read())
    except (OSError, ArqPurgeError):
        return {}
    return value if isinstance(value, dict) else {}


def config_str(config: JsonObject, key: str, default: str) -> str:
    value = config.get(key)
    return value if isinstance(value, str) and value else default


def config_int(config: JsonObject, key: str) -> int | None:
    value = config.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def config_encrypted(config: JsonObject, default: bool) -> bool:
    value = config.get("isEncrypted")
    return value if isinstance(value, bool) else default


_PLAN_RE = re.compile(r"Backup plan:\s*(.+?)\s*\(([0-9A-Fa-f-]{36})\)")
_LOCATION_RE = re.compile(r"Storage location:\s*(.+)")
_ERROR_RE = re.compile(r"^\S+\s+\S+\s+\S+\s+Error:\s*(.+?):\s*(.+)$")
_RESCAN_RE = re.compile(r"Errors found in latest backup record; rescanning all folders")
_COMPLETE_RE = re.compile(r"Backup activity ended|Created a new backup record")


def parse_recent_backup_logs(logs_dir: Path, max_logs: int = 80) -> LogsSummary:
    """Parse the most recent ArqAgent backup logs: per-plan runs, storage location
    descriptions and the errors that cause skipped retention and full folder rescans."""
    entries: list[tuple[float, str, str]] = []
    with suppress(OSError), os.scandir(logs_dir) as it:
        for entry in it:
            with suppress(OSError):
                if entry.is_file(follow_symlinks=False):
                    entries.append(
                        (entry.stat(follow_symlinks=False).st_mtime, entry.path, entry.name)
                    )
    entries.sort(reverse=True)

    by_plan: dict[str, PlanLogSummary] = {}
    error_counts: dict[str, dict[str, LogErrorCount]] = {}
    for mtime, path, fname in entries[:max_logs]:
        try:
            with open(path, encoding="utf-8", errors="replace") as stream:
                text = stream.read(256 * 1024)
        except OSError:
            continue
        m_plan = _PLAN_RE.search(text)
        if not m_plan:
            continue
        plan_name, plan_uuid = m_plan.group(1).strip(), m_plan.group(2).strip()
        m_loc = _LOCATION_RE.search(text)
        loc_desc = m_loc.group(1).strip() if m_loc else None

        pinfo = by_plan.setdefault(
            plan_uuid,
            {
                "planName": plan_name,
                "storageLocationDesc": loc_desc,
                "recentRuns": [],
                "topErrors": [],
                "rescanCount": 0,
            },
        )
        counts = error_counts.setdefault(plan_uuid, {})
        if loc_desc and not pinfo["storageLocationDesc"]:
            pinfo["storageLocationDesc"] = loc_desc

        had_rescan = bool(_RESCAN_RE.search(text))
        if had_rescan:
            pinfo["rescanCount"] += 1

        run_errors: list[LogError] = []
        lines = text.splitlines()
        for line in lines:
            match = _ERROR_RE.match(line)
            if match:
                err_path, err_msg = match.group(1).strip(), match.group(2).strip()
                run_errors.append({"path": err_path, "message": err_msg})
                counted = counts.setdefault(
                    err_path, {"path": err_path, "count": 0, "sampleMessage": err_msg}
                )
                counted["count"] += 1

        nonblank = [ln for ln in lines if ln.strip()]
        pinfo["recentRuns"].append(
            {
                "logFile": fname,
                "mtime": mtime,
                "firstLine": nonblank[0] if nonblank else "",
                "lastLine": nonblank[-1] if nonblank else "",
                "errorCount": len(run_errors),
                "hadFullRescan": had_rescan,
                "hasCompletion": bool(_COMPLETE_RE.search(text)),
                "errors": run_errors[:20],
            }
        )

    for plan_uuid, pinfo in by_plan.items():
        pinfo["topErrors"] = sorted(
            error_counts[plan_uuid].values(), key=lambda x: x["count"], reverse=True
        )
        pinfo["recentRuns"] = pinfo["recentRuns"][:15]

    return {"totalLogFiles": len(entries), "byPlanUUID": by_plan}


def _mentions(value: JsonValue, needle: str) -> bool:
    if isinstance(value, str):
        return value.casefold() == needle
    if isinstance(value, dict):
        return any(_mentions(v, needle) for v in value.values())
    if isinstance(value, list):
        return any(_mentions(v, needle) for v in value)
    return False


def match_last_info(
    set_id: str,
    storage_id: str,
    plan_uuid: str,
    lasts_by_id: dict[str, JsonObject],
    overrides: dict[str, str] | None = None,
) -> JsonObject:
    """Find the lasts/*.json document for a set: a configured override (by set ID, then
    storage location ID), else the first document that names the plan UUID."""
    overrides = overrides or {}
    for key in (set_id, storage_id):
        stem = overrides.get(key)
        if stem is not None and stem in lasts_by_id:
            return lasts_by_id[stem]
    needle = plan_uuid.casefold()
    for stem in sorted(lasts_by_id):
        if _mentions(lasts_by_id[stem], needle):
            return lasts_by_id[stem]
    return {}


def remote_for_location(
    remote: RemoteConfig | None, location_desc: str | None
) -> RemoteConfig | None:
    """The configured remote, when the set's storage location description matches it."""
    if remote is None or not location_desc:
        return None
    return remote if all(part in location_desc for part in remote.match) else None


def _is_legacy_storage_dir(storage_dir: str) -> bool:
    """Arq 5/6 style cache directly under backups/<uuid>/ rather than <id>/<plan>/."""
    if os.path.isfile(os.path.join(storage_dir, "backupconfig.json")):
        return True
    for sub in os.listdir(storage_dir):
        sub_dir = os.path.join(storage_dir, sub)
        if os.path.isdir(sub_dir) and (
            os.path.isdir(os.path.join(sub_dir, "files"))
            or os.path.isfile(os.path.join(sub_dir, "backupset.db"))
        ):
            return False
    return True


def discover_local_sets(config: BrowserConfig) -> tuple[list[BackupSetDescriptor], SystemInfo]:
    """Discover all local ArqAgent backup sets plus a system and cache overview."""
    agent_dir = config.agent_dir
    cache_backups_dir = agent_dir / "cache.noindex" / "backups"
    lasts_dir = agent_dir / "lasts"

    cache_cleanup = _load_json_object(lasts_dir / "cacheCleanup.json")
    lasts_by_id: dict[str, JsonObject] = {}
    if lasts_dir.is_dir():
        for path in sorted(lasts_dir.glob("*.json")):
            if path.stem != "cacheCleanup":
                lasts_by_id[path.stem] = _load_json_object(path)

    logs_summary = parse_recent_backup_logs(agent_dir / "logs" / "backup", max_logs=60)
    sets: list[BackupSetDescriptor] = []

    storage_ids = sorted(os.listdir(cache_backups_dir)) if cache_backups_dir.is_dir() else []
    for storage_id in storage_ids:
        storage_dir = os.path.join(cache_backups_dir, storage_id)
        if not os.path.isdir(storage_dir):
            continue

        if _is_legacy_storage_dir(storage_dir):
            sets.append(
                BackupSetDescriptor(
                    set_id=f"legacy/{storage_id}",
                    storage_location_id="legacy",
                    plan_uuid=storage_id,
                    name=f"Legacy Cache ({storage_id[:8]})",
                    computer_name="legacy",
                    is_encrypted=True,
                    chunker_version=None,
                    db_path=None,
                    files_root=storage_dir,
                    plan_files_dir=storage_dir,
                    keyset_path=None,
                    active=False,
                    source_kind="legacy_cache",
                    local_treepacks_bytes=fast_dir_size(storage_dir),
                    last_info=lasts_by_id.get(storage_id, {}),
                )
            )
            continue

        for plan_uuid in sorted(os.listdir(storage_dir)):
            plan_dir = os.path.join(storage_dir, plan_uuid)
            if not os.path.isdir(plan_dir):
                continue
            set_id = f"{storage_id}/{plan_uuid}"
            db_path: str | None = os.path.join(plan_dir, "backupset.db")
            if db_path and not os.path.isfile(db_path):
                db_path = None

            files_root = os.path.join(plan_dir, "files")
            plan_files_dir: str | None = os.path.join(files_root, plan_uuid)
            if plan_files_dir and not os.path.isdir(plan_files_dir):
                plan_files_dir = None

            set_config = read_backup_config_json(plan_files_dir)
            keyset_path: str | None = (
                os.path.join(plan_files_dir, "encryptedkeyset.dat") if plan_files_dir else None
            )
            if keyset_path and not os.path.isfile(keyset_path):
                keyset_path = None

            cleanup_entry = cache_cleanup.get(set_id)
            active = isinstance(cleanup_entry, dict) and cleanup_entry.get("active") is True

            log_info = logs_summary["byPlanUUID"].get(plan_uuid)
            loc_desc = log_info["storageLocationDesc"] if log_info else None
            fallback_name = log_info["planName"] if log_info else f"Backup Set {plan_uuid[:8]}"
            remote = remote_for_location(config.remote, loc_desc)

            sets.append(
                BackupSetDescriptor(
                    set_id=set_id,
                    storage_location_id=storage_id,
                    plan_uuid=plan_uuid,
                    name=config_str(set_config, "backupName", fallback_name),
                    computer_name=config_str(set_config, "computerName", "unknown"),
                    is_encrypted=config_encrypted(set_config, True),
                    chunker_version=config_int(set_config, "chunkerVersion"),
                    db_path=db_path,
                    files_root=files_root if os.path.isdir(files_root) else None,
                    plan_files_dir=plan_files_dir,
                    keyset_path=keyset_path,
                    active=active,
                    source_kind="local_cache",
                    ssh_host=remote.ssh_host if remote else None,
                    ssh_root=remote.root if remote else None,
                    local_db_bytes=_file_size(db_path),
                    local_wal_bytes=_file_size(f"{db_path}-wal" if db_path else None)
                    + _file_size(f"{db_path}-shm" if db_path else None),
                    local_treepacks_bytes=fast_dir_size(
                        os.path.join(plan_files_dir, "treepacks") if plan_files_dir else None
                    ),
                    local_backupfolders_bytes=fast_dir_size(
                        os.path.join(plan_files_dir, "backupfolders") if plan_files_dir else None
                    ),
                    storage_location_desc=loc_desc,
                    last_info=match_last_info(
                        set_id, storage_id, plan_uuid, lasts_by_id, dict(config.lasts_overrides)
                    ),
                    config=set_config,
                )
            )

    # Active sets with databases first, then by largest local footprint.
    sets.sort(
        key=lambda s: (
            0 if (s.active and s.db_path) else (1 if s.db_path else 2),
            -(s.local_db_bytes + s.local_treepacks_bytes),
        )
    )

    system: SystemInfo = {
        "arqAgentDir": str(agent_dir),
        "logsBackupCount": logs_summary["totalLogFiles"],
        "logsDirBytes": fast_dir_size(agent_dir / "logs"),
        "logsByPlanUUID": logs_summary["byPlanUUID"],
        "cacheCleanup": cache_cleanup,
        "legacyArq6AppBytes": fast_dir_size(config.arq6_app_dir),
    }
    return sets, system
