"""FastAPI backend for the Arq backup browser and bloat analyzer.

Strictly read-only against Arq databases and backup storage. Keysets unlocked with a
password are held in this process's memory only and are never written or logged.
"""

from __future__ import annotations

import base64
import os
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Annotated, TypedDict
from urllib.parse import quote

from arq_purge.crypto import Arq7KeySet
from arq_purge.errors import ArqInvalidPasswordError, ArqPurgeError
from arq_purge.model import BlobLoc, JsonObject, JsonValue
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .audits import (
    AuditCache,
    BackgroundJobManager,
    JobState,
    run_dbstat_anatomy,
    run_tree_bloat_and_retention_audit,
    run_unpacked_mega_audit,
)
from .config import BrowserConfig, load_config
from .db_engine import (
    ArqDatabaseError,
    BrowseResult,
    FileDetails,
    SetSummary,
    SnapshotInfo,
    browse_tree,
    can_decode,
    file_content_locations,
    get_decoded_backup_plan,
    get_decoded_backup_record,
    get_decoded_folder_meta,
    get_file_details,
    get_set_summary,
    list_snapshots,
)
from .discovery import (
    BackupSetDescriptor,
    SetInfo,
    SystemInfo,
    config_encrypted,
    config_int,
    config_str,
    discover_local_sets,
    read_backup_config_json,
)
from .reader import BlobSource, unlock_keyset
from .remote import RemoteError, RemoteStatus, inspect_remote_sets, remote_status

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
MAX_PREVIEW_BYTES = 1024 * 1024

_REDACT_KEYS = (
    "password",
    "encryptionpassword",
    "smbpassword",
    "privatekeypassphrase",
    "accesskey",
    "secretkey",
    "token",
    "refreshtoken",
    "clientsecret",
)


def scrub_secrets(value: JsonValue) -> JsonValue:
    """Redact credential-like keys from decoded plan and record JSON before display."""
    if isinstance(value, dict):
        return {
            k: ("<REDACTED>" if any(rk in k.lower() for rk in _REDACT_KEYS) else scrub_secrets(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [scrub_secrets(v) for v in value]
    return value


def content_disposition(filename: str) -> str:
    ascii_name = filename.encode("ascii", "replace").decode("ascii").replace('"', "_")
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename, safe='')}"


@dataclass
class BrowserState:
    config: BrowserConfig
    sets: dict[str, BackupSetDescriptor] = field(default_factory=dict)
    system: SystemInfo | None = None
    keysets: dict[str, Arq7KeySet] = field(default_factory=dict)
    remote_inspection: JsonObject | None = None
    jobs: BackgroundJobManager = field(default_factory=BackgroundJobManager)

    @property
    def cache(self) -> AuditCache:
        return AuditCache(self.config.cache_dir)

    def refresh_sets(self) -> None:
        discovered, system = discover_local_sets(self.config)
        custom = {k: v for k, v in self.sets.items() if v.source_kind == "custom"}
        self.sets = {d.set_id: d for d in discovered}
        self.sets.update(custom)
        self.system = system

    def get_set(self, set_id: str) -> BackupSetDescriptor:
        if not self.sets:
            self.refresh_sets()
        desc = self.sets.get(set_id)
        if desc is None:
            raise HTTPException(status_code=404, detail=f"Backup set not found: {set_id}")
        return desc

    def readable_keyset(self, desc: BackupSetDescriptor) -> Arq7KeySet | None:
        """The keyset for reading content; 401 while an encrypted set is locked."""
        keyset = self.keysets.get(desc.set_id)
        if not can_decode(desc, keyset):
            raise HTTPException(status_code=401, detail="Unlock the backup set first")
        return keyset if desc.is_encrypted else None

    def blob_source(self, desc: BackupSetDescriptor, keyset: Arq7KeySet | None) -> BlobSource:
        if not desc.plan_files_dir:
            raise HTTPException(
                status_code=400, detail="backupconfig.json for this set is not available locally"
            )
        return BlobSource(
            desc.plan_files_dir,
            desc.plan_uuid,
            keyset,
            ssh_host=desc.ssh_host,
            ssh_root=desc.ssh_root,
        )


# Request bodies are dataclasses: FastAPI validates them like pydantic models.
@dataclass(frozen=True)
class UnlockRequest:
    password: str = field(repr=False)


@dataclass(frozen=True)
class CustomSetRequest:
    path: str
    name: str | None = None


class SetsResponse(TypedDict):
    sets: list[SetInfo]
    system: SystemInfo | None
    remote: RemoteStatus


class UnlockResponse(TypedDict):
    unlocked: bool
    keysetVersion: int
    decryptedFoldersCount: int
    folders: dict[str, JsonObject]


class FilePreview(TypedDict):
    filename: str
    bytesRead: int
    truncated: bool
    isText: bool
    text: str | None
    hex: str
    base64: str


def _custom_descriptor(path: str, name: str | None) -> BackupSetDescriptor:
    path = os.path.expanduser(path.strip())
    if not os.path.exists(path):
        raise HTTPException(status_code=400, detail=f"Path does not exist: {path}")

    db_path: str | None = None
    plan_files_dir: str | None = None
    files_root: str | None = None
    plan_uuid = os.path.basename(os.path.abspath(path))

    if os.path.isfile(path) and path.endswith(".db"):
        db_path = path
        parent = os.path.dirname(os.path.abspath(path))
        plan_uuid = os.path.basename(parent)
        if os.path.isdir(os.path.join(parent, "files", plan_uuid)):
            files_root = os.path.join(parent, "files")
            plan_files_dir = os.path.join(files_root, plan_uuid)
    elif os.path.isdir(path):
        if os.path.isfile(os.path.join(path, "backupset.db")):
            db_path = os.path.join(path, "backupset.db")
        if os.path.isfile(os.path.join(path, "backupconfig.json")):
            plan_files_dir = path
            files_root = os.path.dirname(os.path.abspath(path))
        elif os.path.isdir(os.path.join(path, "files", plan_uuid)):
            files_root = os.path.join(path, "files")
            plan_files_dir = os.path.join(files_root, plan_uuid)

    set_config = read_backup_config_json(plan_files_dir)
    keyset_path = os.path.join(plan_files_dir, "encryptedkeyset.dat") if plan_files_dir else None
    if keyset_path and not os.path.isfile(keyset_path):
        keyset_path = None

    return BackupSetDescriptor(
        set_id=f"custom/{plan_uuid}",
        storage_location_id="custom",
        plan_uuid=plan_uuid,
        name=name or config_str(set_config, "backupName", f"Custom ({plan_uuid[:12]})"),
        computer_name=config_str(set_config, "computerName", "custom"),
        is_encrypted=config_encrypted(set_config, bool(keyset_path)),
        chunker_version=config_int(set_config, "chunkerVersion"),
        db_path=db_path,
        files_root=files_root,
        plan_files_dir=plan_files_dir,
        keyset_path=keyset_path,
        active=False,
        source_kind="custom",
        local_db_bytes=os.path.getsize(db_path) if db_path else 0,
        config=set_config,
    )


def create_app(config: BrowserConfig | None = None) -> FastAPI:
    state = BrowserState(config or load_config())

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        state.refresh_sets()
        yield
        state.keysets.clear()

    app = FastAPI(
        title="Arq Backup Browser & Bloat Analyzer", version=__version__, lifespan=lifespan
    )
    app.state.browser = state
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.exception_handler(ArqInvalidPasswordError)
    async def invalid_password(_request: Request, exc: ArqInvalidPasswordError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    @app.exception_handler(ArqPurgeError)
    async def arq_error(_request: Request, exc: ArqPurgeError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(ArqDatabaseError)
    async def database_error(_request: Request, exc: ArqDatabaseError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(RemoteError)
    async def remote_error(_request: Request, exc: RemoteError) -> JSONResponse:
        return JSONResponse(status_code=502, content={"detail": str(exc)})

    @app.get("/", response_model=None)
    def index() -> FileResponse:
        return FileResponse(os.path.join(STATIC_DIR, "index.html"))

    @app.get("/api/sets", response_model=None)
    def api_list_sets(refresh: bool = False) -> SetsResponse:
        if refresh or not state.sets:
            state.refresh_sets()
        return {
            "sets": [d.to_dict(unlocked=d.set_id in state.keysets) for d in state.sets.values()],
            "system": state.system,
            "remote": remote_status(state.config.remote),
        }

    @app.post("/api/sets/custom", response_model=None)
    def api_add_custom_set(req: CustomSetRequest) -> dict[str, SetInfo]:
        desc = _custom_descriptor(req.path, req.name)
        state.sets[desc.set_id] = desc
        return {"set": desc.to_dict(unlocked=False)}

    @app.get("/api/remote", response_model=None)
    def api_remote(refresh: bool = False) -> JsonObject:
        if refresh or state.remote_inspection is None:
            state.remote_inspection = inspect_remote_sets(state.config.remote)
        return state.remote_inspection

    @app.post("/api/sets/{set_id:path}/unlock", response_model=None)
    def api_unlock_set(set_id: str, req: UnlockRequest) -> UnlockResponse:
        desc = state.get_set(set_id)
        if not desc.keyset_path or not os.path.isfile(desc.keyset_path):
            raise HTTPException(status_code=400, detail="No encryptedkeyset.dat for this set")
        keyset = unlock_keyset(desc.keyset_path, req.password)
        state.keysets[set_id] = keyset
        folders = get_decoded_folder_meta(desc, keyset)
        return {
            "unlocked": True,
            "keysetVersion": keyset.version,
            "decryptedFoldersCount": len(folders),
            "folders": folders,
        }

    @app.post("/api/sets/{set_id:path}/lock", response_model=None)
    def api_lock_set(set_id: str) -> dict[str, bool]:
        state.keysets.pop(set_id, None)
        return {"unlocked": False}

    @app.get("/api/sets/{set_id:path}/summary", response_model=None)
    def api_summary(set_id: str) -> SetSummary:
        desc = state.get_set(set_id)
        keyset = state.keysets.get(set_id)
        summary = get_set_summary(desc, keyset)
        summary["unlocked"] = keyset is not None
        summary["descriptor"] = desc.to_dict(unlocked=keyset is not None)
        logs = state.system["logsByPlanUUID"] if state.system else {}
        summary["logs"] = logs.get(desc.plan_uuid)
        return summary

    @app.get("/api/sets/{set_id:path}/snapshots", response_model=None)
    def api_snapshots(set_id: str, folder_uuid: str | None = None) -> dict[str, list[SnapshotInfo]]:
        return {"snapshots": list_snapshots(state.get_set(set_id), folder_uuid)}

    @app.get("/api/sets/{set_id:path}/browse", response_model=None)
    def api_browse(
        set_id: str,
        tree_id: Annotated[int, Query()],
        compute_sizes: bool = False,
        max_nodes: Annotated[int, Query(ge=1, le=10_000_000)] = 80_000,
    ) -> BrowseResult:
        desc = state.get_set(set_id)
        return browse_tree(
            desc,
            tree_id,
            keyset=state.keysets.get(set_id),
            compute_dir_sizes=compute_sizes,
            max_nodes_per_dir=max_nodes,
        )

    @app.get("/api/sets/{set_id:path}/file", response_model=None)
    def api_file_details(
        set_id: str, tree_id: Annotated[int, Query()], name: Annotated[str, Query()]
    ) -> FileDetails:
        desc = state.get_set(set_id)
        return get_file_details(desc, tree_id, name, keyset=state.keysets.get(set_id))

    @app.get("/api/sets/{set_id:path}/file/preview", response_model=None)
    def api_file_preview(
        set_id: str,
        tree_id: Annotated[int, Query()],
        name: Annotated[str, Query()],
        max_bytes: Annotated[int, Query(ge=1, le=MAX_PREVIEW_BYTES)] = 65536,
    ) -> FilePreview:
        desc = state.get_set(set_id)
        keyset = state.readable_keyset(desc)
        _node, locs = file_content_locations(desc, tree_id, name, keyset)
        buf = bytearray()
        truncated = False
        if locs:
            with state.blob_source(desc, keyset) as source:
                for index, loc in enumerate(locs):
                    plain = source.plaintext(loc)
                    room = max_bytes - len(buf)
                    buf.extend(plain[:room])
                    if len(plain) > room or (len(buf) >= max_bytes and index < len(locs) - 1):
                        truncated = True
                        break
        raw = bytes(buf)
        text: str | None = None
        if b"\x00" not in raw:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = None
        return {
            "filename": name,
            "bytesRead": len(raw),
            "truncated": truncated,
            "isText": text is not None,
            "text": text,
            "hex": raw[:2048].hex(),
            "base64": base64.b64encode(raw[:4096]).decode("ascii"),
        }

    @app.get("/api/sets/{set_id:path}/file/download", response_model=None)
    def api_file_download(
        set_id: str, tree_id: Annotated[int, Query()], name: Annotated[str, Query()]
    ) -> StreamingResponse:
        desc = state.get_set(set_id)
        keyset = state.readable_keyset(desc)
        node, locs = file_content_locations(desc, tree_id, name, keyset)
        if node is not None and node.is_tree:
            raise HTTPException(status_code=400, detail="Directories cannot be downloaded")
        source = state.blob_source(desc, keyset)
        try:
            # Decode the first blob before responding, so setup errors get a status code.
            first = source.plaintext(locs[0]) if locs else b""
        except BaseException:
            source.close()
            raise

        def stream(rest: tuple[BlobLoc, ...]) -> Iterator[bytes]:
            try:
                yield first
                yield from source.iter_plaintext(rest)
            finally:
                source.close()

        return StreamingResponse(
            stream(locs[1:]),
            media_type="application/octet-stream",
            headers={"Content-Disposition": content_disposition(name)},
        )

    @app.get("/api/sets/{set_id:path}/decrypt/plan", response_model=None)
    def api_decrypt_plan(set_id: str) -> dict[str, JsonValue]:
        desc = state.get_set(set_id)
        plan = get_decoded_backup_plan(desc, state.readable_keyset(desc))
        if plan is None:
            raise HTTPException(status_code=404, detail="backupplan.json not found locally")
        return {"plan": scrub_secrets(plan)}

    @app.get("/api/sets/{set_id:path}/decrypt/record", response_model=None)
    def api_decrypt_record(
        set_id: str, relative_path: Annotated[str, Query()]
    ) -> dict[str, JsonValue]:
        desc = state.get_set(set_id)
        try:
            record = get_decoded_backup_record(desc, relative_path, state.readable_keyset(desc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Backup record not found") from exc
        if record is None:
            raise HTTPException(status_code=404, detail="Backup record not found")
        return {"record": scrub_secrets(record)}

    def audit_desc(set_id: str) -> BackupSetDescriptor:
        desc = state.get_set(set_id)
        if not desc.db_path:
            raise HTTPException(status_code=400, detail="No backupset.db for this backup set")
        return desc

    def freshness(refresh: bool) -> str:
        return "fresh" if refresh else "cached"

    @app.get("/api/sets/{set_id:path}/audit/unpacked", response_model=None)
    def api_audit_unpacked(set_id: str, refresh: bool = False) -> JobState:
        desc = audit_desc(set_id)
        return state.jobs.start_or_get(
            f"unpacked:{set_id}:{freshness(refresh)}",
            lambda cb: run_unpacked_mega_audit(desc, state.cache, cb, use_cache=not refresh),
        )

    @app.get("/api/sets/{set_id:path}/audit/dbstat", response_model=None)
    def api_audit_dbstat(set_id: str, refresh: bool = False) -> JobState:
        desc = audit_desc(set_id)
        return state.jobs.start_or_get(
            f"dbstat:{set_id}:{freshness(refresh)}",
            lambda cb: run_dbstat_anatomy(desc, state.cache, cb, use_cache=not refresh),
        )

    @app.get("/api/sets/{set_id:path}/audit/retention", response_model=None)
    def api_audit_retention(
        set_id: str, folder_uuid: str | None = None, refresh: bool = False
    ) -> JobState:
        desc = audit_desc(set_id)
        return state.jobs.start_or_get(
            f"retention:{set_id}:{folder_uuid or 'auto'}:{freshness(refresh)}",
            lambda cb: run_tree_bloat_and_retention_audit(
                desc, folder_uuid or None, state.cache, cb, use_cache=not refresh
            ),
        )

    return app
