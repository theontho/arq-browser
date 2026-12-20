"""FastAPI backend for the Arq backup browser and bloat analyzer.

Strictly read-only against Arq databases and backup storage. Keysets unlocked with a
password are held in this process's memory only and are never written or logged.

Web hardening, for a server that can decrypt backups:
- Requests must carry a loopback Host header (DNS rebinding), unless the operator binds a
  non-loopback address and lists extra allowed hosts.
- Every /api call must send the per-process session token. It is never served: the CLI
  prints a startup URL carrying it in the fragment, and the page keeps it in sessionStorage.
  It stops other websites, not other local users or anyone who can reach the port and
  obtains the URL.
- State-changing calls must be JSON POSTs whose Origin is absent or same-origin.
- No CORS headers are ever sent; responses carry nosniff and frame denial.
- Downloads use short-lived single-use tickets created through the API.
"""

from __future__ import annotations

import base64
import os
import secrets
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal, TypedDict
from urllib.parse import quote

from arq_purge.crypto import Arq7KeySet
from arq_purge.errors import ArqInvalidPasswordError, ArqPurgeError
from arq_purge.model import BlobLoc, JsonObject, JsonValue
from arq_purge.storage import validate_component
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .audits import (
    AuditCache,
    BackgroundJobManager,
    CacheLocationError,
    JobState,
    run_dbstat_anatomy,
    run_tree_bloat_and_retention_audit,
    run_unpacked_mega_audit,
    validate_cache_dir,
)
from .config import BrowserConfig, load_config
from .db_engine import (
    ArqDatabaseError,
    BrowseResult,
    FileContentError,
    FileDetails,
    SetSummary,
    SnapshotPage,
    browse_tree,
    can_decode,
    get_decoded_backup_plan,
    get_decoded_backup_record,
    get_decoded_folder_meta,
    get_file_details,
    get_set_summary,
    list_snapshots,
    resolve_file_content,
)
from .discovery import (
    BackupSetDescriptor,
    SetInfo,
    SystemInfo,
    config_encrypted,
    config_int,
    config_str,
    discover_local_sets,
    protected_locations,
    read_backup_config_json,
)
from .reader import BlobSource, read_backup_config, unlock_keyset
from .remote import RemoteError, RemoteStatus, inspect_remote_sets, remote_status
from .sqlite_snapshot import SNAPSHOTS, looks_like_sqlite, remove_stale_snapshots

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_PREVIEW_BYTES = 1024 * 1024
TOKEN_HEADER = "X-Arq-Browser-Token"  # noqa: S105 - a header name, not a secret
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DOWNLOAD_TICKET_SECONDS = 60
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'none'"
)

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
    """`attachment` with an ASCII fallback (quotes and control characters replaced, which
    servers refuse in headers) and the exact UTF-8 name, percent-encoded."""
    ascii_name = "".join(
        "_" if ch == '"' or ord(ch) < 0x20 or ord(ch) == 0x7F else ch
        for ch in filename.encode("ascii", "replace").decode("ascii")
    )
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename, safe='')}"


def host_name(host_header: str) -> str:
    """The host part of a Host header, lowercased, without port or IPv6 brackets."""
    host = host_header.strip().lower()
    if host.startswith("["):
        return host[1 : host.find("]")] if "]" in host else ""
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


@dataclass(frozen=True)
class DownloadTicket:
    set_id: str
    tree_id: int
    name: str
    expires: float


@dataclass
class BrowserState:
    config: BrowserConfig
    sets: dict[str, BackupSetDescriptor] = field(default_factory=dict)
    system: SystemInfo | None = None
    keysets: dict[str, Arq7KeySet] = field(default_factory=dict)
    remote_inspection: JsonObject | None = None
    jobs: BackgroundJobManager = field(default_factory=BackgroundJobManager)
    tickets: dict[str, DownloadTicket] = field(default_factory=dict)
    tickets_lock: threading.Lock = field(default_factory=threading.Lock)

    def protected_roots(self, extra: Iterable[BackupSetDescriptor] = ()) -> list[Path]:
        return protected_locations(self.config, [*self.sets.values(), *extra])

    def cache(self) -> AuditCache:
        """Raises CacheLocationError when the cache overlaps Arq or a known set."""
        return AuditCache(self.config.cache_dir, self.protected_roots())

    def cache_error(self) -> str | None:
        try:
            self.cache()
        except CacheLocationError as exc:
            return str(exc)
        return None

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

    def issue_ticket(self, set_id: str, tree_id: int, name: str) -> str:
        now = time.monotonic()
        ticket = secrets.token_urlsafe(32)
        with self.tickets_lock:
            for key in [k for k, t in self.tickets.items() if t.expires < now]:
                del self.tickets[key]
            self.tickets[ticket] = DownloadTicket(
                set_id, tree_id, name, now + DOWNLOAD_TICKET_SECONDS
            )
        return ticket

    def redeem_ticket(self, ticket: str) -> DownloadTicket | None:
        with self.tickets_lock:
            found = self.tickets.pop(ticket, None)
        return found if found and found.expires >= time.monotonic() else None


# Request bodies are dataclasses: FastAPI validates them like pydantic models.
@dataclass(frozen=True)
class UnlockRequest:
    password: str = field(repr=False)


@dataclass(frozen=True)
class CustomSetRequest:
    path: str
    name: str | None = None


@dataclass(frozen=True)
class AuditRequest:
    refresh: bool = False
    folderUuid: str | None = None


@dataclass(frozen=True)
class FileRequest:
    treeId: int
    name: str


class CacheInfo(TypedDict):
    dir: str
    error: str | None


class SetsResponse(TypedDict):
    sets: list[SetInfo]
    system: SystemInfo | None
    remote: RemoteStatus
    cache: CacheInfo


class UnlockResponse(TypedDict):
    unlocked: bool
    keysetVersion: int
    decryptedFoldersCount: int
    folders: dict[str, JsonObject]


class FilePreview(TypedDict):
    filename: str
    bytesRead: int
    size: int | None
    truncated: bool
    isText: bool
    text: str | None
    hex: str
    base64: str


class DownloadTicketResponse(TypedDict):
    url: str
    expiresInSec: int


def _bad_path(detail: str) -> HTTPException:
    return HTTPException(status_code=400, detail=detail)


def _inside(base: Path, candidate: Path) -> Path | None:
    """The resolved candidate if it exists, refusing symlinks that leave `base`."""
    if not os.path.lexists(candidate):
        return None
    resolved = Path(os.path.realpath(candidate))
    if not resolved.is_relative_to(base):
        raise _bad_path(f"{candidate.name} is a symlink out of the chosen directory")
    return resolved


def _valid_plan_dir(plan_dir: Path) -> bool:
    try:
        read_backup_config(str(plan_dir))
    except (ArqPurgeError, OSError):
        return False
    return True


def custom_descriptor(path: str, name: str | None) -> BackupSetDescriptor:
    """Validate a user-chosen backupset.db or Arq 7 set directory and describe it.

    The path must be absolute. Entries inside the chosen directory may not be symlinks
    leading out of it, and the result must look like an Arq set (an SQLite database
    and/or a plan directory whose backupconfig.json arq-purge accepts).
    """
    raw = path.strip()
    if not raw.startswith("/"):
        raise _bad_path("Enter an absolute path")
    if not os.path.exists(raw):
        raise _bad_path(f"Path does not exist: {raw}")
    chosen = Path(os.path.realpath(raw))

    db_path: Path | None = None
    plan_files_dir: Path | None = None
    files_root: Path | None = None
    if chosen.is_file():
        base = chosen.parent
        if chosen.suffix != ".db" or not looks_like_sqlite(str(chosen)):
            raise _bad_path("Not an SQLite backupset.db file")
        db_path = chosen
        plan_uuid = base.name
        nested = _inside(base, base / "files" / plan_uuid)
        if nested is not None and _valid_plan_dir(nested):
            files_root, plan_files_dir = nested.parent, nested
    elif chosen.is_dir():
        base = chosen
        plan_uuid = base.name
        candidate_db = _inside(base, base / "backupset.db")
        if candidate_db is not None and looks_like_sqlite(str(candidate_db)):
            db_path = candidate_db
        if _inside(base, base / "backupconfig.json") is not None:
            if not _valid_plan_dir(base):
                raise _bad_path("backupconfig.json is not a valid Arq 7 backup configuration")
            files_root, plan_files_dir = base.parent, base
        else:
            nested = _inside(base, base / "files" / plan_uuid)
            if nested is not None and _valid_plan_dir(nested):
                files_root, plan_files_dir = nested.parent, nested
    else:
        raise _bad_path("Not a file or directory")
    try:
        validate_component(plan_uuid)
    except ArqPurgeError as exc:
        raise _bad_path("Invalid plan directory name") from exc
    if db_path is None and plan_files_dir is None:
        raise _bad_path("This does not look like an Arq 7 backup set or backupset.db")

    keyset_path = _inside(base, plan_files_dir / "encryptedkeyset.dat") if plan_files_dir else None
    set_config = read_backup_config_json(str(plan_files_dir) if plan_files_dir else None)
    return BackupSetDescriptor(
        set_id=f"custom/{plan_uuid}",
        storage_location_id="custom",
        plan_uuid=plan_uuid,
        name=name or config_str(set_config, "backupName", f"Custom ({plan_uuid[:12]})"),
        computer_name=config_str(set_config, "computerName", "custom"),
        is_encrypted=config_encrypted(set_config, keyset_path is not None),
        chunker_version=config_int(set_config, "chunkerVersion"),
        db_path=str(db_path) if db_path else None,
        files_root=str(files_root) if files_root else None,
        plan_files_dir=str(plan_files_dir) if plan_files_dir else None,
        keyset_path=str(keyset_path) if keyset_path else None,
        active=False,
        source_kind="custom",
        local_db_bytes=db_path.stat().st_size if db_path else 0,
        config=set_config,
    )


def _iter_content(
    source: BlobSource, first: bytes, rest: Iterator[BlobLoc], size: int | None
) -> Iterator[bytes]:
    """Stream a file, aborting the transfer if its length does not match the node."""
    try:
        sent = len(first)
        if first:
            yield first
        for loc in rest:
            chunk = source.plaintext(loc)
            sent += len(chunk)
            yield chunk
        if size is not None and sent != size:
            raise ArqDatabaseError(f"Content length {sent} does not match size {size}")
    finally:
        source.close()


def startup_url(host: str, port: int, session_token: str) -> str:
    """The one-time URL that hands the session token to the page, in the fragment (which
    browsers never send to the server, so it stays out of request logs)."""
    shown = f"[{host}]" if ":" in host else host
    return f"http://{shown}:{port}/#token={session_token}"


def create_app(
    config: BrowserConfig | None = None,
    *,
    allowed_hosts: Iterable[str] | None = None,
    session_token: str | None = None,
) -> FastAPI:
    """`allowed_hosts` extends the loopback Host names; the CLI passes them only for an
    explicit non-loopback bind. `session_token` defaults to a fresh random token."""
    state = BrowserState(config or load_config())
    hosts = LOOPBACK_HOSTS | frozenset(host_name(h) for h in allowed_hosts or ())
    # The token is never served: the page receives it from the startup URL's fragment.
    session_token = session_token or secrets.token_urlsafe(32)
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        remove_stale_snapshots()
        state.refresh_sets()
        try:
            yield
        finally:
            state.keysets.clear()
            # Private copies of backupset.db hold backup metadata: never leave them behind.
            SNAPSHOTS.close()

    app = FastAPI(
        title="Arq Backup Browser & Bloat Analyzer",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.browser = state
    app.state.session_token = session_token
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        host_header = request.headers.get("host", "")
        if host_name(host_header) not in hosts:
            return JSONResponse(status_code=400, content={"detail": "Host not allowed"})
        path = request.url.path
        if path.startswith("/api/"):
            sent_token = request.headers.get(TOKEN_HEADER, "")
            if not secrets.compare_digest(sent_token.encode(), session_token.encode()):
                return JSONResponse(status_code=403, content={"detail": "Missing session token"})
            if request.method not in ("GET", "HEAD"):
                content_type = request.headers.get("content-type", "").split(";")[0].strip()
                if content_type.lower() != "application/json":
                    return JSONResponse(
                        status_code=415, content={"detail": "Expected application/json"}
                    )
                origin = request.headers.get("origin")
                if origin is not None and origin.lower() != f"http://{host_header}".lower():
                    return JSONResponse(
                        status_code=403, content={"detail": "Cross-origin request refused"}
                    )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if path.startswith(("/api/", "/download/")) or path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(ArqInvalidPasswordError)
    async def invalid_password(_request: Request, exc: ArqInvalidPasswordError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    @app.exception_handler(ArqPurgeError)
    async def arq_error(_request: Request, exc: ArqPurgeError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(ArqDatabaseError)
    async def database_error(_request: Request, exc: ArqDatabaseError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(CacheLocationError)
    async def cache_error(_request: Request, exc: CacheLocationError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(FileContentError)
    async def file_error(_request: Request, exc: FileContentError) -> JSONResponse:
        return JSONResponse(status_code=exc.status, content={"detail": str(exc)})

    @app.exception_handler(RemoteError)
    async def remote_error(_request: Request, exc: RemoteError) -> JSONResponse:
        return JSONResponse(status_code=502, content={"detail": str(exc)})

    @app.get("/", response_model=None)
    def index() -> HTMLResponse:
        return HTMLResponse(
            index_html, headers={"Content-Security-Policy": CONTENT_SECURITY_POLICY}
        )

    @app.get("/api/sets", response_model=None)
    def api_list_sets(refresh: bool = False) -> SetsResponse:
        if refresh or not state.sets:
            state.refresh_sets()
        return {
            "sets": [d.to_dict(unlocked=d.set_id in state.keysets) for d in state.sets.values()],
            "system": state.system,
            "remote": remote_status(state.config.remote),
            "cache": {"dir": str(state.config.cache_dir), "error": state.cache_error()},
        }

    @app.post("/api/sets/custom", response_model=None)
    def api_add_custom_set(req: CustomSetRequest) -> dict[str, SetInfo]:
        desc = custom_descriptor(req.path, req.name)
        # Registering a set must not place the audit cache inside it.
        validate_cache_dir(state.config.cache_dir, state.protected_roots([desc]))
        state.sets[desc.set_id] = desc
        return {"set": desc.to_dict(unlocked=False)}

    @app.get("/api/remote", response_model=None)
    def api_remote() -> JsonObject:
        """The last remote inspection; never runs SSH (see the POST below)."""
        if state.remote_inspection is not None:
            return state.remote_inspection
        if state.config.remote is None:
            return inspect_remote_sets(None)
        return {"ok": False, "configured": True, "inspected": False}

    @app.post("/api/remote/refresh", response_model=None)
    def api_remote_refresh() -> JsonObject:
        """Inspect the configured remote over SSH (read-only)."""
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
    def api_snapshots(
        set_id: str,
        folder_uuid: str | None = None,
        offset: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    ) -> SnapshotPage:
        return list_snapshots(state.get_set(set_id), folder_uuid, offset, limit)

    @app.get("/api/sets/{set_id:path}/browse", response_model=None)
    def api_browse(
        set_id: str,
        tree_id: Annotated[int, Query()],
        compute_sizes: bool = False,
        max_nodes: Annotated[int, Query(ge=1, le=10_000_000)] = 80_000,
        offset: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
    ) -> BrowseResult:
        desc = state.get_set(set_id)
        return browse_tree(
            desc,
            tree_id,
            keyset=state.keysets.get(set_id),
            compute_dir_sizes=compute_sizes,
            max_nodes_per_dir=max_nodes,
            offset=offset,
            limit=limit,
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
        content = resolve_file_content(desc, tree_id, name, keyset)
        buf = bytearray()
        truncated = False
        if not content.empty:
            with state.blob_source(desc, keyset) as source:
                for loc in content.locs:
                    if len(buf) >= max_bytes:
                        truncated = True
                        break
                    plain = source.plaintext(loc)
                    room = max_bytes - len(buf)
                    buf.extend(plain[:room])
                    truncated = len(plain) > room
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
            "size": content.size,
            "truncated": truncated,
            "isText": text is not None,
            "text": text,
            "hex": raw[:2048].hex(),
            "base64": base64.b64encode(raw[:4096]).decode("ascii"),
        }

    @app.post("/api/sets/{set_id:path}/file/download-ticket", response_model=None)
    def api_download_ticket(set_id: str, req: FileRequest) -> DownloadTicketResponse:
        """A single-use URL for a plain browser download, which cannot send the token."""
        desc = state.get_set(set_id)
        resolve_file_content(desc, req.treeId, req.name, state.readable_keyset(desc))
        ticket = state.issue_ticket(set_id, req.treeId, req.name)
        return {"url": f"/download/{ticket}", "expiresInSec": DOWNLOAD_TICKET_SECONDS}

    @app.get("/download/{ticket}", response_model=None)
    def download(ticket: str) -> StreamingResponse:
        found = state.redeem_ticket(ticket)
        if found is None:
            raise HTTPException(status_code=404, detail="Unknown or expired download")
        desc = state.get_set(found.set_id)
        keyset = state.readable_keyset(desc)
        content = resolve_file_content(desc, found.tree_id, found.name, keyset)
        headers = {
            "Content-Disposition": content_disposition(found.name),
            "X-Content-Type-Options": "nosniff",
        }
        if content.size is not None:
            headers["Content-Length"] = str(content.size)
        source = state.blob_source(desc, keyset)
        locs = iter(content.locs)
        try:
            # Decode the first blob before responding, so setup errors get a status code.
            first_loc = next(locs, None)
            first = source.plaintext(first_loc) if first_loc is not None else b""
        except BaseException:
            source.close()
            raise
        return StreamingResponse(
            _iter_content(source, first, locs, content.size),
            media_type="application/octet-stream",
            headers=headers,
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

    @app.post("/api/sets/{set_id:path}/audit/{kind}", response_model=None)
    def api_start_audit(
        set_id: str,
        kind: Literal["unpacked", "dbstat", "retention"],
        req: AuditRequest,
    ) -> JobState:
        desc = state.get_set(set_id)
        if not desc.db_path:
            raise HTTPException(status_code=400, detail="No backupset.db for this backup set")
        cache = state.cache()  # refuses a cache inside Arq or a set before any work
        use_cache = not req.refresh
        fn: Callable[[Callable[[str, float], None]], object]
        if kind == "unpacked":
            key = f"unpacked:{set_id}"

            def fn(cb: Callable[[str, float], None]) -> object:
                return run_unpacked_mega_audit(desc, cache, cb, use_cache=use_cache)

        elif kind == "dbstat":
            key = f"dbstat:{set_id}"

            def fn(cb: Callable[[str, float], None]) -> object:
                return run_dbstat_anatomy(desc, cache, cb, use_cache=use_cache)

        else:
            folder = req.folderUuid or None
            key = f"retention:{set_id}:{folder or 'auto'}"

            def fn(cb: Callable[[str, float], None]) -> object:
                return run_tree_bloat_and_retention_audit(
                    desc, folder, cache, cb, use_cache=use_cache
                )

        return state.jobs.start(key, fn, refresh=req.refresh)

    @app.get("/api/jobs/{job_id:path}", response_model=None)
    def api_job(job_id: str) -> JobState:
        job = state.jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Unknown or superseded job")
        return job

    return app
