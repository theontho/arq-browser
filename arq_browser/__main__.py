"""Command line: run the local web UI, or run the bloat audits and warm their cache."""

from __future__ import annotations

import argparse
import ipaddress
import os
import secrets
import sys

import uvicorn

from .audits import (
    AuditCache,
    CacheLocationError,
    run_dbstat_anatomy,
    run_tree_bloat_and_retention_audit,
    run_unpacked_mega_audit,
)
from .config import CONFIG_ENV, ConfigError, load_config
from .db_engine import get_set_summary
from .discovery import discover_local_sets, protected_locations
from .server import create_app, startup_url

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8742


def _fmt_bytes(b: int) -> str:
    v = float(b)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(v) < 1000 or unit == "TB":
            return f"{v:.2f} {unit}"
        v /= 1000.0
    return f"{b} B"


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def cmd_audit(args: argparse.Namespace) -> None:
    config = load_config()
    sets, _system = discover_local_sets(config)
    cache = AuditCache(config.cache_dir, protected_locations(config, sets))
    print(f"Audit cache: {cache.directory}")
    use_cache = not args.refresh
    target_sets = [s for s in sets if s.db_path]
    if args.set_id:
        target_sets = [s for s in target_sets if args.set_id in s.set_id or args.set_id in s.name]

    for s in target_sets:
        print(f"\n==================== {s.name} ({s.set_id}) ====================")
        print(
            f"Local cache: db={_fmt_bytes(s.local_db_bytes)}  "
            f"treepacks={_fmt_bytes(s.local_treepacks_bytes)}  "
            f"backupfolders={_fmt_bytes(s.local_backupfolders_bytes)}"
        )
        summary = get_set_summary(s)
        rs = summary["remoteStorage"]
        print(
            f"Remote Total: {_fmt_bytes(rs['totalBytes'])} "
            f"(unpacked={_fmt_bytes(rs['unpackedBlobsBytes'])}, "
            f"packs={_fmt_bytes(rs['packFilesBytes'])})"
        )
        print(
            f"Snapshots: {summary['records']['total']} "
            f"across {summary['foldersCount']} backup folders"
        )

        if args.unpacked:
            print("Running unpacked-blob mega audit...")
            u = run_unpacked_mega_audit(s, cache, use_cache=use_cache)
            t = u["totals"]
            print(
                f"  Unpacked total={_fmt_bytes(t['unpackedBlobsBytes'])} | "
                f"LIVE={_fmt_bytes(t['liveBytes'])} | "
                f"HISTORICAL/GHOST={_fmt_bytes(t['historicalOnlyBytes'])} | "
                f"ORPHAN={_fmt_bytes(t['orphanBytes'])} ({t['orphanBlobsCount']} blobs) | "
                f"XATTRS={_fmt_bytes(t['xattrsBytes'])}"
            )
            print("  Top 15 Directories (Depth 3) by total unpacked bytes:")
            for d in u["dirsByDepth"].get("3", [])[:15]:
                print(
                    f"    {_fmt_bytes(d['totalBytes']):>10s} "
                    f"(live {_fmt_bytes(d['liveBytes']):>10s}, "
                    f"ghost {_fmt_bytes(d['historicalBytes']):>10s})  {d['path']}"
                )
            print("  Top 15 Ghost/Historical-Only Files:")
            for f in u["topFilesGhost"][:15]:
                print(
                    f"    ghost {_fmt_bytes(f['historicalBytes']):>10s} "
                    f"(total {_fmt_bytes(f['totalBytes']):>10s}, "
                    f"vers={f['treeVersions']})  {f['path']}"
                )

        if args.dbstat:
            print("Running SQLite dbstat table anatomy...")
            anatomy = run_dbstat_anatomy(s, cache, use_cache=use_cache)
            for row in anatomy["byTable"][:12]:
                print(
                    f"    {row['tableName']:34s} total={_fmt_bytes(row['totalBytes']):>10s} "
                    f"(tbl={_fmt_bytes(row['tableBytes']):>9s}, "
                    f"idx={_fmt_bytes(row['indexBytes']):>9s}, "
                    f"unused={_fmt_bytes(row['unusedBytes']):>9s})"
                )

        if args.retention:
            print("Running tree-bloat & retention curve audit...")
            r = run_tree_bloat_and_retention_audit(s, cache=cache, use_cache=use_cache)
            print(
                f"  Folder {r['folderUUID']}: {r['snapshotCount']} snapshots, "
                f"{r['folderReachableTrees']:,} reachable trees / "
                f"{r['totalDbTrees']:,} total DB trees"
            )
            print("  Top 15 Tree-Churn Directories:")
            for td in r["topTreeChurnDirs"][:15]:
                print(
                    f"    nodes={td['subtreeTreeNodesToDepth4']:>8,}  "
                    f"revs={td['dirRevisions']:>5,}  {td['path']}"
                )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arq-browser", description="Read-only Arq 7 backup browser & bloat analyzer"
    )
    parser.add_argument(
        "--config",
        default=None,
        help=f"Config file (default: ./arq-browser.local.toml, ${CONFIG_ENV})",
    )
    sub = parser.add_subparsers(dest="cmd")

    p_serve = sub.add_parser("serve", help="Run the local web UI (default)")
    p_serve.add_argument("--host", default=DEFAULT_HOST, help="Bind address (default 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_serve.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Extra Host name to accept; required (and only honoured) for non-loopback binds",
    )

    p_audit = sub.add_parser("audit", help="Run CLI bloat audits and warm the cache")
    p_audit.add_argument("--set", dest="set_id", default=None, help="Filter by set ID or name")
    p_audit.add_argument("--unpacked", action="store_true", help="Run unpacked-blob mega audit")
    p_audit.add_argument("--dbstat", action="store_true", help="Run SQLite dbstat anatomy")
    p_audit.add_argument("--retention", action="store_true", help="Run tree churn & retention")
    p_audit.add_argument("--all", action="store_true", help="Run all audits")
    p_audit.add_argument("--refresh", action="store_true", help="Ignore cached results")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.config:
        os.environ[CONFIG_ENV] = args.config
    try:
        load_config()
    except ConfigError as exc:
        print(f"arq-browser: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    if args.cmd == "audit":
        if args.all or not (args.unpacked or args.dbstat or args.retention):
            args.unpacked = args.dbstat = args.retention = True
        try:
            cmd_audit(args)
        except CacheLocationError as exc:
            print(f"arq-browser: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        return

    host = getattr(args, "host", DEFAULT_HOST)
    port = getattr(args, "port", DEFAULT_PORT)
    allowed: list[str] = getattr(args, "allowed_host", [])
    if _is_loopback(host):
        # Extra Host names are only for explicit non-loopback binds (DNS rebinding defense).
        allowed = []
    else:
        if not allowed:
            print(
                f"arq-browser: binding to {host} requires --allowed-host NAME for each Host "
                "name clients will use.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        print(
            f"WARNING: binding to {host} exposes decrypted backup contents to the network. "
            "There is no authentication: the session token only stops other websites, and "
            "anyone who can reach the port and sees the startup URL can use the full API.",
            file=sys.stderr,
        )
    session_token = secrets.token_urlsafe(32)
    app = create_app(allowed_hosts=allowed, session_token=session_token)
    # Flushed: the URL must appear even when output goes to a file or pipe.
    print(f"Arq Backup Browser listening on {host}:{port}")
    print("Open this URL (it carries this run's session token; keep it private):")
    print(f"  {startup_url(host, port, session_token)}", flush=True)
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
