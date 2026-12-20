# arq-browser

> [!CAUTION]
> **This is alpha software.** It is tested on synthetic backup sets and has had little use on real, long-lived ones.
>
> - **It is read-only.** It never modifies, deletes, repacks or writes to a backup set, Arq's local cache or Arq's `backupset.db` (not even SQLite's `-wal`/`-shm` files; see [How it stays read-only](#how-it-stays-read-only)). The only files it writes are its own audit results, in a separate cache directory that it refuses to place inside Arq's directory or any backup set, and temporary private copies of `backupset.db`.
> - It can decrypt your backups. Anyone who can reach its port can browse and download your files while a set is unlocked. **Never expose it on a network** (see [Security](#security)).
> - This is an independent project. It is **not affiliated with or endorsed by Haystack Software**, the makers of Arq. It works from the published Arq 7 data format and from the undocumented local index Arq keeps, and an Arq update could change either.
>
> You use it entirely at your own risk (see the [MIT license](LICENSE): no warranty).

`arq-browser` is a local web UI for looking inside [Arq 7](https://www.arqbackup.com/) backup sets and finding out what makes them big. It browses every snapshot, previews and downloads files, and runs bloat audits over Arq's local index.

## Features

- **Discovery.** Finds the sets Arq caches on this Mac (`/Library/Application Support/ArqAgent/cache.noindex/backups`), with their local cache footprint, recent backup-log errors (the ones that cause skipped retention and full rescans) and retention status. You can also open any `backupset.db` or copy of a set by path.
- **Browsing while locked.** Snapshot lists, directory listings and stored sizes come from Arq's local `backupset.db` index, so they work before you enter a password.
- **Unlocking.** With the set's encryption password, it decodes trees (exact sizes, times and deleted flags), `backupfolder.json`, `backupplan.json` (credentials redacted) and `.backuprecord` files.
- **Browsing large sets.** Snapshot lists and directory listings are paged (directories in name order, largest first within a page), and chunk lists are capped, so huge sets don't exhaust memory.
- **Preview and download.** Text or hex preview of any file in any snapshot, and download of its full content. Every blob is decrypted, decompressed and checked against its blob identifier. An empty file downloads as an empty file; a missing file is a 404; and when a file's content cannot be established (for example its tree pack is not cached locally and the index lists no data for it) you get an explicit error (422) rather than an empty download.
- **Bloat audits.**
  - *Unpacked blobs:* standalone objects split into live (in the latest snapshot) and historical-only ("ghost") bytes, by directory and file, plus multi-version churn, orphans and extended-attribute bloat.
  - *`backupset.db` anatomy:* bytes per SQLite table and index (`dbstat`), showing what makes the local index large.
  - *Tree churn and retention:* which directories create the most tree revisions, and a what-if simulator for pruning a folder's older snapshots. It counts objects that would no longer be referenced *by that folder*. When the set has other backup folders, they may still reference some of those objects, so the figures are then upper bounds, and the UI says so.

  Audits run in the background with progress, and their results are cached. "Re-run Fresh" recomputes, ignoring the cache. `arq-browser audit` runs them from the command line.
- **Optional remote inspection (off by default).** If you configure an SSH host and the directory holding your sets, it can list the sets there and fetch blobs that are not in the local cache. It only runs short read-only Python scripts on that host.

## Security

- **Passwords and keys stay in memory.** The password is sent once, to unlock the keyset. Only the decrypted keyset is kept, in the server process's memory, until you lock the set or stop the server. Neither is written to disk or logged.
- **It binds to `127.0.0.1` by default.** There is no authentication and there are no user accounts. Do not use `--host 0.0.0.0`, port forwarding or a reverse proxy to make it reachable from other machines: anyone who reaches it can download your unlocked files. Binding to a non-loopback address requires `--allowed-host NAME` for every Host name clients will use, and prints a warning.
- **Web hardening.**
  - Requests whose `Host` header is not `127.0.0.1`, `localhost` or `[::1]` (any port) are refused, which blocks DNS-rebinding attacks from web pages. Extra names are accepted only with `--allowed-host` on a non-loopback bind.
  - Every API call must carry a random per-process session token. The server never serves it: `arq-browser serve` prints a one-time URL carrying it in the fragment (`http://127.0.0.1:8742/#token=…`). The page moves it into the tab's `sessionStorage` and removes it from the address bar. Opening the page without it only shows a message pointing to that URL.
  - Calls that change state or reach out (unlock, lock, opening a custom path, starting an audit, requesting a download, refreshing the remote inspection over SSH) must be JSON `POST`s whose `Origin` is absent or this server's own. Reading the last remote inspection never runs SSH.
  - No CORS headers are sent. Responses carry `X-Content-Type-Options: nosniff` and refuse framing, and the page has a restrictive Content Security Policy. Downloads use `Content-Disposition: attachment`, through single-use URLs that expire after 60 seconds.
  - Custom paths must be absolute, must look like an Arq set (an SQLite `backupset.db`, or a plan folder whose `backupconfig.json` parses), and may not contain symlinks that lead out of the chosen directory.
- **What the token does not do.** It only stops other websites from using the API. Any local user or process, and anyone who can reach the port, can connect, and whoever obtains the startup URL (from your terminal, scrollback or shell logs) can use the full API, including downloading files from unlocked sets. Keep the URL private, lock your sets and stop the server when you are done.
- Audit results contain paths and sizes from your backups. They are stored, readable only by you (directory `0700`, files `0600`), in the audit cache directory: `$XDG_CACHE_HOME/arq-browser`, or `~/.cache/arq-browser` when `XDG_CACHE_HOME` is not set, unless you configure another. The UI sidebar and `arq-browser audit` show the effective location. Delete it if that matters to you.

### How it stays read-only

- SQLite can create or modify a database's `-wal` and `-shm` files even through a read-only connection, so Arq's `backupset.db` is never opened by SQLite in place. Its file and its `-wal` (if any) are copied, as an APFS clone where possible, into a private temporary directory. The WAL is folded into the copy there, and the copy is opened with `mode=ro&immutable=1` and `PRAGMA query_only`. A copy is retried if Arq changes the database while it is being taken; it is reused until the database changes, and deleted when replaced or when the server exits. Arq's `-shm` file is never opened.
- The audit cache directory is checked against Arq's agent directory, the Arq 6 application directory and every known set, including custom sets when you register them. If it overlaps one, audits are refused with an error instead of writing anything.
- Backup objects are read through [arq-purge](https://github.com/theontho/arq-purge)'s reader. It opens each file read-only without following symlinks, and authenticates every encrypted object (HMAC-SHA256) before decrypting it.
- Remote commands only open files for reading. Nothing else is run over SSH.

## Install and run

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). It runs on macOS and Linux. Discovery of Arq's local cache only applies on macOS, but you can open any copy of a set by path anywhere.

```sh
git clone https://github.com/theontho/arq-browser
cd arq-browser
uv sync
uv run arq-browser serve            # then open the http://127.0.0.1:8742/#token=… URL it prints
```

Reading Arq's agent directory may need Full Disk Access for your terminal (System Settings → Privacy & Security).

Other commands:

```sh
uv run arq-browser serve --port 9000
uv run arq-browser audit --all              # all audits for every cached set
uv run arq-browser audit --set "My Mac" --unpacked --refresh
uv run arq-browser --config ~/arq-browser.toml serve
uv run arq-browser serve --host 192.168.1.10 --allowed-host 192.168.1.10   # not recommended
```

**Open custom path** in the sidebar accepts an absolute path to a `backupset.db` file, a directory containing `backupset.db` and `files/<plan UUID>/`, or a set directory containing `backupconfig.json`.

## Configuration

Nothing is required. Without configuration it reads the standard ArqAgent directory and never uses SSH.

Settings come from a TOML file: `$ARQ_BROWSER_CONFIG`, or `arq-browser.local.toml` in the current directory. Files named `*.local.*` are gitignored. Environment variables override the file.

```toml
[arq]
agent_dir = "/Library/Application Support/ArqAgent"   # default
cache_dir = "~/.cache/arq-browser"   # default: $XDG_CACHE_HOME/arq-browser, else this; audit results only
arq6_app_dir = "~/Library/Application Support/Arq 6"   # default; only its size is shown

[remote]
# Optional, read-only SSH inspection. Both keys are needed to enable it.
ssh_host = "user@nas.example.com"
root = "/volume1/arq"            # the directory that holds your backup set folders
# A cached set uses this remote when its storage location (from Arq's backup logs)
# contains every string here. Default: [root].
match = ["nas.example.com", "/volume1/arq"]

[lasts_overrides]
# Which ArqAgent lasts/*.json file (by stem) describes a set, by set ID
# ("<storage location id>/<plan UUID>") or by storage location ID. Only needed when
# the plan UUID does not appear in the right file.
"14" = "13"
```

Relative paths in the file are relative to the file's directory.

| Variable | Meaning |
| --- | --- |
| `ARQ_BROWSER_CONFIG` | Path to the TOML file |
| `ARQ_BROWSER_AGENT_DIR` | ArqAgent directory |
| `ARQ_BROWSER_CACHE_DIR` | Audit cache directory |
| `ARQ_BROWSER_SSH_HOST` | SSH destination for remote inspection |
| `ARQ_BROWSER_SSH_ROOT` | Remote directory holding the backup sets |
| `XDG_CACHE_HOME` | Base of the default audit cache directory (`$XDG_CACHE_HOME/arq-browser`) |

SSH runs with `BatchMode=yes`, so it needs key-based authentication (for example an agent or a `~/.ssh/config` entry) and never prompts. The remote host needs `python3`.

## How it relates to arq-purge

[arq-purge](https://github.com/theontho/arq-purge) retroactively removes excluded paths from all snapshots of an Arq 7 set by writing a new, verified copy. It contains a strict, hardened Arq 7 reader: keyset and object authentication, tree and record decoding, and blob identifier checks. arq-browser uses that reader as a library and does not parse the format itself. Use arq-browser to find what is bloating a set, and arq-purge if you decide to remove it from history.

## Limitations

- Arq's `backupset.db` schema is not documented. The queries were written against databases from recent Arq 7 versions, and the tests use a synthetic database with only the tables and columns arq-browser reads.
- Only Arq 7 sets are supported. Arq 5/6 caches are shown with their size only.
- Decoding trees needs the tree packs that Arq caches locally. Without them, browsing falls back to the index only.

## Development

```sh
uv sync
uv run mypy --strict arq_browser tests
uv run ruff check arq_browser tests
uv run ruff format --check arq_browser tests
uv run pytest
```

The tests build encrypted and unencrypted sets with `arq_purge.synthetic`, index them into a synthetic `backupset.db`, and run the server, audits, discovery and configuration against them. They never touch real backups, the real ArqAgent directory or the network.

### Developing against a local arq-purge

`pyproject.toml` takes arq-purge from GitHub at a pinned commit. To work against a sibling checkout instead, point the source at it temporarily, and don't commit the change:

```toml
[tool.uv.sources]
arq-purge = { path = "../arq-purge", editable = true }
```

Then run `uv sync`.

## License

[MIT](LICENSE)
