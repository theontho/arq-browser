"""Read-only access to Arq 7 objects through arq-purge's hardened reader.

All decryption, decompression, wire decoding and blob-identifier checks are done by
`arq_purge`. This module only locates files: a local Arq cache or copy of a set, or
optionally the configured remote over SSH. Keysets live in memory only.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from types import TracebackType

from arq_purge.blobs import ObjectReader
from arq_purge.crypto import Arq7KeySet, decrypt_arqo, is_arqo_encrypted
from arq_purge.errors import ArqCryptoError, ArqFormatError
from arq_purge.format import (
    decode_backup_config,
    decode_metadata_json,
    decode_record_object,
    decode_tree,
    lz4_decompress_arq,
)
from arq_purge.model import BackupConfig, BlobLoc, JsonObject, JsonValue, Tree
from arq_purge.storage import BLOB_NAMESPACES, open_regular_file, validate_storage_rel_path

from .remote import read_remote_object

MAX_OBJECT_BYTES = 1_000_000_000


def real_root(path: str) -> Path:
    """Resolve a configured root once; reads below it then refuse symlinks (arq-purge)."""
    return Path(os.path.realpath(path))


def read_file(path: Path) -> bytes:
    # The local Arq cache lives inside ArqAgent's managed directory. arq-purge refuses that
    # location for rewrite sources; reading it here is safe because nothing is ever written.
    with open_regular_file(real_root(str(path)), allow_managed_source=True) as stream:
        return stream.read()


def unlock_keyset(keyset_path: str, password: str) -> Arq7KeySet:
    """Raises ArqInvalidPasswordError on a wrong password."""
    return Arq7KeySet.from_encrypted_bytes(read_file(Path(keyset_path)), password)


def read_backup_config(plan_files_dir: str) -> BackupConfig:
    return decode_backup_config(read_file(Path(plan_files_dir) / "backupconfig.json"))


def decode_metadata_file(path: Path, keyset: Arq7KeySet | None) -> JsonValue:
    """backupfolder.json, backupplan.json: ARQO-authenticated when the set is encrypted."""
    return decode_metadata_json(read_file(path), keyset)


def decode_record_file(
    files_root: str, relative_path: str, plan_uuid: str, keyset: Arq7KeySet | None
) -> JsonObject:
    parts = validate_storage_rel_path(
        relative_path, plan_uuid, namespaces=frozenset({"backupfolders"})
    )
    if len(parts) != 6 or parts[3] != "backuprecords" or not parts[5].endswith(".backuprecord"):
        raise ArqFormatError("Not a backup record path")
    path = real_root(files_root).joinpath(*parts)
    if not path.is_file():
        raise FileNotFoundError(relative_path)
    return decode_record_object(read_file(path), keyset)


def unwrap(raw: bytes, keyset: Arq7KeySet | None) -> bytes:
    """Encrypted sets require authenticated ARQO objects; unencrypted sets must not have any."""
    if keyset is not None:
        return decrypt_arqo(raw, keyset)
    if is_arqo_encrypted(raw):
        raise ArqCryptoError("Encrypted object requires an unlocked keyset")
    return raw


def read_tree_from_pack(
    files_root: str,
    pack_relative_path: str,
    plan_uuid: str,
    offset: int,
    length: int,
    keyset: Arq7KeySet | None,
) -> Tree:
    """Trees are always LZ4-compressed in Arq 7 tree packs."""
    parts = validate_storage_rel_path(
        pack_relative_path, plan_uuid, namespaces=frozenset({"treepacks"})
    )
    if not (0 <= offset <= MAX_OBJECT_BYTES and 0 < length <= MAX_OBJECT_BYTES):
        raise ArqFormatError("Invalid tree bounds")
    path = real_root(files_root).joinpath(*parts)
    with open_regular_file(path, allow_managed_source=True) as stream:
        if offset + length > os.fstat(stream.fileno()).st_size:
            raise ArqFormatError("Tree outside pack bounds")
        raw = os.pread(stream.fileno(), length, offset)
    if len(raw) != length:
        raise ArqFormatError("Truncated tree")
    return decode_tree(lz4_decompress_arq(unwrap(raw, keyset)))


class BlobSource:
    """Plaintext of data blobs, verified against their blob identifiers by arq-purge.

    Reads the local copy when present, else the configured remote over SSH.
    """

    def __init__(
        self,
        plan_files_dir: str,
        plan_uuid: str,
        keyset: Arq7KeySet | None,
        *,
        ssh_host: str | None = None,
        ssh_root: str | None = None,
    ) -> None:
        # The set root holds <plan UUID>/backupconfig.json and the object namespaces.
        self._root = real_root(plan_files_dir).parent
        self._reader = ObjectReader(
            self._root,
            plan_uuid,
            read_backup_config(plan_files_dir),
            keyset,
            allow_managed_source=True,
        )
        self._ssh_host = ssh_host
        self._ssh_root = ssh_root

    def _local_exists(self, loc: BlobLoc) -> bool:
        if loc.relative_path is None:
            return False
        return (self._root / loc.relative_path.lstrip("/")).is_file()

    def plaintext(self, loc: BlobLoc) -> bytes:
        path = loc.relative_path or ""
        validate_storage_rel_path(path, self._reader.plan, namespaces=BLOB_NAMESPACES)
        if self._local_exists(loc):
            return self._reader.plaintext(loc)
        if not (self._ssh_host and self._ssh_root):
            raise ArqFormatError(
                "Blob is not in the local copy of this set and no remote is configured"
            )
        self._reader.claim(loc)
        raw = read_remote_object(
            self._ssh_host,
            self._ssh_root,
            path,
            loc.offset if loc.is_packed else 0,
            loc.length if loc.is_packed else None,
        )
        return self._reader.decode(loc, raw)

    def iter_plaintext(self, locs: tuple[BlobLoc, ...]) -> Iterator[bytes]:
        for loc in locs:
            yield self.plaintext(loc)

    def close(self) -> None:
        self._reader.close()

    def __enter__(self) -> BlobSource:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
