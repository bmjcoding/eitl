"""Operator-only, consistent two-database encrypted backup and isolated restore.

The OS lock excludes the web/worker processes. SQLite backup handles WAL; the
logout replay sibling is mandatory. Approval keys are retained separately.
"""

import base64
import fcntl
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import contextmanager, closing
from pathlib import Path

from eitl.service_client import bounded_file, json_bytes
from .config import file_path

SCHEMA = b"run.blacksand.eitl.backup/1\n"
MAX_DATABASE = 128 * 1024 * 1024


@contextmanager
def exclusive(directory):
    fd = os.open(directory / ".eitl.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _key(path):
    raw = bounded_file(file_path(Path(path).parent, Path(path).name, private=True), 32)
    if len(raw) != 32:
        raise ValueError("backup key must be thirty-two raw bytes")
    return raw


def backup(register, destination, key_file):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    register, destination = Path(register), Path(destination)
    with exclusive(register.parent), tempfile.TemporaryDirectory(prefix="eitl-backup-") as tmp:
        databases = {}
        for name, source in [("register", register), ("logout", Path(str(register) + ".web-logout.sqlite3"))]:
            if not source.is_file() or source.is_symlink():
                raise ValueError("both platform databases required")
            out = Path(tmp) / name
            with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src:
                with closing(sqlite3.connect(out)) as dst:
                    src.backup(dst)
                    if dst.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                        raise ValueError("invalid database")
            data = bounded_file(out, MAX_DATABASE)
            databases[name] = {
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": base64.b64encode(data).decode(),
            }
        payload = json_bytes({"schema": SCHEMA.decode().strip(), "databases": databases})
        nonce = os.urandom(12)
        encrypted = SCHEMA + nonce + AESGCM(_key(key_file)).encrypt(nonce, payload, SCHEMA)
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(encrypted)
            f.flush()
            os.fsync(f.fileno())


def restore(backup_file, directory, key_file):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    directory = Path(directory)
    if directory.exists():
        raise ValueError("restore requires a new isolated directory")
    # The envelope is bounded independently from the normal 1 MiB RPC parser.
    data = bounded_file(backup_file, MAX_DATABASE * 3)
    if not data.startswith(SCHEMA):
        raise ValueError("unsupported backup")
    nonce, cipher = data[len(SCHEMA) : len(SCHEMA) + 12], data[len(SCHEMA) + 12 :]
    document = json.loads(AESGCM(_key(key_file)).decrypt(nonce, cipher, SCHEMA))
    if (
        set(document) != {"schema", "databases"}
        or document["schema"] != SCHEMA.decode().strip()
        or set(document["databases"]) != {"register", "logout"}
    ):
        raise ValueError("invalid backup")
    directory.mkdir(mode=0o700)
    try:
        for name, filename in [
            ("register", "register.sqlite3"),
            ("logout", "register.sqlite3.web-logout.sqlite3"),
        ]:
            entry = document["databases"][name]
            if set(entry) != {"sha256", "bytes"}:
                raise ValueError("invalid database envelope")
            raw = base64.b64decode(entry["bytes"], validate=True)
            if len(raw) > MAX_DATABASE or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
                raise ValueError("backup integrity failure")
            path = directory / filename
            with path.open("xb") as f:
                os.chmod(path, 0o600)
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
                if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise ValueError("invalid restored database")
    except BaseException:
        for p in directory.iterdir():
            p.unlink()
        directory.rmdir()
        raise


def main():
    import argparse

    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    b = commands.add_parser("backup")
    b.add_argument("--register", required=True)
    b.add_argument("--destination", required=True)
    r = commands.add_parser("restore")
    r.add_argument("--backup", required=True)
    r.add_argument("--directory", required=True)
    for p in (b, r):
        p.add_argument("--key-file", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "backup":
        backup(args.register, args.destination, args.key_file)
    else:
        restore(args.backup, args.directory, args.key_file)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("backup operation refused") from None
