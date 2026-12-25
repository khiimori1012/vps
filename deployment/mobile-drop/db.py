import contextlib
import fcntl
import os
from pathlib import Path
import shutil
import sqlite3
import time

MB = 1024 ** 2
ROOT = Path(os.environ.get("MOBILE_DROP_DATA", "/var/lib/mobile-drop"))
LIMIT = int(os.environ.get("MOBILE_DROP_QUOTA_BYTES", 1536 * MB))
RESERVE = 2048 * MB
LIVE = "status IN ('ready','archived') AND expires>?"


class Error(Exception):
    def __init__(self, status):
        self.status = status


def now():
    return int(time.time())


@contextlib.contextmanager
def connect(root):
    db = sqlite3.connect(root / "drops.db", timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            yield db
    finally:
        db.close()


@contextlib.contextmanager
def lock(root):
    # Serialize short filesystem/index transitions only, never a network read.
    with (root / ".lock").open("a") as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with connect(root) as db:
            yield db


def init(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o700)
    (root / "media").mkdir(mode=0o700, exist_ok=True)
    with lock(root) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS drops (
                id TEXT PRIMARY KEY, share_token_hash TEXT UNIQUE NOT NULL,
                title TEXT, body TEXT, platform TEXT, slug TEXT, kind TEXT,
                created INTEGER, expires INTEGER, status TEXT, removed INTEGER
            );
            CREATE TABLE IF NOT EXISTS media (
                id TEXT PRIMARY KEY, owner TEXT REFERENCES drops(id) ON DELETE CASCADE,
                role TEXT, seq INTEGER, mime TEXT, size INTEGER, sha256 TEXT,
                UNIQUE(owner, role, seq)
            );
            CREATE TABLE IF NOT EXISTS pending (
                id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES drops(id),
                role TEXT NOT NULL, seq INTEGER NOT NULL, size INTEGER NOT NULL,
                UNIQUE(owner, role, seq)
            );
            CREATE TABLE IF NOT EXISTS failures (ip TEXT, at INTEGER);
            CREATE INDEX IF NOT EXISTS failures_ip ON failures(ip);
        """)


def reserved(db):
    return db.execute("SELECT coalesce(sum(size),0) FROM pending").fetchone()[0]


def busy(db, key):
    return db.execute("SELECT 1 FROM pending WHERE owner=?", (key,)).fetchone() is not None


def used(db):
    return reserved(db) + db.execute("SELECT coalesce(sum(size),0) FROM media").fetchone()[0]


def space(root, db, additional=0):
    if used(db) + max(1, additional) > LIMIT or shutil.disk_usage(root).free < RESERVE + reserved(db) + additional:
        raise Error(507)


def draft(db, key):
    row = db.execute("SELECT * FROM drops WHERE id=? AND status='draft' AND expires>? AND created>?",
                     (key, now(), now() - 1800)).fetchone()
    if not row:
        raise Error(404)
    return row


def files(db, key):
    return [dict(row) for row in db.execute(
        "SELECT id, role, seq, mime, size FROM media WHERE owner=? ORDER BY role DESC,seq", (key,))]


def remove(root, db, key, status="deleted"):
    if busy(db, key):
        raise Error(409)
    # Make the link inaccessible before touching files; recovery retries any remnants.
    db.execute("UPDATE drops SET status=?,removed=? WHERE id=?", (status, now(), key))
    db.commit()
    purge(root, db, key)


def purge(root, db, key):
    folder = root / "media" / key
    if folder.exists():
        shutil.rmtree(folder)
    db.execute("DELETE FROM media WHERE owner=?", (key,))
