"""SQLite state for the hub. One connection guarded by a lock; WAL for the admin CLI."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    stable_id   TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    owner       TEXT NOT NULL,
    tags        TEXT NOT NULL,
    os          TEXT NOT NULL,
    token_hash  TEXT NOT NULL,
    enrolled_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollments (
    enroll_id   TEXT PRIMARY KEY,
    stable_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    owner       TEXT NOT NULL,
    tags        TEXT NOT NULL,
    os          TEXT NOT NULL,
    status      TEXT NOT NULL,      -- pending|approved|rejected|expired|collected|failed
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    decided_at  INTEGER,
    msg_id      INTEGER,
    token_once  TEXT
);
CREATE INDEX IF NOT EXISTS idx_enroll_stable ON enrollments(stable_id, status);
CREATE TABLE IF NOT EXISTS requests (
    id          TEXT PRIMARY KEY,
    stable_id   TEXT NOT NULL,
    host        TEXT NOT NULL,
    user        TEXT NOT NULL,
    cwd         TEXT NOT NULL,
    argv        TEXT NOT NULL,      -- JSON list
    real_path   TEXT NOT NULL,
    reason      TEXT NOT NULL,
    warnings    TEXT NOT NULL,      -- JSON list
    stdin       TEXT NOT NULL,      -- tty|none|piped
    status      TEXT NOT NULL,      -- pending|approved|rejected|cancelled|expired|running|done|abandoned|failed
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    decided_at  INTEGER,
    decided_by  TEXT,
    started_at  INTEGER,
    finished_at INTEGER,
    exit_code   INTEGER,
    msg_id      INTEGER
);
CREATE INDEX IF NOT EXISTS idx_req_host_status ON requests(stable_id, status);
CREATE INDEX IF NOT EXISTS idx_req_status ON requests(status);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

START_GRACE = 60  # seconds an approval stays startable after expiry
ABANDON_AFTER = 24 * 3600


class Store:
    def __init__(self, path: Path | str, now=time.time):
        self._now = now
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=5.0)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA)
        # 0.2.1: the client version each host last reported (informational only).
        with self._txn():  # serialized: the hub and an admin command may open it at once
            cols = {r[1] for r in self._db.execute("PRAGMA table_info(hosts)")}
            if "client_version" not in cols:
                self._db.execute("ALTER TABLE hosts ADD COLUMN client_version TEXT")
            if "client_seen_at" not in cols:
                self._db.execute("ALTER TABLE hosts ADD COLUMN client_seen_at INTEGER")

    def now(self) -> int:
        return int(self._now())

    def _one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def _all(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _exec(self, sql: str, args: tuple = ()) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # kv ----------------------------------------------------------------------

    def kv_get(self, key: str) -> str | None:
        row = self._one("SELECT v FROM kv WHERE k=?", (key,))
        return row["v"] if row else None

    def kv_set(self, key: str, value: str) -> None:
        self._exec("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))

    # hosts -------------------------------------------------------------------

    def host(self, stable_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM hosts WHERE stable_id=?", (stable_id,))

    def hosts(self) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM hosts ORDER BY name")

    def record_client(self, stable_id: str, version: str, every: int = 300) -> None:
        """Note the client version a host reported; at most one write per `every` seconds unless it changed."""
        now = self.now()
        self._exec(
            "UPDATE hosts SET client_version=?, client_seen_at=? WHERE stable_id=? AND "
            "(client_version IS NOT ? OR client_seen_at IS NULL OR client_seen_at <= ?)",
            (version, now, stable_id, version, now - every),
        )

    def revoke(self, name_or_id: str) -> tuple[bool, list[str]]:
        """Delete exactly one matching host and any uncollected token. Returns (deleted, matching names)."""
        with self._txn():
            rows = self._db.execute(
                "SELECT stable_id, name FROM hosts WHERE stable_id=? OR name=? OR substr(name, 1, ?)=?",
                (name_or_id, name_or_id, len(name_or_id) + 1, name_or_id + "."),
            ).fetchall()
            names = [r["name"] for r in rows]
            if len(rows) != 1:
                return False, names
            self._db.execute("DELETE FROM hosts WHERE stable_id=?", (rows[0]["stable_id"],))
            self._db.execute(
                "UPDATE enrollments SET status='expired', token_once=NULL WHERE stable_id=? AND status='approved'",
                (rows[0]["stable_id"],),
            )
            return True, names

    # enrollments ---------------------------------------------------------------

    def enrollment(self, enroll_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM enrollments WHERE enroll_id=?", (enroll_id,))

    @contextlib.contextmanager
    def _txn(self):
        """BEGIN IMMEDIATE under the lock; COMMIT on success, ROLLBACK on error. Never leaks the lock."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def create_enrollment(self, enroll_id: str, peer, ttl: int, cooldown: int) -> str:
        """Atomically check the per-node limits and insert. Returns created|enrolled|pending|cooldown|duplicate."""
        now = self.now()
        with self._txn() as db:
            if db.execute("SELECT 1 FROM hosts WHERE stable_id=?", (peer.stable_id,)).fetchone():
                return "enrolled"
            if db.execute(
                "SELECT 1 FROM enrollments WHERE stable_id=? AND status IN ('pending','approved') AND expires_at>?",
                (peer.stable_id, now),
            ).fetchone():
                return "pending"
            if db.execute(
                "SELECT 1 FROM enrollments WHERE stable_id=? AND status='rejected' AND decided_at>?",
                (peer.stable_id, now - cooldown),
            ).fetchone():
                return "cooldown"
            try:
                db.execute(
                    "INSERT INTO enrollments(enroll_id, stable_id, name, owner, tags, os, status, created_at, expires_at)"
                    " VALUES(?,?,?,?,?,?, 'pending', ?, ?)",
                    (enroll_id, peer.stable_id, peer.name, peer.owner, json.dumps(list(peer.tags)), peer.os, now, now + ttl),
                )
            except sqlite3.IntegrityError:
                return "duplicate"
        return "created"

    def set_enrollment_msg(self, enroll_id: str, msg_id: int | None, failed: bool = False) -> None:
        if failed:
            self._exec("UPDATE enrollments SET status='failed' WHERE enroll_id=?", (enroll_id,))
        else:
            self._exec("UPDATE enrollments SET msg_id=? WHERE enroll_id=?", (msg_id, enroll_id))

    def decide_enrollment(self, enroll_id: str, approve: bool, token: str | None, token_hash: str | None) -> str:
        """Compare-and-set a pending enrollment. Returns the resulting status or the blocking one."""
        now = self.now()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT * FROM enrollments WHERE enroll_id=?", (enroll_id,)).fetchone()
                if row is None:
                    self._db.execute("ROLLBACK")
                    return "missing"
                if row["status"] != "pending":
                    self._db.execute("ROLLBACK")
                    return row["status"]
                if row["expires_at"] <= now:
                    self._db.execute("UPDATE enrollments SET status='expired' WHERE enroll_id=?", (enroll_id,))
                    self._db.execute("COMMIT")
                    return "expired"
                if not approve:
                    self._db.execute(
                        "UPDATE enrollments SET status='rejected', decided_at=? WHERE enroll_id=?", (now, enroll_id)
                    )
                    self._db.execute("COMMIT")
                    return "rejected"
                if self._db.execute("SELECT 1 FROM hosts WHERE stable_id=?", (row["stable_id"],)).fetchone():
                    self._db.execute("UPDATE enrollments SET status='failed' WHERE enroll_id=?", (enroll_id,))
                    self._db.execute("COMMIT")
                    return "failed"
                self._db.execute(
                    "INSERT INTO hosts(stable_id, name, owner, tags, os, token_hash, enrolled_at) VALUES(?,?,?,?,?,?,?)",
                    (row["stable_id"], row["name"], row["owner"], row["tags"], row["os"], token_hash, now),
                )
                self._db.execute(
                    "UPDATE enrollments SET status='approved', decided_at=?, token_once=? WHERE enroll_id=?",
                    (now, token, enroll_id),
                )
                self._db.execute("COMMIT")
                return "approved"
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def collect_enrollment_token(self, enroll_id: str) -> str | None:
        """Return the one-time token and clear it in the same transaction."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT token_once FROM enrollments WHERE enroll_id=? AND status='approved'", (enroll_id,)
                ).fetchone()
                token = row["token_once"] if row else None
                if token:
                    self._db.execute(
                        "UPDATE enrollments SET token_once=NULL, status='collected' WHERE enroll_id=?", (enroll_id,)
                    )
                self._db.execute("COMMIT")
                return token
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    # requests ------------------------------------------------------------------

    def request(self, request_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM requests WHERE id=?", (request_id,))

    def create_request(self, r: dict[str, Any], max_open: int) -> str:
        """Atomically enforce the per-host open limit and insert. Returns created|limit|duplicate."""
        with self._txn() as db:
            n = db.execute(
                "SELECT COUNT(*) AS n FROM requests WHERE stable_id=? AND ("
                " (status='pending' AND expires_at>?) OR"
                " (status='approved' AND MAX(expires_at, decided_at + ?)>=?))",
                (r["stable_id"], r["created_at"], START_GRACE, r["created_at"]),
            ).fetchone()["n"]
            if n >= max_open:
                return "limit"
            try:
                db.execute(
                    "INSERT INTO requests(id, stable_id, host, user, cwd, argv, real_path, reason, warnings, stdin,"
                    " status, created_at, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?, 'pending', ?, ?)",
                    (
                        r["id"], r["stable_id"], r["host"], r["user"], r["cwd"], json.dumps(r["argv"]), r["real_path"],
                        r["reason"], json.dumps(r["warnings"]), r["stdin"], r["created_at"],
                        r["expires_at"],
                    ),
                )
            except sqlite3.IntegrityError:
                return "duplicate"
        return "created"

    def set_request_msg(self, request_id: str, msg_id: int) -> None:
        self._exec("UPDATE requests SET msg_id=? WHERE id=?", (msg_id, request_id))

    def transition(self, request_id: str, frm: tuple[str, ...], to: str, **fields: Any) -> bool:
        """Compare-and-set on status. Extra column values go in `fields`."""
        cols = ", ".join(f"{k}=?" for k in fields)
        sql = f"UPDATE requests SET status=?{', ' + cols if cols else ''} WHERE id=? AND status IN ({','.join('?' * len(frm))})"
        return self._exec(sql, (to, *fields.values(), request_id, *frm)) == 1

    def pending_requests(self) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM requests WHERE status IN ('pending','approved','running') ORDER BY created_at")

    # sweeping ------------------------------------------------------------------

    def sweep(self) -> tuple[list[str], list[str]]:
        """Expire stale state. Returns (changed request ids, changed enrollment ids)."""
        now = self.now()
        changed_req: list[str] = []
        changed_enr: list[str] = []
        with self._lock:
            for row in self._db.execute(
                "SELECT id FROM requests WHERE status='pending' AND expires_at<=?", (now,)
            ).fetchall():
                if self.transition(row["id"], ("pending",), "expired"):
                    changed_req.append(row["id"])
            for row in self._db.execute(
                "SELECT id FROM requests WHERE status='approved' AND MAX(expires_at, decided_at + ?)<?",
                (START_GRACE, now),
            ).fetchall():
                if self.transition(row["id"], ("approved",), "expired"):
                    changed_req.append(row["id"])
            for row in self._db.execute(
                "SELECT id FROM requests WHERE status='running' AND started_at<?", (now - ABANDON_AFTER,)
            ).fetchall():
                if self.transition(row["id"], ("running",), "abandoned"):
                    changed_req.append(row["id"])
            for row in self._db.execute(
                "SELECT enroll_id FROM enrollments WHERE status='pending' AND expires_at<=?", (now,)
            ).fetchall():
                self._db.execute("UPDATE enrollments SET status='expired' WHERE enroll_id=?", (row["enroll_id"],))
                changed_enr.append(row["enroll_id"])
            # Approved but never collected: nobody holds the token, so undo the host too.
            for row in self._db.execute(
                "SELECT enroll_id, stable_id, decided_at FROM enrollments WHERE status='approved' AND decided_at<?",
                (now - 600,),
            ).fetchall():
                with self._txn() as db:
                    if db.execute(
                        "UPDATE enrollments SET status='expired', token_once=NULL WHERE enroll_id=? AND status='approved'",
                        (row["enroll_id"],),
                    ).rowcount:
                        # Only the host row created by this enrollment (same decision time).
                        db.execute(
                            "DELETE FROM hosts WHERE stable_id=? AND enrolled_at=?", (row["stable_id"], row["decided_at"])
                        )
                        changed_enr.append(row["enroll_id"])
        return changed_req, changed_enr

    def prune(self, days: int) -> int:
        cutoff = self.now() - days * 86400
        return self._exec(
            "DELETE FROM requests WHERE created_at<? AND status NOT IN ('pending','approved','running')", (cutoff,)
        ) + self._exec(
            "DELETE FROM enrollments WHERE created_at<? AND status NOT IN ('pending','approved')", (cutoff,)
        )
