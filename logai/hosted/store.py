"""SQLite storage for the hosted version: users, sessions, sources, errors, 5-minute stats, alerts.

Secrets (AI keys, platform tokens, Telegram bot tokens, ingest tokens) are stored encrypted with
crypto.seal; ingest tokens are also stored as a SHA-256 hash so a request can be matched to its
source without decrypting anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, pw TEXT NOT NULL,
    created_ts INTEGER NOT NULL, ai_provider TEXT, ai_model TEXT, ai_key BLOB,
    tg_token BLOB, tg_chat TEXT, ai_day TEXT, ai_calls INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL, created_ts INTEGER NOT NULL, expires_ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL, name TEXT NOT NULL, conf TEXT NOT NULL DEFAULT '{}', secret BLOB,
    ingest_hash TEXT UNIQUE, state TEXT NOT NULL DEFAULT '{}', created_ts INTEGER NOT NULL,
    last_ok_ts INTEGER, last_error TEXT, fails INTEGER NOT NULL DEFAULT 0, next_ts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sources_user ON sources(user_id);
CREATE TABLE IF NOT EXISTS errors (
    id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    fp TEXT NOT NULL, first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, count INTEGER NOT NULL,
    message TEXT NOT NULL, location TEXT, traceback TEXT, explained TEXT, UNIQUE(source_id, fp)
);
CREATE INDEX IF NOT EXISTS errors_last ON errors(source_id, last_ts);
CREATE TABLE IF NOT EXISTS stats (
    source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE, bucket INTEGER NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0, s4xx INTEGER NOT NULL DEFAULT 0, s5xx INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(source_id, bucket)
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source_id INTEGER REFERENCES sources(id) ON DELETE CASCADE, ts INTEGER NOT NULL, kind TEXT NOT NULL,
    message TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alerts_user ON alerts(user_id, ts);
"""

BUCKET = 300


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    """One SQLite connection per thread; WAL so the worker and the web app can share the file."""

    def __init__(self, path: str):
        self.path = path
        self._local = threading.local()
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.conn.executescript(SCHEMA)

    @property
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=30000")
            self._local.conn = c
        return c

    def tx(self):
        store = self

        class _Tx:
            def __enter__(self):
                store.conn.execute("BEGIN IMMEDIATE")
                return store.conn

            def __exit__(self, et, ev, tb):
                store.conn.execute("ROLLBACK" if et else "COMMIT")
                return False
        return _Tx()

    def one(self, sql: str, *args) -> dict | None:
        r = self.conn.execute(sql, args).fetchone()
        return dict(r) if r else None

    def all(self, sql: str, *args) -> list[dict]:
        return [dict(r) for r in self.conn.execute(sql, args)]

    def run(self, sql: str, *args) -> int:
        return self.conn.execute(sql, args).lastrowid

    # ---------------------------------------------------------------- sources

    def sources(self, user_id: int) -> list[dict]:
        return self.all("SELECT * FROM sources WHERE user_id=? ORDER BY name", user_id)

    def source(self, user_id: int, sid: int) -> dict | None:
        return self.one("SELECT * FROM sources WHERE id=? AND user_id=?", sid, user_id)

    def source_by_ingest(self, token: str) -> dict | None:
        return self.one("SELECT * FROM sources WHERE ingest_hash=?", token_hash(token))

    def set_state(self, sid: int, state: dict) -> None:
        self.run("UPDATE sources SET state=? WHERE id=?", json.dumps(state), sid)

    def mark(self, sid: int, ok: bool, error: str = "", next_ts: int | None = None) -> None:
        now = int(time.time())
        if ok:
            self.run("UPDATE sources SET last_ok_ts=?, last_error=NULL, fails=0, next_ts=COALESCE(?, next_ts) "
                     "WHERE id=?", now, next_ts, sid)
        else:
            self.run("UPDATE sources SET last_error=?, fails=fails+1, next_ts=COALESCE(?, next_ts) WHERE id=?",
                     error[:500], next_ts, sid)

    # ---------------------------------------------------------------- data

    def add_stats(self, sid: int, ts: int, requests=0, s4xx=0, s5xx=0, errors=0) -> None:
        if not (requests or s4xx or s5xx or errors):
            return
        b = ts - ts % BUCKET
        self.run("INSERT INTO stats(source_id, bucket, requests, s4xx, s5xx, errors) VALUES (?,?,?,?,?,?) "
                 "ON CONFLICT(source_id, bucket) DO UPDATE SET requests=requests+excluded.requests, "
                 "s4xx=s4xx+excluded.s4xx, s5xx=s5xx+excluded.s5xx, errors=errors+excluded.errors",
                 sid, b, requests, s4xx, s5xx, errors)

    def upsert_error(self, sid: int, e: dict) -> bool:
        """True when this fingerprint is new for the source."""
        cur = self.conn.execute(
            "UPDATE errors SET last_ts=MAX(last_ts, ?), count=count+?, message=?, "
            "traceback=COALESCE(NULLIF(?, ''), traceback) WHERE source_id=? AND fp=?",
            (e["ts"], e["count"], e["message"], e.get("traceback") or "", sid, e["fp"]))
        if cur.rowcount:
            return False
        self.run("INSERT INTO errors(source_id, fp, first_ts, last_ts, count, message, location, traceback) "
                 "VALUES (?,?,?,?,?,?,?,?)", sid, e["fp"], e["ts"], e["ts"], e["count"], e["message"],
                 e.get("location") or "", e.get("traceback") or "")
        return True

    def stats(self, sid: int, since: int) -> list[dict]:
        return self.all("SELECT * FROM stats WHERE source_id=? AND bucket>=? ORDER BY bucket", sid, since)

    def errors(self, user_id: int, since: int, sid: int | None = None, limit: int = 50) -> list[dict]:
        q = ("SELECT e.*, s.name AS source, s.kind FROM errors e JOIN sources s ON s.id=e.source_id "
             "WHERE s.user_id=? AND e.last_ts>=?")
        args: list = [user_id, since]
        if sid is not None:
            q += " AND s.id=?"
            args.append(sid)
        return self.all(q + " ORDER BY e.last_ts DESC LIMIT ?", *args, limit)

    def error(self, user_id: int, eid: int) -> dict | None:
        return self.one("SELECT e.*, s.name AS source, s.kind FROM errors e JOIN sources s ON s.id=e.source_id "
                        "WHERE e.id=? AND s.user_id=?", eid, user_id)

    def add_alert(self, user_id: int, sid: int | None, kind: str, message: str, sent: bool) -> None:
        self.run("INSERT INTO alerts(user_id, source_id, ts, kind, message, sent) VALUES (?,?,?,?,?,?)",
                 user_id, sid, int(time.time()), kind, message[:1000], int(sent))

    def recent_alert(self, sid: int, kind: str, within: int) -> bool:
        return bool(self.one("SELECT 1 FROM alerts WHERE source_id=? AND kind=? AND ts>=?",
                             sid, kind, int(time.time()) - within))

    def alerts(self, user_id: int, limit: int = 20) -> list[dict]:
        return self.all("SELECT a.*, s.name AS source FROM alerts a LEFT JOIN sources s ON s.id=a.source_id "
                        "WHERE a.user_id=? ORDER BY a.ts DESC LIMIT ?", user_id, limit)

    def prune(self, now: int) -> None:
        self.run("DELETE FROM stats WHERE bucket < ?", now - 8 * 86400)
        self.run("DELETE FROM errors WHERE last_ts < ?", now - 30 * 86400)
        self.run("DELETE FROM alerts WHERE ts < ?", now - 30 * 86400)
        self.run("DELETE FROM sessions WHERE expires_ts < ?", now)
