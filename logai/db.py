"""SQLite store for 5-minute samples, sampler state, and alert state."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (
    ts INTEGER PRIMARY KEY,
    cpu_pct REAL, load1 REAL, load5 REAL,
    mem_pct REAL, mem_avail_mb REAL, swap_pct REAL, swap_total_mb REAL,
    disk_pct REAL, disk_free_gb REAL,
    nginx_total INTEGER, nginx_5xx INTEGER,
    services TEXT
);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS alerts (
    key TEXT PRIMARY KEY,
    active INTEGER NOT NULL DEFAULT 0,
    first_ts INTEGER, last_sent_ts INTEGER, detail TEXT
);
-- Every alert and recovery notice sent, for the dashboard's history.
CREATE TABLE IF NOT EXISTS alert_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL, kind TEXT NOT NULL, key TEXT, message TEXT
);
-- What logAi spent: one row per AI call and per email.
CREATE TABLE IF NOT EXISTS usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,          -- 'ai' or 'email'
    purpose TEXT,                -- 'report', 'alert', 'resolved', 'failure', 'test'
    model TEXT, tokens_in INTEGER, tokens_out INTEGER,
    cost_usd REAL, ok INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS usage_ts ON usage(ts);
-- SSH logins, sudo use and failed attempts, read from auth.log every 5 minutes.
CREATE TABLE IF NOT EXISTS logins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,          -- 'ssh', 'sudo', 'sudo_fail', 'new_user', 'failed' (summed per sample)
    user TEXT, ip TEXT, method TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS logins_ts ON logins(ts);
-- IPs that crossed an attack-watch threshold in a 5-minute sample (scanners, injection, tools).
CREATE TABLE IF NOT EXISTS attacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    ip TEXT NOT NULL, kind TEXT NOT NULL, count INTEGER,
    sample TEXT, agent TEXT
);
CREATE INDEX IF NOT EXISTS attacks_ts ON attacks(ts);
-- Distinct errors from JSON app logs (logai.handler): one row per app + type + location.
CREATE TABLE IF NOT EXISTS app_errors (
    fingerprint TEXT PRIMARY KEY,
    app TEXT NOT NULL, first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, count INTEGER NOT NULL,
    message TEXT, location TEXT, traceback TEXT
);
CREATE INDEX IF NOT EXISTS app_errors_last ON app_errors(last_ts);
-- Per 5-minute sample and hosted service (Render ...): traffic and errors read through its API.
CREATE TABLE IF NOT EXISTS platform_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL, platform TEXT NOT NULL, service TEXT NOT NULL, ok INTEGER NOT NULL DEFAULT 1,
    requests INTEGER, status_4xx INTEGER, status_5xx INTEGER, errors INTEGER, detail TEXT
);
CREATE INDEX IF NOT EXISTS platform_samples_ts ON platform_samples(ts);
"""


def connect(path: str) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.executescript(SCHEMA)
    return conn


def get_state(conn: sqlite3.Connection, key: str, default=None):
    row = conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return json.loads(row["value"]) if row else default


def set_state(conn: sqlite3.Connection, key: str, value) -> None:
    conn.execute(
        "INSERT INTO state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, json.dumps(value)),
    )


def insert_sample(conn: sqlite3.Connection, row: dict) -> None:
    cols = ",".join(row)
    marks = ",".join("?" for _ in row)
    conn.execute(f"INSERT OR REPLACE INTO samples({cols}) VALUES({marks})", tuple(row.values()))


def samples_between(conn: sqlite3.Connection, start: int, end: int) -> list[dict]:
    rows = conn.execute("SELECT * FROM samples WHERE ts>=? AND ts<=? ORDER BY ts", (start, end)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["services"] = json.loads(d["services"] or "{}")
        out.append(d)
    return out


def recent_samples(conn: sqlite3.Connection, n: int) -> list[dict]:
    rows = conn.execute("SELECT * FROM samples ORDER BY ts DESC LIMIT ?", (n,)).fetchall()
    return [dict(r) | {"services": json.loads(r["services"] or "{}")} for r in rows]


def record_usage(cfg, kind: str, purpose: str, ok: bool = True, model: str | None = None,
                 tokens_in: int | None = None, tokens_out: int | None = None, cost_usd: float | None = None) -> None:
    """Best effort: a full disk or missing DB must never stop an alert from going out."""
    import time
    try:
        conn = connect(cfg.get("db_path"))
        try:
            conn.execute("INSERT INTO usage(ts, kind, purpose, model, tokens_in, tokens_out, cost_usd, ok) "
                         "VALUES(?,?,?,?,?,?,?,?)",
                         (int(time.time()), kind, purpose, model, tokens_in, tokens_out, cost_usd, int(bool(ok))))
            conn.commit()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        pass


def prune(conn: sqlite3.Connection, before_ts: int) -> int:
    cur = conn.execute("DELETE FROM samples WHERE ts<?", (before_ts,))
    conn.execute("DELETE FROM alert_log WHERE ts<?", (before_ts,))
    conn.execute("DELETE FROM logins WHERE ts<?", (before_ts,))
    conn.execute("DELETE FROM attacks WHERE ts<?", (before_ts,))
    conn.execute("DELETE FROM app_errors WHERE last_ts<?", (before_ts,))
    conn.execute("DELETE FROM platform_samples WHERE ts<?", (before_ts,))
    # Spend history is tiny and is what the dashboard's monthly totals need: keep a year.
    conn.execute("DELETE FROM usage WHERE ts<?", (before_ts - 365 * 86400,))
    return cur.rowcount


def insert_logins(conn: sqlite3.Connection, events: list[dict]) -> None:
    conn.executemany("INSERT INTO logins(ts, kind, user, ip, method, detail) VALUES(?,?,?,?,?,?)",
                     [(e["ts"], e["kind"], e.get("user"), e.get("ip"), e.get("method"), e.get("detail")) for e in events])


def known_login_ips(conn: sqlite3.Connection, before_ts: int) -> set[str]:
    return {r[0] for r in conn.execute("SELECT DISTINCT ip FROM logins WHERE kind='ssh' AND ts<? AND ip IS NOT NULL",
                                       (before_ts,))}


def insert_attacks(conn: sqlite3.Connection, ts: int, events: list[dict]) -> None:
    conn.executemany("INSERT INTO attacks(ts, ip, kind, count, sample, agent) VALUES(?,?,?,?,?,?)",
                     [(ts, e["ip"], e["kind"], e["count"], "\n".join(e.get("samples") or []), e.get("agent"))
                      for e in events])


def upsert_app_error(conn: sqlite3.Connection, e: dict) -> bool:
    """Count one occurrence; True if this fingerprint had never been seen (or was pruned)."""
    new = conn.execute("SELECT 1 FROM app_errors WHERE fingerprint=?", (e["fingerprint"],)).fetchone() is None
    conn.execute(
        "INSERT INTO app_errors(fingerprint, app, first_ts, last_ts, count, message, location, traceback) "
        "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET last_ts=excluded.last_ts, "
        "count=app_errors.count+excluded.count, message=excluded.message, traceback=excluded.traceback",
        (e["fingerprint"], e["app"], e["ts"], e["ts"], e.get("count", 1), e["message"], e["location"], e["traceback"]))
    return new


def insert_platform_sample(conn: sqlite3.Connection, row: dict) -> None:
    cols = ("ts", "platform", "service", "ok", "requests", "status_4xx", "status_5xx", "errors", "detail")
    conn.execute(f"INSERT INTO platform_samples({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})",
                 tuple(row.get(c) for c in cols))
