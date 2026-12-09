"""Every 5 minutes: record one health sample and send immediate alerts on Critical
conditions (with cooldown + recovery notices).

    python -m logai.sample [--no-alerts]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import aggregate, config, db, logs, notify, redact
from .collectors import attacks, auth, nginx, services


def take_sample(cfg, conn) -> dict:
    import psutil

    vm, sw, du = psutil.virtual_memory(), psutil.swap_memory(), psutil.disk_usage("/")
    load1, load5, _ = os.getloadavg()
    state = db.get_state(conn, "nginx_access")
    total, err5, new_state = nginx.count_new(cfg.get("logs.nginx_access"), state)
    db.set_state(conn, "nginx_access", new_state)
    svc = services.current(cfg.get("services.names", []))
    row = {
        "ts": int(time.time()),
        "cpu_pct": psutil.cpu_percent(interval=1),
        "load1": round(load1, 2), "load5": round(load5, 2),
        "mem_pct": vm.percent, "mem_avail_mb": round(vm.available / 2**20, 1),
        "swap_pct": sw.percent if sw.total else 0.0, "swap_total_mb": round(sw.total / 2**20),
        "disk_pct": du.percent, "disk_free_gb": round(du.free / 2**30, 2),
        "nginx_total": total if state else None, "nginx_5xx": err5 if state else None,
        "services": svc,
    }
    db.insert_sample(conn, {**row, "services": json.dumps(svc)})
    return row


def record_logins(cfg, conn) -> list[dict]:
    """Read auth.log lines added since the last sample and store the login events."""
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo
    path = cfg.get("logs.auth")
    if not path:
        return []
    lines, state = logs.read_new(path, db.get_state(conn, "auth_log"))
    db.set_state(conn, "auth_log", state)
    tz = ZoneInfo(cfg.get("timezone", "UTC"))
    found = auth.events(lines, tz, datetime.now(timezone.utc).year, redact.redact)
    db.insert_logins(conn, found)
    return found


def record_attacks(cfg, conn, now: int) -> list[dict]:
    """Read access.log lines added since the last sample; store IPs that crossed a threshold."""
    path = cfg.get("logs.nginx_access")
    if not path or not cfg.get("attacks.enabled", True):
        return []
    lines, state = logs.read_new(path, db.get_state(conn, "attacks_access"))
    db.set_state(conn, "attacks_access", state)
    clean = lambda t: redact.redact(t, mask_ips=bool(cfg.get("redaction.mask_ips_for_inbox", False)))  # noqa: E731
    found = attacks.detect(cfg, lines, clean)
    db.insert_attacks(conn, now, found)
    return found


def ingest_errors(cfg, conn, app: str, records, now: int, alert: bool = True) -> list[dict]:
    """Count ERROR/CRITICAL records (logai.handler JSON, or {"level", "msg"}) for one app. Returns the
    errors whose fingerprint (app + exception type + location) had never been seen."""
    import hashlib

    from .collectors import apps
    clean = lambda t: redact.redact(t, mask_ips=bool(cfg.get("redaction.mask_ips_for_inbox", False)))  # noqa: E731
    batch: dict[str, dict] = {}
    for rec in records:
        if not rec or str(rec.get("level", "")).upper() not in ("ERROR", "CRITICAL"):
            continue
        where = apps.location(rec)
        kind = rec.get("exc_type") or aggregate.signature(str(rec.get("msg", "")))[:120]
        fp = hashlib.sha256(f"{app}|{kind}|{where}".encode()).hexdigest()[:16]
        e = batch.setdefault(fp, {"fingerprint": fp, "app": app, "ts": now, "count": 0, "alert": alert,
                                  "message": clean(apps.error_message(rec))[:500], "location": where,
                                  "traceback": clean(str(rec.get("traceback") or ""))[-3000:]})
        e["count"] += 1
    return [e for e in batch.values() if db.upsert_app_error(conn, e)]


def record_app_errors(cfg, conn, now: int) -> list[dict]:
    """New ERROR/CRITICAL lines from JSON app logs (logai.handler) since the last sample."""
    from .collectors import apps
    new = []
    for name, spec in (cfg.get("apps") or {}).items():
        if spec.get("format") != "json" or not spec.get("path"):
            continue
        lines, state = logs.read_new(spec["path"], db.get_state(conn, f"app_json:{name}"))
        db.set_state(conn, f"app_json:{name}", state)
        new += ingest_errors(cfg, conn, name, (apps.json_record(line) for line in lines), now,
                             alert=bool(spec.get("alert_new_errors", True)))
    return new


def error_conditions(cfg, new_errors: list[dict]) -> dict[str, str]:
    """One-shot alert the first time each distinct app error appears."""
    out = {}
    for e in new_errors:
        if not e.get("alert", True):
            continue
        tail = "\n".join(e["traceback"].strip().splitlines()[-6:])
        times = f" ({e['count']}x in 5 min)" if e["count"] > 1 else ""
        msg = f"New error in {e['app']}{times}: {e['message']}"
        out[f"error:{e['app']}:{e['fingerprint']}"] = msg + (f"\n\n{tail}" if tail else "")
    return out


def login_conditions(cfg, conn, found: list[dict]) -> dict[str, str]:
    """One-shot alerts for SSH logins. [alerts] ssh_login: "new_ip" (default), "all" or "off"."""
    mode = str(cfg.get("alerts.ssh_login", "new_ip")).lower()
    logins = [e for e in found if e["kind"] == "ssh"]
    if mode == "off" or not logins:
        return {}
    known = db.known_login_ips(conn, min(e["ts"] for e in logins)) if mode == "new_ip" else set()
    out = {}
    for e in logins:
        if e["ip"] in known:
            continue
        note = ", first login from this IP" if mode == "new_ip" else ""
        out[f"login:{e['user']}@{e['ip']}"] = f"SSH login: {e['user']} from {e['ip']} ({e.get('method')}{note})"
        known.add(e["ip"])
    return out


def conditions(cfg, row: dict, prev: dict | None) -> dict[str, str]:
    """Active Critical conditions right now: {alert_key: description}."""
    t = lambda k, d: cfg.get(f"thresholds.{k}", d)  # noqa: E731
    out: dict[str, str] = {}
    if row["disk_pct"] >= t("disk_critical_pct", 90):
        out["disk"] = f"Root disk at {row['disk_pct']:.0f}% ({row['disk_free_gb']} GB free)"
    low = t("ram_available_critical_mb", 60)
    if row["mem_avail_mb"] < low and prev and prev.get("mem_avail_mb", 1e9) < low:
        out["memory"] = f"Available RAM {row['mem_avail_mb']:.0f} MB for 2 samples (swap {row['swap_pct']:.0f}% used)"
    if (row.get("nginx_5xx") or 0) >= t("nginx_5xx_per_sample", 25):
        out["nginx_5xx"] = f"{row['nginx_5xx']} nginx 5xx responses in the last 5 minutes (of {row['nginx_total']})"
    for name, s in row["services"].items():
        if s["active"] != "active":
            out[f"service:{name}"] = f"{name}.service is {s['active']} ({s['sub']})"
        elif prev:
            before = (prev["services"] or {}).get(name, {}).get("restarts")
            if before is not None and s["restarts"] > before:
                out[f"restart:{name}"] = f"{name}.service restarted ({s['restarts'] - before}x in 5 min, now {s['sub']})"
    return out


def process_alerts(cfg, conn, active: dict[str, str], now: int, send=None) -> list[tuple[str, str, str]]:
    """Returns the list of (kind, key, message) that were sent. `send` is injectable for tests."""
    send = send or (lambda subj, body: notify.alert(cfg, subj, body,
                                                    purpose="resolved" if subj.startswith("[RESOLVED]") else "alert"))
    cooldown = int(cfg.get("alerts.cooldown_minutes", 60)) * 60
    host = cfg.server_name
    sent = []
    known = {r["key"]: dict(r) for r in conn.execute("SELECT * FROM alerts").fetchall()}

    for key, msg in active.items():
        rec = known.get(key)
        # One-shot events (restarts) don't stay "active", so they always fire, subject to cooldown.
        if rec and rec["active"] and now - (rec["last_sent_ts"] or 0) < cooldown:
            continue
        repeat = bool(rec and rec["active"])
        subj = f"[ALERT] {host}: {msg}" + (" (still ongoing)" if repeat else "")
        body = f"{msg}\n\nDetected at {time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(now))}."
        if repeat and rec.get("first_ts"):
            body += f" Ongoing since {time.strftime('%H:%M', time.localtime(rec['first_ts']))}."
        try:
            send(subj, body)
            sent.append(("alert", key, msg))
            conn.execute("INSERT INTO alert_log(ts, kind, key, message) VALUES(?,?,?,?)",
                         (now, "repeat" if repeat else "alert", key, msg))
        except Exception as exc:  # noqa: BLE001
            print(f"alert send failed for {key}: {exc}", file=sys.stderr)
            continue
        conn.execute(
            "INSERT INTO alerts(key, active, first_ts, last_sent_ts, detail) VALUES(?,1,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET active=1, last_sent_ts=excluded.last_sent_ts, detail=excluded.detail, "
            "first_ts=CASE WHEN alerts.active=1 THEN alerts.first_ts ELSE excluded.first_ts END",
            (key, now, now, msg))

    for key, rec in known.items():
        if rec["active"] and key not in active:
            conn.execute("UPDATE alerts SET active=0 WHERE key=?", (key,))
            if cfg.get("alerts.send_recovery", True) and not key.startswith(("restart:", "login:", "attack:", "error:")):
                subj = f"[RESOLVED] {host}: {rec['detail']}"
                try:
                    send(subj, f"Cleared at {time.strftime('%H:%M', time.localtime(now))}.")
                    sent.append(("resolved", key, rec["detail"]))
                    conn.execute("INSERT INTO alert_log(ts, kind, key, message) VALUES(?,?,?,?)",
                                 (now, "resolved", key, rec["detail"]))
                except Exception as exc:  # noqa: BLE001
                    print(f"recovery send failed for {key}: {exc}", file=sys.stderr)
    return sent


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config")
    ap.add_argument("--env")
    ap.add_argument("--no-alerts", action="store_true")
    args = ap.parse_args(argv)
    cfg = config.load(args.config, args.env)
    conn = db.connect(cfg.get("db_path"))
    prev = (db.recent_samples(conn, 1) or [None])[0]
    row = take_sample(cfg, conn)
    conn.commit()
    try:
        found = record_logins(cfg, conn)
        conn.commit()
    except Exception as exc:  # noqa: BLE001 - logins are extra; never lose the sample or alerts
        print(f"login tracking failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        found = []
    try:
        hits = record_attacks(cfg, conn, row["ts"])
        conn.commit()
    except Exception as exc:  # noqa: BLE001 - the attack watch is extra too
        print(f"attack watch failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        hits = []
    try:
        new_errors = record_app_errors(cfg, conn, row["ts"])
        conn.commit()
    except Exception as exc:  # noqa: BLE001 - app error tracking is extra too
        print(f"app error tracking failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        new_errors = []
    from .platforms import render as render_platform
    platform_active: dict[str, str] = {}
    try:
        rows, render_errors, failures = render_platform.sample(cfg, conn, row["ts"])
        conn.commit()
        new_errors += render_errors
        platform_active = render_platform.conditions(cfg, rows, failures, conn)
        for name, err in failures.items():
            print(f"render {name}: {err}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - a platform API must never stop the server sample
        print(f"render sampling failed: {type(exc).__name__}: {exc}", file=sys.stderr)
    if cfg.get("alerts.enabled", True) and not args.no_alerts:
        active = (conditions(cfg, row, prev) | login_conditions(cfg, conn, found)
                  | attacks.alert_conditions(cfg, hits) | error_conditions(cfg, new_errors)
                  | platform_active)
        for kind, key, msg in process_alerts(cfg, conn, active, row["ts"]):
            print(f"{kind}: {key}: {msg}")
        conn.commit()
        try:
            from . import actions
            if actions.enabled(cfg):
                for kind, target, reason in actions.proposals_from(cfg, hits, active):
                    aid = actions.propose(cfg, conn, kind, target, reason, row["ts"])
                    if aid:
                        print(f"proposed action {aid}: {kind} {target}")
        except Exception as exc:  # noqa: BLE001 - proposals are extra; alerts already went out
            print(f"action proposals failed: {type(exc).__name__}: {exc}", file=sys.stderr)
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
