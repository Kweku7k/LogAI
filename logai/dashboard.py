"""Local web dashboard: what logAi watches, how the server looks right now, alerts, and what
logAi has spent on AI and email.

    python -m logai.dashboard            # serves on 127.0.0.1:8787 (see [dashboard] in the config)

It only listens on localhost and only reads. Open it through an SSH tunnel:

    ssh -L 8787:127.0.0.1:8787 you@your-server     # then browse http://localhost:8787
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sqlite3
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import config, db
from .collectors.attacks import RULES as ATTACK_RULES
from .render import md_to_html

REPORT_DIR = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{4}$")
REPORT_FILES = {"email.html": "text/html; charset=utf-8", "report.md": "text/plain; charset=utf-8",
                "report.json": "application/json"}
esc = html.escape


# ---------------------------------------------------------------- data

def _ro(path: str) -> sqlite3.Connection | None:
    if not Path(path).is_file():
        return None
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _month_start(now: float) -> int:
    d = datetime.fromtimestamp(now, timezone.utc)
    return int(d.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp())


def _day_start(now: float) -> int:
    d = datetime.fromtimestamp(now, timezone.utc)
    return int(d.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())


def latest_report(cfg) -> tuple[str | None, dict | None]:
    rdir = Path(cfg.get("reports_dir"))
    if not rdir.is_dir():
        return None, None
    for p in sorted((p for p in rdir.iterdir() if p.is_dir() and REPORT_DIR.match(p.name)), reverse=True):
        try:
            return p.name, json.loads((p / "report.json").read_text())
        except (OSError, ValueError):
            continue
    return None, None


def report_list(cfg, limit: int = 14) -> list[str]:
    rdir = Path(cfg.get("reports_dir"))
    if not rdir.is_dir():
        return []
    return sorted((p.name for p in rdir.iterdir() if p.is_dir() and REPORT_DIR.match(p.name)), reverse=True)[:limit]


def spend(conn, now: float) -> dict:
    out = {"ai_month": 0.0, "ai_calls_month": 0, "ai_unpriced_month": 0, "tokens_in_month": 0, "tokens_out_month": 0,
           "ai_total": 0.0, "emails_month": 0, "emails_today": 0, "email_failures_month": 0,
           "emails_by_purpose": {}, "telegram_month": 0, "telegram_failures_month": 0,
           "daily": [{"ai": 0.0, "emails": 0}] * 30, "ai_projected": 0.0}
    if conn is None:
        return out
    month, today = _month_start(now), _day_start(now)
    for r in conn.execute("SELECT kind, purpose, ok, cost_usd, tokens_in, tokens_out, ts FROM usage"):
        if r["kind"] == "ai":
            out["ai_total"] += r["cost_usd"] or 0
            if r["ts"] >= month:
                out["ai_month"] += r["cost_usd"] or 0
                out["ai_calls_month"] += 1
                out["ai_unpriced_month"] += r["cost_usd"] is None
                out["tokens_in_month"] += r["tokens_in"] or 0
                out["tokens_out_month"] += r["tokens_out"] or 0
        elif r["kind"] == "email" and r["ts"] >= month:
            if r["ok"]:
                out["emails_month"] += 1
                out["emails_today"] += r["ts"] >= today
                key = r["purpose"] or "other"
                out["emails_by_purpose"][key] = out["emails_by_purpose"].get(key, 0) + 1
            else:
                out["email_failures_month"] += 1
        elif r["kind"] == "telegram" and r["ts"] >= month:
            if r["ok"]:
                out["telegram_month"] += 1
            else:
                out["telegram_failures_month"] += 1
    days = {}
    for r in conn.execute("SELECT ts, kind, cost_usd FROM usage WHERE ts >= ?", (today - 29 * 86400,)):
        day = (r["ts"] - today) // 86400 + 29
        cell = days.setdefault(day, {"ai": 0.0, "emails": 0})
        if r["kind"] == "ai":
            cell["ai"] += r["cost_usd"] or 0
        elif r["kind"] == "email":
            cell["emails"] += 1
    out["daily"] = [days.get(i, {"ai": 0.0, "emails": 0}) for i in range(30)]
    # Straight-line projection of this month's AI spend.
    elapsed = max(now - month, 3600)
    month_len = 30.44 * 86400
    out["ai_projected"] = out["ai_month"] * month_len / elapsed
    return out


def logins(conn, now: float, limit: int = 30) -> dict:
    out = {"recent": [], "failed_24h": 0, "failed_ips": {}, "ssh_24h": 0}
    if conn is None:
        return out
    out["recent"] = [dict(r) for r in conn.execute(
        "SELECT * FROM logins WHERE kind != 'failed' ORDER BY ts DESC, id DESC LIMIT ?", (limit,))]
    since = int(now) - 86400
    out["ssh_24h"] = conn.execute("SELECT COUNT(*) FROM logins WHERE kind='ssh' AND ts>=?", (since,)).fetchone()[0]
    ips: dict[str, int] = {}
    for (detail,) in conn.execute("SELECT detail FROM logins WHERE kind='failed' AND ts>=?", (since,)):
        try:
            d = json.loads(detail or "{}")
        except ValueError:
            continue
        out["failed_24h"] += int(d.get("count", 0))
        for ip, n in (d.get("ips") or {}).items():
            ips[ip] = ips.get(ip, 0) + int(n)
    out["failed_ips"] = dict(sorted(ips.items(), key=lambda kv: -kv[1])[:5])
    return out


def attacks(conn, now: float, limit: int = 20) -> dict:
    """IPs the attack watch flagged in the last 24 hours (empty on a database from before it existed)."""
    out = {"recent": [], "by_kind": {}, "ips_24h": 0}
    if conn is None:
        return out
    since = int(now) - 86400
    try:
        out["recent"] = [dict(r) for r in conn.execute(
            "SELECT * FROM attacks WHERE ts>=? ORDER BY ts DESC, id DESC LIMIT ?", (since, limit))]
        out["by_kind"] = {k: n for k, n in conn.execute(
            "SELECT kind, SUM(count) FROM attacks WHERE ts>=? GROUP BY kind", (since,))}
        out["ips_24h"] = conn.execute("SELECT COUNT(DISTINCT ip) FROM attacks WHERE ts>=?", (since,)).fetchone()[0]
    except sqlite3.OperationalError:
        pass
    return out


def app_errors(conn, now: float, limit: int = 15) -> list[dict]:
    """Distinct app errors (logai.handler) seen in the last 24 hours, newest first."""
    if conn is None:
        return []
    try:
        return [dict(r) for r in conn.execute(
            "SELECT app, first_ts, last_ts, count, message, location FROM app_errors WHERE last_ts>=? "
            "ORDER BY last_ts DESC LIMIT ?", (int(now) - 86400, limit))]
    except sqlite3.OperationalError:
        return []


def platforms(conn, now: float) -> dict:
    """Hosted services over the last 24 hours, from the sampler's platform_samples."""
    out: dict = {}
    if conn is None:
        return out
    try:
        for r in conn.execute("SELECT platform, service, MAX(ts) AS last, SUM(ok) AS ok, COUNT(*) AS n, "
                              "SUM(requests) AS requests, SUM(status_5xx) AS s5, SUM(errors) AS errors "
                              "FROM platform_samples WHERE ts>=? GROUP BY platform, service", (int(now) - 86400,)):
            out[r["service"]] = dict(r)
    except sqlite3.OperationalError:
        pass
    return out


def recent_actions(conn, limit: int = 10) -> list[dict]:
    from . import actions
    return actions.recent(conn, limit) if conn is not None else []


def collect(cfg, now: float | None = None) -> dict:
    now = now or time.time()
    conn = _ro(cfg.get("db_path"))
    data = {"now": now, "cfg": cfg, "samples": [], "last": None, "active_alerts": [], "alert_log": [],
            "spend": spend(conn, now), "reports": report_list(cfg), "logins": {"recent": [], "failed_24h": 0,
                                                                                "failed_ips": {}, "ssh_24h": 0},
            "attacks": attacks(None, now), "actions": [],
            "app_errors": [], "platforms": {}}
    data["report_name"], data["report"] = latest_report(cfg)
    if conn is not None:
        try:
            data["samples"] = db.samples_between(conn, int(now) - 86400, int(now))
            data["last"] = data["samples"][-1] if data["samples"] else None
            data["active_alerts"] = [dict(r) for r in conn.execute(
                "SELECT * FROM alerts WHERE active=1 ORDER BY first_ts")]
            data["alert_log"] = [dict(r) for r in conn.execute(
                "SELECT * FROM alert_log ORDER BY ts DESC LIMIT 25")]
            data["logins"] = logins(conn, now)
            data["attacks"] = attacks(conn, now)
            data["actions"] = recent_actions(conn)
            data["app_errors"] = app_errors(conn, now)
            data["platforms"] = platforms(conn, now)
        finally:
            conn.close()
    return data


# ---------------------------------------------------------------- rendering

def _when(ts: float | None, now: float) -> str:
    if not ts:
        return "never"
    s = int(now - ts)
    if s < 90:
        return "just now"
    if s < 5400:
        return f"{s // 60} min ago"
    if s < 172800:
        return f"{s // 3600} h ago"
    return f"{s // 86400} days ago"


def _usd(x: float) -> str:
    return f"${x:,.4f}" if 0 < x < 1 else f"${x:,.2f}"


def spark(samples: list[dict], key: str, maxv: float | None = None, unit: str = "", w: int = 520, h: int = 64) -> str:
    pts = [(s["ts"], s.get(key)) for s in samples if s.get(key) is not None]
    if len(pts) < 2:
        return '<p class="muted">Not enough samples yet.</p>'
    t0, t1 = pts[0][0], pts[-1][0]
    top = maxv or max(v for _, v in pts) or 1
    coords = " ".join(f"{(t - t0) / max(t1 - t0, 1) * w:.1f},{h - min(v, top) / top * (h - 4) - 2:.1f}" for t, v in pts)
    last = pts[-1][1]
    peak = max(v for _, v in pts)
    return (f'<svg viewBox="0 0 {w} {h}" preserveAspectRatio="none" class="spark" role="img" '
            f'aria-label="{esc(key)} over the last 24 hours">'
            f'<polyline points="{coords}" fill="none" stroke="currentColor" stroke-width="2" vector-effect="non-scaling-stroke"/></svg>'
            f'<div class="sparkmeta"><span>now <b>{last:g}{unit}</b></span><span>24h peak {peak:g}{unit}</span></div>')


def bars(daily: list[dict], key: str, fmt) -> str:
    top = max((d[key] for d in daily), default=0) or 1
    cells = "".join(f'<span title="{esc(fmt(d[key]))}" style="height:{max(d[key] / top * 100, 2 if d[key] else 0):.0f}%"></span>'
                    for d in daily)
    return (f'<div class="bars" aria-label="last 30 days">{cells}</div>'
            '<div class="sparkmeta"><span>30 days ago</span><span>today</span></div>')


def meter(used: float, total: float, label: str) -> str:
    if not total:
        return ""
    pct = min(used / total * 100, 100)
    tone = "crit" if pct >= 90 else "warn" if pct >= 70 else "ok"
    return (f'<div class="meter {tone}"><div style="width:{pct:.1f}%"></div></div>'
            f'<p class="muted small">{esc(label)} ({pct:.0f}%)</p>')


STATUS = {"ok": ("OK", "ok"), "warning": ("WARN", "warn"), "critical": ("CRIT", "crit")}


def render(data: dict) -> str:
    cfg, now, last, sp = data["cfg"], data["now"], data["last"], data["spend"]
    report = data["report"] or {}
    status, tone = STATUS.get(report.get("status"), ("No report yet", "muted"))
    stale = not last or now - last["ts"] > 15 * 60
    budget = float(cfg.get("dashboard.ai_budget_usd", 0) or 0)
    mq = int(cfg.get("dashboard.email_monthly_quota", 0) or 0)
    dq = int(cfg.get("dashboard.email_daily_quota", 0) or 0)

    # --- header cards
    cards = [
        ("Last report", f'<span class="pill {tone}">{esc(status)}</span>',
         _when(datetime.fromisoformat(report["meta"]["generated"]).timestamp(), now) if report.get("meta") else "none yet"),
        ("Last sample", "Stale" if stale else "Live", _when(last["ts"] if last else None, now)),
        ("Active alerts", str(len(data["active_alerts"])), "right now"),
        ("AI this month", _usd(sp["ai_month"]), f"{sp['ai_calls_month']} calls, ~{_usd(sp['ai_projected'])} by month end"),
        ("Emails this month", f"{sp['emails_month']:,}", f"{sp['emails_today']} today"),
    ]
    cards_html = "".join(f'<div class="card"><p class="muted small">{esc(t)}</p><p class="big">{v}</p>'
                         f'<p class="muted small">{esc(sub)}</p></div>' for t, v, sub in cards)

    # --- alerts
    if data["active_alerts"]:
        active = "".join(f'<li class="crit"><b>{esc(a["detail"] or a["key"])}</b> '
                         f'<span class="muted">since {_when(a["first_ts"], now)}</span></li>' for a in data["active_alerts"])
    else:
        active = '<li class="ok">Nothing is wrong right now.</li>'
    log = "".join(f'<tr><td>{_when(r["ts"], now)}</td><td><span class="pill {"ok" if r["kind"] == "resolved" else "crit"}">'
                  f'{esc(r["kind"])}</span></td><td>{esc(r["message"] or "")}</td></tr>' for r in data["alert_log"])
    log = log or '<tr><td colspan="3" class="muted">No alerts sent yet.</td></tr>'

    # --- findings from the last daily report
    findings = "".join(f'<li class="{STATUS.get(f["level"], ("", "muted"))[1]}"><b>{esc(f["area"])}</b>: {esc(f["message"])}</li>'
                       for f in report.get("findings") or []) or '<li class="ok">No findings.</li>'

    # --- what's monitored
    services = (last or {}).get("services") or {}
    svc_rows = ""
    for name in cfg.get("services.names", []):
        s = services.get(name, {})
        state = s.get("active", "unknown")
        svc_rows += (f'<tr><td>{esc(name)}</td><td><span class="pill {"ok" if state == "active" else "crit"}">{esc(state)}</span></td>'
                     f'<td class="muted">{esc(s.get("sub", ""))}</td><td>{esc(str(s.get("restarts", "")))}</td></tr>')
    apps = cfg.get("apps", {}) or {}
    app_rows = "".join(f'<tr><td>{esc(n)}</td><td class="mono">{esc(a.get("path", ""))}</td><td>{esc(a.get("format", ""))}</td></tr>'
                       for n, a in apps.items()) or '<tr><td colspan="3" class="muted">No app logs configured.</td></tr>'
    certs = {c["domain"]: c for c in report.get("ssl") or [] if c.get("target") == "public"}
    cert_rows = ""
    for d in cfg.get("ssl.domains", []):
        c = certs.get(d)
        if c and "days_left" in c:
            days = c["days_left"]
            t = "crit" if days <= cfg.get("ssl.critical_days", 3) else "warn" if days <= cfg.get("ssl.warn_days", 14) else "ok"
            cert_rows += f'<tr><td>{esc(d)}</td><td><span class="pill {t}">{days:.0f} days</span></td></tr>'
        else:
            cert_rows += f'<tr><td>{esc(d)}</td><td class="muted">{"error" if c else "checked in the daily report"}</td></tr>'
    cert_rows = cert_rows or '<tr><td colspan="2" class="muted">No domains configured.</td></tr>'
    journal = ", ".join(esc(u) for u in cfg.get("journal.units", [])) or "none"
    th = cfg.get("thresholds", {}) or {}

    # --- spend
    ai_meter = meter(sp["ai_month"], budget, f"{_usd(sp['ai_month'])} of {_usd(budget)} monthly budget") if budget else ""
    email_meter = meter(sp["emails_month"], mq, f"{sp['emails_month']:,} of {mq:,} emails this month")
    day_meter = meter(sp["emails_today"], dq, f"{sp['emails_today']} of {dq} emails today")
    telegram_html = ""
    if sp["telegram_month"] or sp["telegram_failures_month"]:
        failed = (f' · <b class="crit-text">{sp["telegram_failures_month"]} failed</b>'
                  if sp["telegram_failures_month"] else "")
        telegram_html = (f'<h3>Telegram</h3><p><span class="big">{sp["telegram_month"]:,}</span> '
                         f'messages this month (free){failed}</p>')
    by_purpose = ", ".join(f"{esc(k)} {v}" for k, v in sorted(sp["emails_by_purpose"].items())) or "none yet"
    unpriced = (f'<p class="muted small">{sp["ai_unpriced_month"]} call(s) came back without a price.</p>'
                if sp["ai_unpriced_month"] else "")

    reports = "".join(f'<li><a href="/reports/{esc(n)}/email.html">{esc(n.replace("T", " "))}</a> '
                      f'<a class="muted small" href="/reports/{esc(n)}/report.md">md</a></li>' for n in data["reports"])
    reports = reports or '<li class="muted">No daily reports yet. The first one arrives with the next report timer run.</li>'

    lg = data["logins"]
    kind_label = {"ssh": ("SSH login", "ok"), "sudo": ("sudo", "muted"), "sudo_fail": ("sudo failed", "crit"),
                  "new_user": ("new user", "warn")}
    login_rows = ""
    for e in lg["recent"]:
        label, t = kind_label.get(e["kind"], (e["kind"], "muted"))
        what = (f'from <span class="mono">{esc(e["ip"] or "")}</span> <span class="muted">({esc(e["method"] or "")})</span>'
                if e["kind"] == "ssh" else f'<span class="mono">{esc(e["detail"] or "")}</span>')
        login_rows += (f'<tr><td>{_when(e["ts"], now)}</td><td><span class="pill {t}">{esc(label)}</span></td>'
                       f'<td><b>{esc(e["user"] or "")}</b></td><td>{what}</td></tr>')
    login_rows = login_rows or '<tr><td colspan="4" class="muted">No logins recorded yet. They appear within 5 minutes.</td></tr>'
    failed_ips = ", ".join(f'<span class="mono">{esc(ip)}</span> ({n})' for ip, n in lg["failed_ips"].items())
    login_alert = str(cfg.get("alerts.ssh_login", "new_ip"))
    login_note = {"new_ip": "You get an email when someone logs in from an IP not seen in the last 30 days.",
                  "all": "You get an email for every SSH login.", "off": "Login emails are off."}.get(login_alert, "")

    at = data["attacks"]
    attack_rows = ""
    for e in at["recent"]:
        label = ATTACK_RULES.get(e["kind"], (e["kind"],))[0]
        tone = "crit" if e["kind"] in ("tool", "inject") else "warn"
        example = (e["sample"] or "").split("\n", 1)[0]
        attack_rows += (f'<tr><td>{_when(e["ts"], now)}</td><td><span class="pill {tone}">{esc(label)}</span></td>'
                        f'<td class="mono">{esc(e["ip"])}</td><td>{e["count"]}×</td>'
                        f'<td class="mono">{esc(example)}</td></tr>')
    attack_rows = attack_rows or ('<tr><td colspan="5" class="muted">No scanners, injection attempts or attack tools '
                                  'in the last 24 hours.</td></tr>')
    attack_kinds = "; ".join(f"{esc(label)}: {at['by_kind'][k]:,}" for k, (label, _) in ATTACK_RULES.items()
                             if at["by_kind"].get(k))
    alert_kinds = ", ".join(cfg.get("attacks.alert_kinds", ["tool", "inject"]) or []) or "none"

    actions_html = ""
    if cfg.get("actions.enabled", False) or data["actions"]:
        tone = {"done": "ok", "pending": "warn", "approved": "warn", "running": "warn", "failed": "crit"}
        rows = ""
        for a in data["actions"]:
            rows += (f'<tr><td>{_when(a["created_ts"], now)}</td>'
                     f'<td><span class="pill {tone.get(a["status"], "muted")}">{esc(a["status"])}</span></td>'
                     f'<td>{esc(a["kind"].replace("_", " "))} <span class="mono">{esc(a["target"])}</span></td>'
                     f'<td class="muted small">{esc(a["decided_by"] or "")}</td>'
                     f'<td class="mono">{esc(a["result"] or "")}</td></tr>')
        rows = rows or '<tr><td colspan="5" class="muted">No actions proposed yet.</td></tr>'
        actions_html = (f'<section><h2>Actions</h2><p class="muted small">Proposed in Telegram; run only after an '
                        f'approver taps Approve.</p><table>{rows}</table></section>')
    error_rows = ""
    for e in data["app_errors"]:
        fresh = ' · <span class="pill warn">new</span>' if now - e["first_ts"] < 86400 else ""
        error_rows += (f'<tr><td>{_when(e["last_ts"], now)}</td><td><b>{esc(e["app"])}</b></td>'
                       f'<td>{esc(e["message"] or "")}</td><td class="mono">{esc(e["location"] or "")}</td>'
                       f'<td>{e["count"]}×{fresh}</td></tr>')
    json_apps = [n for n, a in (cfg.get("apps") or {}).items() if a.get("format") == "json"]
    error_rows = error_rows or (f'<tr><td colspan="5" class="muted">No errors from {esc(", ".join(json_apps))} '
                                'in the last 24 hours.</td></tr>')
    errors_html = (f'<section><h2>App errors</h2><p class="muted small">Errors your apps logged through '
                   f'logai.handler, with where they happened. The first of each kind is alerted.</p>'
                   f'<table>{error_rows}</table></section>') if json_apps or data["app_errors"] else ""

    platform_html = ""
    if data["platforms"]:
        rows = ""
        for name, p in sorted(data["platforms"].items()):
            failed = p["n"] - (p["ok"] or 0)
            state = (f'<span class="pill crit">API failed {failed}×</span>' if failed
                     else '<span class="pill ok">reading</span>')
            rows += (f'<tr><td><b>{esc(name)}</b> <span class="muted small">{esc(p["platform"])}</span></td>'
                     f'<td>{state}</td><td>{p["requests"] or 0:,} requests</td><td>{p["s5"] or 0:,} 5xx</td>'
                     f'<td>{p["errors"] or 0:,} errors</td><td class="muted small">{_when(p["last"], now)}</td></tr>')
        platform_html = (f'<section><h2>Hosted services</h2><p class="muted small">Logs read through the platform '
                         f'API every 5 minutes; last 24 hours.</p><table>{rows}</table></section>')

    s = data["samples"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="60"><title>logAi · {esc(cfg.server_name)}</title>
<style>{CSS}</style></head><body>
<header><div><h1>logAi</h1><p class="muted">{esc(cfg.server_name)} · refreshed {datetime.fromtimestamp(now, timezone.utc):%H:%M UTC}</p></div>
<a class="muted small" href="/api/summary">JSON</a></header>
<main>
<section class="cards">{cards_html}</section>
{'<p class="banner crit">No sample in the last 15 minutes: is the logai-sample timer running?</p>' if stale else ''}
<div class="grid">
<section><h2>Alerts</h2><ul class="list">{active}</ul>
<h3>History</h3><table>{log}</table></section>
<section><h2>Last daily report</h2><ul class="list">{findings}</ul>
{('<div class="ai"><h3>AI summary</h3>' + md_to_html(report["ai"]["summary"]) + '</div>') if (report.get("ai") or {}).get("summary") else ''}
<h3>Past reports</h3><ul class="plain">{reports}</ul></section>
</div>
<section><h2>Recent logins</h2>
<p class="muted small">{lg["ssh_24h"]} SSH login(s) and {lg["failed_24h"]:,} failed attempt(s) in the last 24 hours{(": top sources " + failed_ips) if failed_ips else ""}. {esc(login_note)}</p>
<table>{login_rows}</table></section>
<section><h2>Attacks</h2>
<p class="muted small">{at["ips_24h"]} IP(s) crossed an attack-watch threshold in the last 24 hours{(". Requests: " + attack_kinds) if attack_kinds else ""}. Alerts for: {esc(alert_kinds)}.</p>
<table>{attack_rows}</table></section>
{actions_html}
{errors_html}
{platform_html}
<section><h2>Last 24 hours</h2><div class="charts">
<div><h3>CPU</h3>{spark(s, "cpu_pct", 100, "%")}</div>
<div><h3>Memory used</h3>{spark(s, "mem_pct", 100, "%")}</div>
<div><h3>Disk used</h3>{spark(s, "disk_pct", 100, "%")}</div>
<div><h3>Load (1 min)</h3>{spark(s, "load1")}</div>
<div><h3>nginx requests / 5 min</h3>{spark(s, "nginx_total")}</div>
<div><h3>nginx 5xx / 5 min</h3>{spark(s, "nginx_5xx")}</div>
</div></section>
<div class="grid">
<section><h2>Spend</h2>
<h3>AI ({esc(str(cfg.get("ai.model") or "off"))})</h3>
<p><span class="big">{_usd(sp["ai_month"])}</span> this month · {_usd(sp["ai_total"])} all time</p>
{ai_meter}<p class="muted small">{sp["tokens_in_month"]:,} tokens in, {sp["tokens_out_month"]:,} out this month.</p>{unpriced}
{bars(sp["daily"], "ai", _usd)}
<h3>Email (Resend)</h3>
<p><span class="big">{sp["emails_month"]:,}</span> sent this month · {by_purpose}{f' · <b class="crit-text">{sp["email_failures_month"]} failed</b>' if sp["email_failures_month"] else ''}</p>
{email_meter}{day_meter}
{bars(sp["daily"], "emails", lambda v: f"{v} emails")}
{telegram_html}
</section>
<section><h2>What's monitored</h2>
<h3>Services ({len(cfg.get("services.names", []))})</h3><table>{svc_rows or '<tr><td class="muted">None configured.</td></tr>'}</table>
<h3>App logs</h3><table>{app_rows}</table>
<h3>Journald units</h3><p>{journal}</p>
<h3>Certificates</h3><table>{cert_rows}</table>
<h3>Thresholds</h3><p class="muted small">Disk alert at {th.get("disk_critical_pct", 90)}% · RAM alert under {th.get("ram_available_critical_mb", 150)} MB free ·
nginx alert at {th.get("nginx_5xx_per_sample", 25)} 5xx per 5 min · repeat alerts every {cfg.get("alerts.cooldown_minutes", 60)} min</p>
</section></div>
</main><footer class="muted small">logAi · read-only · listening on localhost only</footer></body></html>"""


CSS = """
:root{--bg:#0f1117;--panel:#171a23;--line:#262a36;--text:#e7e9ee;--muted:#8b91a1;--ok:#3ecf8e;--warn:#f5a524;--crit:#f2555a;--accent:#7c8cff}
@media (prefers-color-scheme: light){:root{--bg:#f6f7f9;--panel:#fff;--line:#e3e6ec;--text:#14161c;--muted:#636b7a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;padding:20px 28px;border-bottom:1px solid var(--line)}
h1{margin:0;font-size:22px;letter-spacing:-.02em}h1::before{content:"\\25CF ";color:var(--accent)}
h2{font-size:16px;margin:0 0 12px}h3{font-size:13px;margin:18px 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
main{padding:24px 28px;max-width:1280px;margin:0 auto}section{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:20px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;background:none;border:0;padding:0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px}.card p{margin:0}
.big{font-size:24px;font-weight:700;letter-spacing:-.02em}.muted{color:var(--muted)}.small{font-size:13px}.mono{font-family:ui-monospace,Menlo,monospace;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:20px}.grid section{margin:0 0 20px}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:18px}.charts h3{margin-top:0}
.spark{width:100%;height:64px;color:var(--accent);display:block}.sparkmeta{display:flex;justify-content:space-between;font-size:12px;color:var(--muted)}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700}
.pill.ok{background:rgba(62,207,142,.15);color:var(--ok)}.pill.warn{background:rgba(245,165,36,.15);color:var(--warn)}
.pill.crit{background:rgba(242,85,90,.15);color:var(--crit)}.pill.muted{background:var(--line);color:var(--muted)}.crit-text{color:var(--crit)}
.list{list-style:none;padding:0;margin:0}.list li{padding:8px 12px;border-left:3px solid var(--line);margin-bottom:6px;background:rgba(127,127,127,.06);border-radius:6px}
.list li.ok{border-color:var(--ok)}.list li.warn{border-color:var(--warn)}.list li.crit{border-color:var(--crit)}
.plain{padding-left:18px;margin:0}table{width:100%;border-collapse:collapse;font-size:14px}td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.banner{padding:12px 16px;border-radius:10px;margin:0 0 20px}.banner.crit{background:rgba(242,85,90,.12);color:var(--crit)}
.meter{height:8px;border-radius:99px;background:var(--line);overflow:hidden;margin-top:8px}.meter div{height:100%;background:var(--ok)}
.meter.warn div{background:var(--warn)}.meter.crit div{background:var(--crit)}
.bars{display:flex;align-items:flex-end;gap:2px;height:48px;margin:10px 0}.bars span{flex:1;background:var(--accent);opacity:.75;border-radius:2px 2px 0 0;min-width:2px}
.ai p,.ai ol,.ai ul{margin:6px 0}.ai code{font-family:ui-monospace,Menlo,monospace;font-size:13px;background:rgba(127,127,127,.12);padding:1px 4px;border-radius:4px}a{color:var(--accent)}footer{text-align:center;padding:20px}
"""


def summary_json(data: dict) -> dict:
    report = data["report"] or {}
    return {
        "server": data["cfg"].server_name,
        "last_sample": data["last"]["ts"] if data["last"] else None,
        "status": report.get("status"),
        "findings": report.get("findings") or [],
        "active_alerts": [{"key": a["key"], "detail": a["detail"], "since": a["first_ts"]} for a in data["active_alerts"]],
        "spend": {k: v for k, v in data["spend"].items() if k != "daily"},
        "logins": data["logins"],
        "attacks": data["attacks"],
        "actions": data["actions"],
        "app_errors": data["app_errors"],
        "platforms": data["platforms"],
    }


# ---------------------------------------------------------------- server

def make_handler(cfg, port: int):
    # Any local port is fine (you may tunnel 8787 to another port on your laptop); only the
    # hostname matters for blocking DNS rebinding.
    allowed_hosts = {"127.0.0.1", "localhost", "[::1]"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "logAi"
        sys_version = ""

        def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            # Reports are our own HTML, but they quote log lines: no scripts, no outside requests.
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            # Refuse other Host names so a web page can't reach the dashboard by DNS rebinding.
            host = self.headers.get("Host", "")
            name = host.rsplit(":", 1)[0] if not host.endswith("]") else host
            if name.lower() not in allowed_hosts:
                return self._send(421, b"Open the dashboard at http://localhost:%d" % port, "text/plain")
            path = self.path.split("?", 1)[0]
            try:
                if path == "/":
                    return self._send(200, render(collect(cfg)).encode())
                if path == "/api/summary":
                    return self._send(200, json.dumps(summary_json(collect(cfg)), default=str).encode(), "application/json")
                m = re.fullmatch(r"/reports/([^/]+)/([^/]+)", path)
                if m and REPORT_DIR.match(m.group(1)) and m.group(2) in REPORT_FILES:
                    f = Path(cfg.get("reports_dir")) / m.group(1) / m.group(2)
                    if f.is_file():
                        return self._send(200, f.read_bytes(), REPORT_FILES[m.group(2)])
                return self._send(404, b"Not found", "text/plain")
            except Exception as exc:  # noqa: BLE001
                print(f"dashboard error: {type(exc).__name__}: {exc}", file=sys.stderr)
                return self._send(500, b"Dashboard error; see the logai-dashboard journal.", "text/plain")

        def do_POST(self):  # noqa: N802
            self._send(405, b"Read-only", "text/plain")

        do_PUT = do_DELETE = do_PATCH = do_POST

        def log_message(self, fmt, *args):  # quiet: one line per request to stderr
            sys.stderr.write("dashboard %s\n" % (fmt % args))

    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config")
    ap.add_argument("--env")
    ap.add_argument("--port", type=int)
    args = ap.parse_args(argv)
    cfg = config.load(args.config, args.env)
    bind = cfg.get("dashboard.bind", "127.0.0.1")
    port = args.port or int(cfg.get("dashboard.port", 8787))
    if bind not in ("127.0.0.1", "::1", "localhost"):
        print(f"refusing to listen on {bind}: the dashboard has no login, keep it on localhost "
              "and use an SSH tunnel", file=sys.stderr)
        return 2
    srv = ThreadingHTTPServer((bind, port), make_handler(cfg, port))
    print(f"logAi dashboard on http://{bind}:{port}  (tunnel: ssh -L {port}:127.0.0.1:{port} <server>)")
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
