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
        return '<p class="muted small">Not enough samples yet.</p>'
    t0, t1 = pts[0][0], pts[-1][0]
    top = maxv or max(v for _, v in pts) or 1
    xy = [((t - t0) / max(t1 - t0, 1) * w, h - min(v, top) / top * (h - 4) - 2) for t, v in pts]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in xy)
    area = f"0,{h} {line} {w},{h}"
    last = pts[-1][1]
    peak = max(v for _, v in pts)
    return (f'<p class="now"><b>{last:g}{unit}</b><span class="muted small">24 h peak {peak:g}{unit}</span></p>'
            f'<svg viewBox="0 0 {w} {h}" preserveAspectRatio="none" class="spark" role="img" '
            f'aria-label="{esc(key)} over the last 24 hours">'
            f'<polygon points="{area}" class="fill"/>'
            f'<polyline points="{line}" fill="none" stroke="currentColor" stroke-width="1.5" '
            f'vector-effect="non-scaling-stroke"/></svg>')


def bars(daily: list[dict], key: str, fmt) -> str:
    top = max((d[key] for d in daily), default=0) or 1
    cells = "".join(f'<span title="{esc(fmt(d[key]))}" style="height:{max(d[key] / top * 100, 2 if d[key] else 0):.0f}%"></span>'
                    for d in daily)
    return (f'<div class="bars" aria-label="last 30 days">{cells}</div>'
            '<div class="axis"><span>30 days ago</span><span>today</span></div>')


def meter(used: float, total: float, label: str) -> str:
    if not total:
        return ""
    pct = min(used / total * 100, 100)
    tone = "crit" if pct >= 90 else "warn" if pct >= 70 else "ok"
    return (f'<div class="meter {tone}"><div style="width:{pct:.1f}%"></div></div>'
            f'<p class="muted small">{esc(label)} ({pct:.0f}%)</p>')


def strip(samples: list[dict], alert_log: list[dict], now: float, slots: int = 288) -> str:
    """The last 24 hours as one cell per 5 minutes: sampled, missed, or an alert went out."""
    start = now - slots * 300
    seen, alerted = set(), {}
    for s in samples:
        i = int((s["ts"] - start) // 300)
        if 0 <= i < slots:
            seen.add(i)
    for r in alert_log:
        i = int((r["ts"] - start) // 300)
        if 0 <= i < slots and r["kind"] != "resolved":
            alerted.setdefault(i, []).append(r["message"] or r["key"])
    cells = []
    for i in range(slots):
        if i in alerted:
            tip = "; ".join(alerted[i])[:300]
            cells.append(f'<rect x="{i}" width=".8" height="12" class="c"><title>{esc(tip)}</title></rect>')
        elif i in seen:
            cells.append(f'<rect x="{i}" width=".8" height="12" class="o"/>')
        else:
            cells.append(f'<rect x="{i}" y="4" width=".8" height="4" class="m"/>')
    missed = slots - len(seen)
    return (f'<svg viewBox="0 0 {slots} 12" preserveAspectRatio="none" class="strip" role="img" '
            f'aria-label="Last 24 hours: {len(alerted)} five-minute slots with alerts, {missed} without a sample">'
            f'{"".join(cells)}</svg>'
            '<div class="axis"><span>24 h ago</span><span>12 h ago</span><span>now</span></div>')


def _without_location(message: str, location: str | None) -> str:
    """The handler appends "(at file:line in func)"; the table shows the location on its own line."""
    tail = f" (at {location})" if location else ""
    return message[: -len(tail)] if tail and message.endswith(tail) else message


STATUS = {"ok": ("OK", "ok"), "warning": ("WARN", "warn"), "critical": ("CRIT", "crit")}


def _section(sid: str, title: str, body: str, note: str = "", count: int | None = None) -> str:
    badge = f' <span class="count">{count}</span>' if count else ""
    note = f'<p class="note">{note}</p>' if note else ""
    return f'<section id="{sid}"><h2>{esc(title)}{badge}</h2>{note}{body}</section>'


def render(data: dict) -> str:
    cfg, now, last, sp = data["cfg"], data["now"], data["last"], data["spend"]
    report = data["report"] or {}
    status, tone = STATUS.get(report.get("status"), ("No report yet", "muted"))
    stale = not last or now - last["ts"] > 15 * 60
    budget = float(cfg.get("dashboard.ai_budget_usd", 0) or 0)
    mq = int(cfg.get("dashboard.email_monthly_quota", 0) or 0)
    dq = int(cfg.get("dashboard.email_daily_quota", 0) or 0)
    server = esc(cfg.server_name)
    alerts_open = data["active_alerts"]
    findings_list = report.get("findings") or []
    flagged = [f for f in findings_list if f.get("level") in ("warning", "critical")]

    # --- the verdict: one sentence about what needs a person right now
    if stale:
        v_tone, v_state = "crit", "Not reporting"
        v_head = "No sample in the last 15 minutes. Is the logai-sample timer running?"
        v_sub = f"Last sample {_when(last['ts'] if last else None, now)}."
    elif alerts_open:
        n = len(alerts_open)
        v_tone, v_state = "crit", "Needs attention"
        v_head = f"{n} alert{'s are' if n > 1 else ' is'} open on {server}."
        v_sub = esc(alerts_open[0]["detail"] or alerts_open[0]["key"]) + (f", and {n - 1} more" if n > 1 else "")
    elif flagged:
        v_tone, v_state = "warn", "Running, with findings"
        v_head = f"{server} is up. The last daily report flagged {len(flagged)} thing{'s' if len(flagged) > 1 else ''}."
        v_sub = esc(f"{flagged[0]['area']}: {flagged[0]['message']}")
    else:
        v_tone, v_state = "ok", "All quiet"
        v_head = f"Nothing needs you on {server}."
        v_sub = "No open alerts, and the last daily report found nothing to fix."
    report_when = (_when(datetime.fromisoformat(report["meta"]["generated"]).timestamp(), now)
                   if report.get("meta") else "none yet")
    facts = [
        ("Last sample", "Stale" if stale else "Live", _when(last["ts"] if last else None, now)),
        ("Daily report", f'<span class="pill {tone}">{esc(status)}</span>', report_when),
        ("AI this month", _usd(sp["ai_month"]), f"{sp['ai_calls_month']} calls, about {_usd(sp['ai_projected'])} by month end"),
        ("Emails this month", f"{sp['emails_month']:,}", f"{sp['emails_today']} today"),
    ]
    facts_html = "".join(f'<div><dt>{esc(t)}</dt><dd><span class="v">{v}</span><span class="muted small">{esc(sub)}</span></dd></div>'
                         for t, v, sub in facts)

    # --- alerts
    if alerts_open:
        active = "".join(f'<li class="crit"><b>{esc(a["detail"] or a["key"])}</b> '
                         f'<span class="muted">since {_when(a["first_ts"], now)}</span></li>' for a in alerts_open)
    else:
        active = '<li class="ok">Nothing is wrong right now.</li>'
    log = "".join(f'<tr><td class="when">{_when(r["ts"], now)}</td><td><span class="pill {"ok" if r["kind"] == "resolved" else "crit"}">'
                  f'{esc(r["kind"])}</span></td><td>{esc(r["message"] or "")}</td></tr>' for r in data["alert_log"][:12])
    log = log or '<tr><td colspan="3" class="muted">No alerts sent yet.</td></tr>'

    findings = "".join(f'<li class="{STATUS.get(f["level"], ("", "muted"))[1]}"><b>{esc(f["area"])}</b>: {esc(f["message"])}</li>'
                       for f in findings_list) or '<li class="ok">No findings.</li>'

    # --- what's monitored
    services = (last or {}).get("services") or {}
    svc_rows = ""
    for name in cfg.get("services.names", []):
        s = services.get(name, {})
        state = s.get("active", "unknown")
        restarts = s.get("restarts", "")
        svc_rows += (f'<tr><td>{esc(name)}</td><td><span class="pill {"ok" if state == "active" else "crit"}">{esc(state)}</span></td>'
                     f'<td class="num muted">{esc(str(restarts)) + " restarts" if restarts not in ("", None) else ""}</td></tr>')
    apps = cfg.get("apps", {}) or {}
    app_rows = "".join(f'<tr><td>{esc(n)}</td><td class="mono">{esc(a.get("path", ""))}</td><td class="muted">{esc(a.get("format", ""))}</td></tr>'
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
        failed = (f', <b class="crit-text">{sp["telegram_failures_month"]} failed</b>'
                  if sp["telegram_failures_month"] else "")
        telegram_html = (f'<h3>Telegram</h3><p><span class="big">{sp["telegram_month"]:,}</span> '
                         f'messages this month (free){failed}</p>')
    by_purpose = ", ".join(f"{esc(k)} {v}" for k, v in sorted(sp["emails_by_purpose"].items())) or "none yet"
    unpriced = (f'<p class="muted small">{sp["ai_unpriced_month"]} call(s) came back without a price.</p>'
                if sp["ai_unpriced_month"] else "")

    reports = "".join(f'<li><a href="/reports/{esc(n)}/email.html">{esc(n.replace("T", " "))}</a> '
                      f'<a class="muted small" href="/reports/{esc(n)}/report.md">markdown</a></li>' for n in data["reports"])
    reports = reports or '<li class="muted">No daily reports yet. The first one arrives with the next report timer run.</li>'

    lg = data["logins"]
    kind_label = {"ssh": ("SSH login", "ok"), "sudo": ("sudo", "muted"), "sudo_fail": ("sudo failed", "crit"),
                  "new_user": ("new user", "warn")}
    login_rows = ""
    for e in lg["recent"]:
        label, t = kind_label.get(e["kind"], (e["kind"], "muted"))
        what = (f'from <span class="mono">{esc(e["ip"] or "")}</span> <span class="muted">({esc(e["method"] or "")})</span>'
                if e["kind"] == "ssh" else f'<span class="mono">{esc(e["detail"] or "")}</span>')
        login_rows += (f'<tr><td class="when">{_when(e["ts"], now)}</td><td><span class="pill {t}">{esc(label)}</span></td>'
                       f'<td><b>{esc(e["user"] or "")}</b></td><td>{what}</td></tr>')
    login_rows = login_rows or '<tr><td colspan="4" class="muted">No logins recorded yet. They appear within 5 minutes.</td></tr>'
    failed_ips = ", ".join(f'<span class="mono">{esc(ip)}</span> ({n})' for ip, n in lg["failed_ips"].items())
    login_alert = str(cfg.get("alerts.ssh_login", "new_ip"))
    login_note = {"new_ip": "You get an alert when someone logs in from an IP not seen in the last 30 days.",
                  "all": "You get an alert for every SSH login.", "off": "Login alerts are off."}.get(login_alert, "")

    at = data["attacks"]
    attack_rows = ""
    for e in at["recent"]:
        label = ATTACK_RULES.get(e["kind"], (e["kind"],))[0]
        t = "crit" if e["kind"] in ("tool", "inject") else "warn"
        example = (e["sample"] or "").split("\n", 1)[0]
        attack_rows += (f'<tr><td class="when">{_when(e["ts"], now)}</td><td><span class="pill {t}">{esc(label)}</span></td>'
                        f'<td class="mono">{esc(e["ip"])}</td><td class="num">{e["count"]}×</td>'
                        f'<td class="mono clip">{esc(example)}</td></tr>')
    attack_rows = attack_rows or ('<tr><td colspan="5" class="muted">No scanners, injection attempts or attack tools '
                                  'in the last 24 hours.</td></tr>')
    attack_kinds = "; ".join(f"{esc(label)}: {at['by_kind'][k]:,}" for k, (label, _) in ATTACK_RULES.items()
                             if at["by_kind"].get(k))
    alert_kinds = ", ".join(cfg.get("attacks.alert_kinds", ["tool", "inject"]) or []) or "none"

    actions_html = ""
    if cfg.get("actions.enabled", False) or data["actions"]:
        atone = {"done": "ok", "pending": "warn", "approved": "warn", "running": "warn", "failed": "crit"}
        rows = ""
        for a in data["actions"]:
            rows += (f'<tr><td class="when">{_when(a["created_ts"], now)}</td>'
                     f'<td><span class="pill {atone.get(a["status"], "muted")}">{esc(a["status"])}</span></td>'
                     f'<td>{esc(a["kind"].replace("_", " "))} <span class="mono">{esc(a["target"])}</span></td>'
                     f'<td class="muted small">{esc(a["decided_by"] or "")}</td>'
                     f'<td class="mono">{esc(a["result"] or "")}</td></tr>')
        rows = rows or '<tr><td colspan="5" class="muted">No actions proposed yet.</td></tr>'
        pending = sum(1 for a in data["actions"] if a["status"] == "pending")
        actions_html = _section("actions", "Actions", f'<table>{rows}</table>',
                                "Proposed in Telegram. Nothing runs until an approver taps Approve.", pending)
    error_rows = ""
    for e in data["app_errors"]:
        fresh = ' <span class="pill warn">new</span>' if now - e["first_ts"] < 86400 else ""
        error_rows += (f'<tr><td class="when">{_when(e["last_ts"], now)}</td><td><b>{esc(e["app"])}</b></td>'
                       f'<td>{esc(_without_location(e["message"] or "", e["location"]))}<span class="where mono">{esc(e["location"] or "")}</span></td>'
                       f'<td class="num">{e["count"]}×{fresh}</td></tr>')
    json_apps = [n for n, a in (cfg.get("apps") or {}).items() if a.get("format") == "json"]
    error_rows = error_rows or (f'<tr><td colspan="4" class="muted">No errors from {esc(", ".join(json_apps))} '
                                'in the last 24 hours.</td></tr>')
    errors_html = _section("errors", "App errors", f'<table>{error_rows}</table>',
                           "Errors your apps logged through logai.handler, with the file and line. "
                           "The first of each kind is alerted.", len(data["app_errors"])
                           ) if json_apps or data["app_errors"] else ""

    platform_html = ""
    if data["platforms"]:
        rows = ""
        for name, p in sorted(data["platforms"].items()):
            failed = p["n"] - (p["ok"] or 0)
            state = (f'<span class="pill crit">API failed {failed}×</span>' if failed
                     else '<span class="pill ok">reading</span>')
            rows += (f'<tr><td><b>{esc(name)}</b> <span class="muted small">{esc(p["platform"])}</span></td>'
                     f'<td>{state}</td><td class="num">{p["requests"] or 0:,} requests</td><td class="num">{p["s5"] or 0:,} 5xx</td>'
                     f'<td class="num">{p["errors"] or 0:,} errors</td><td class="when">{_when(p["last"], now)}</td></tr>')
        platform_html = _section("hosted", "Hosted services", f'<table>{rows}</table>',
                                 "Logs read through the platform API every 5 minutes, last 24 hours.")

    nav = [("alerts", "Alerts"), ("report", "Daily report")]
    nav += [("attacks", "Attacks")]
    nav += [("errors", "App errors")] if errors_html else []
    nav += [("actions", "Actions")] if actions_html else []
    nav += [("hosted", "Hosted")] if platform_html else []
    nav += [("logins", "Logins"), ("charts", "24 hours"), ("spend", "Spend"), ("monitored", "Monitored")]
    nav_html = "".join(f'<a href="#{i}">{t}</a>' for i, t in nav)

    s = data["samples"]
    ai = (report.get("ai") or {}).get("summary")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="60"><title>logAi: {server}</title>
<style>{CSS}</style></head><body>
<header class="top"><div class="brand"><span class="mark" aria-hidden="true"></span>logAi<span class="host">{server}</span></div>
<nav aria-label="Sections">{nav_html}</nav>
<p class="muted small">Refreshed {datetime.fromtimestamp(now, timezone.utc):%H:%M} UTC. <a href="/api/summary">JSON</a></p></header>
<main>
<section class="verdict {v_tone}" aria-live="polite">
<p class="state">{v_state}</p><h1>{v_head}</h1><p class="sub">{v_sub}</p>
{strip(s, data["alert_log"], now)}
<p class="legend small muted"><span class="k o"></span>sampled <span class="k c"></span>alert sent <span class="k m"></span>no sample</p>
<dl class="facts">{facts_html}</dl>
</section>
<div class="cols"><div class="primary">
{_section("alerts", "Alerts", f'<ul class="list">{active}</ul><h3>History</h3><table>{log}</table>', count=len(alerts_open))}
{_section("attacks", "Attacks", f'<table>{attack_rows}</table>',
          f'{at["ips_24h"]} IP(s) crossed an attack-watch threshold in the last 24 hours'
          f'{(". Requests: " + attack_kinds) if attack_kinds else ""}. Alerts for: {esc(alert_kinds)}.', at["ips_24h"])}
{errors_html}
{actions_html}
{platform_html}
{_section("logins", "Recent logins", f'<table>{login_rows}</table>',
          f'{lg["ssh_24h"]} SSH login(s) and {lg["failed_24h"]:,} failed attempt(s) in the last 24 hours'
          f'{(": top sources " + failed_ips) if failed_ips else ""}. {esc(login_note)}')}
</div>
<aside>
<section id="report" class="sheet"><h2>Last daily report</h2><ul class="list">{findings}</ul>
{('<div class="ai"><h3>AI summary</h3>' + md_to_html(ai) + '</div>') if ai else ''}
<h3>Past reports</h3><ul class="plain">{reports}</ul></section>
<section id="spend" class="sheet"><h2>Spend</h2>
<h3>AI ({esc(str(cfg.get("ai.model") or "off"))})</h3>
<p><span class="big">{_usd(sp["ai_month"])}</span> this month, {_usd(sp["ai_total"])} all time</p>
{ai_meter}<p class="muted small">{sp["tokens_in_month"]:,} tokens in, {sp["tokens_out_month"]:,} out this month.</p>{unpriced}
{bars(sp["daily"], "ai", _usd)}
<h3>Email (Resend)</h3>
<p><span class="big">{sp["emails_month"]:,}</span> sent this month: {by_purpose}{f', <b class="crit-text">{sp["email_failures_month"]} failed</b>' if sp["email_failures_month"] else ''}</p>
{email_meter}{day_meter}
{bars(sp["daily"], "emails", lambda v: f"{v} emails")}
{telegram_html}
</section>
</aside></div>
<section id="charts"><h2>Last 24 hours</h2><div class="charts">
<div><h3>CPU</h3>{spark(s, "cpu_pct", 100, "%")}</div>
<div><h3>Memory used</h3>{spark(s, "mem_pct", 100, "%")}</div>
<div><h3>Disk used</h3>{spark(s, "disk_pct", 100, "%")}</div>
<div><h3>Load (1 min)</h3>{spark(s, "load1")}</div>
<div><h3>nginx requests per 5 min</h3>{spark(s, "nginx_total")}</div>
<div><h3>nginx 5xx per 5 min</h3>{spark(s, "nginx_5xx")}</div>
</div></section>
<section id="monitored"><h2>What's monitored</h2><div class="quad">
<div><h3>Services ({len(cfg.get("services.names", []))})</h3><table>{svc_rows or '<tr><td class="muted">None configured.</td></tr>'}</table></div>
<div><h3>App logs</h3><table>{app_rows}</table><h3>Journald units</h3><p>{journal}</p></div>
<div><h3>Certificates</h3><table>{cert_rows}</table></div>
<div><h3>Thresholds</h3><ul class="plain small">
<li>Disk alert at {th.get("disk_critical_pct", 90)}%</li><li>RAM alert under {th.get("ram_available_critical_mb", 150)} MB free</li>
<li>nginx alert at {th.get("nginx_5xx_per_sample", 25)} 5xx per 5 min</li><li>Repeat alerts every {cfg.get("alerts.cooldown_minutes", 60)} min</li></ul></div>
</div></section>
</main><footer class="muted small">logAi reads only, and listens on localhost only.</footer></body></html>"""


CSS = """
:root{--paper:#f3f5f2;--sheet:#fff;--ink:#1a2129;--sub:#59646e;--rule:#dce1da;--ok:#137a5a;--warn:#a26000;--crit:#bd3a2f;
--accent:#2d5bb8;--okbg:#e3f1ea;--warnbg:#f8ecd9;--critbg:#f8e3e0;--mutedbg:#e8ebe7;
--sans:-apple-system,BlinkMacSystemFont,"Segoe UI Variable Text","Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,"SF Mono","Cascadia Mono",Menlo,Consolas,monospace}
@media (prefers-color-scheme: dark){:root{--paper:#111518;--sheet:#181d21;--ink:#e2e6e1;--sub:#8e989f;--rule:#283036;
--ok:#4fc59b;--warn:#e6a545;--crit:#ef6d61;--accent:#86a8f2;--okbg:#173229;--warnbg:#3a2c15;--critbg:#3d1f1c;--mutedbg:#232a2f}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 var(--sans);font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-underline-offset:2px}a:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:3px}
.top{position:sticky;top:0;z-index:2;display:flex;align-items:center;gap:24px;padding:12px 32px;background:var(--paper);border-bottom:1px solid var(--rule)}
.top p{margin:0 0 0 auto;white-space:nowrap}
.brand{display:flex;align-items:baseline;gap:10px;font-weight:700;font-size:17px;letter-spacing:-.01em;white-space:nowrap}
.mark{width:10px;height:10px;border-radius:2px;background:var(--ok);align-self:center;box-shadow:0 0 0 3px var(--okbg)}
.host{font-weight:500;color:var(--sub);font-size:14px}
nav{display:flex;gap:4px;overflow-x:auto;scrollbar-width:none}
nav a{color:var(--sub);text-decoration:none;font-size:13.5px;padding:5px 10px;border-radius:6px;white-space:nowrap}
nav a:hover{color:var(--ink);background:var(--mutedbg)}
main{max-width:1320px;margin:0 auto;padding:28px 32px 8px}
h1{font-size:clamp(24px,3vw,34px);line-height:1.15;letter-spacing:-.02em;font-weight:680;margin:2px 0 8px;max-width:30ch}
h2{font-size:17px;letter-spacing:-.01em;margin:0 0 6px;display:flex;align-items:center;gap:8px}
h3{font-size:13px;font-weight:600;color:var(--sub);margin:20px 0 6px}
.count{font-size:12px;font-weight:700;min-width:22px;height:22px;padding:0 7px;border-radius:11px;background:var(--critbg);color:var(--crit);display:inline-flex;align-items:center;justify-content:center}
.note{color:var(--sub);font-size:13.5px;margin:0 0 12px;max-width:80ch}
section{scroll-margin-top:72px}
.verdict{background:var(--sheet);border:1px solid var(--rule);border-left:6px solid var(--ok);border-radius:10px;padding:22px 26px 18px;margin-bottom:32px}
.verdict.warn{border-left-color:var(--warn)}.verdict.crit{border-left-color:var(--crit)}
.verdict .state{margin:0;font-size:13.5px;font-weight:650;color:var(--ok)}
.verdict.warn .state{color:var(--warn)}.verdict.crit .state{color:var(--crit)}
.verdict .sub{margin:0 0 18px;color:var(--sub);max-width:80ch}
.strip{width:100%;height:26px;display:block}.strip .o{fill:var(--ok);opacity:.55}.strip .c{fill:var(--crit)}.strip .m{fill:var(--rule)}
.axis{display:flex;justify-content:space-between;font-size:12px;color:var(--sub);margin-top:4px}
.legend{display:flex;gap:6px 14px;align-items:center;flex-wrap:wrap;margin:6px 0 0}
.k{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:-8px}.k.o{background:var(--ok);opacity:.55}.k.c{background:var(--crit)}.k.m{background:var(--rule)}
.facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0;margin:18px 0 0;border-top:1px solid var(--rule)}
.facts>div{padding:14px 16px 2px 0}.facts>div+div{padding-left:16px;border-left:1px solid var(--rule)}
.facts dt{font-size:13px;color:var(--sub)}.facts dd{margin:2px 0 0;display:flex;flex-direction:column}
.facts .v{font-size:22px;font-weight:680;letter-spacing:-.02em}
.cols{display:grid;grid-template-columns:minmax(0,1fr) 400px;gap:40px;align-items:start}
.primary section,#charts,#monitored{border-top:1px solid var(--rule);padding:20px 0 26px}
.primary section:first-child{border-top:0;padding-top:0}
aside{position:sticky;top:76px;display:flex;flex-direction:column;gap:18px}
.sheet{background:var(--sheet);border:1px solid var(--rule);border-radius:10px;padding:20px 22px}
.sheet h3:first-of-type{margin-top:14px}
table{width:100%;border-collapse:collapse;font-size:14px}
td{padding:8px 10px 8px 0;border-bottom:1px solid var(--rule);vertical-align:top}
tr:last-child td{border-bottom:0}
td.when{color:var(--sub);white-space:nowrap;width:1%;padding-right:16px}td.num{white-space:nowrap;text-align:right}
td.clip{max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.where{display:block;color:var(--sub);margin-top:2px}
.pill{display:inline-block;padding:1px 8px;border-radius:5px;font-size:12.5px;font-weight:600;white-space:nowrap}
.pill.ok{background:var(--okbg);color:var(--ok)}.pill.warn{background:var(--warnbg);color:var(--warn)}
.pill.crit{background:var(--critbg);color:var(--crit)}.pill.muted{background:var(--mutedbg);color:var(--sub)}.crit-text{color:var(--crit)}
.list{list-style:none;padding:0;margin:8px 0 0}
.list li{padding:9px 12px;border-left:3px solid var(--rule);margin-bottom:6px;background:var(--paper);border-radius:0 6px 6px 0}
.list li.ok{border-color:var(--ok)}.list li.warn{border-color:var(--warn)}.list li.crit{border-color:var(--crit)}
.sheet .list li{background:var(--mutedbg)}
.plain{padding-left:18px;margin:0}.plain li{margin:3px 0}
.big{font-size:22px;font-weight:680;letter-spacing:-.02em}.muted{color:var(--sub)}.small{font-size:13px}
.mono{font-family:var(--mono);font-size:12.5px}
.charts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px 36px}.charts h3{margin:12px 0 0}
.now{display:flex;justify-content:space-between;align-items:baseline;margin:0}.now b{font-size:20px;letter-spacing:-.02em}
.spark{width:100%;height:56px;color:var(--accent);display:block}.spark .fill{fill:var(--accent);opacity:.1}
.quad{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0 32px}.quad h3:first-child{margin-top:6px}
.meter{height:6px;border-radius:3px;background:var(--mutedbg);overflow:hidden;margin-top:8px}.meter div{height:100%;background:var(--ok)}
.meter.warn div{background:var(--warn)}.meter.crit div{background:var(--crit)}
.bars{display:flex;align-items:flex-end;gap:2px;height:44px;margin:12px 0 0}.bars span{flex:1;background:var(--accent);opacity:.7;border-radius:1px 1px 0 0;min-width:2px}
.ai{border-top:1px solid var(--rule);margin-top:14px}.ai p,.ai ol,.ai ul{margin:6px 0}
.ai code{font-family:var(--mono);font-size:12.5px;background:var(--mutedbg);padding:1px 4px;border-radius:4px}
footer{text-align:center;padding:28px}
@media (max-width:1100px){.cols{grid-template-columns:minmax(0,1fr)}aside{position:static}.quad{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:760px){.top{flex-wrap:wrap;gap:8px 16px;padding:10px 16px;position:static}.top p{margin-left:0}nav{order:3;width:100%}
main{padding:18px 16px}table{display:block;overflow-x:auto}td{white-space:nowrap}.facts{grid-template-columns:1fr 1fr}.facts>div:nth-child(3){border-left:0;padding-left:0}
.charts,.quad{grid-template-columns:1fr}.verdict{padding:18px}td.clip{max-width:160px}}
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
