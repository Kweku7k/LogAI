"""See the dashboard with made-up data, no server needed.

    python -m logai.demo [--port 8787]

Everything goes in a temporary folder that is deleted when you stop it.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import tempfile
import time
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from . import dashboard, db
from .config import Config

SERVICES = ["nginx", "postgresql", "redis-server", "web", "worker", "scheduler"]


def seed(root: Path, now: int) -> Config:
    cfg = Config(data={
        "host_label": "demo-server", "environment": "prod",
        "db_path": str(root / "monitor.db"), "reports_dir": str(root / "reports"),
        "services": {"names": SERVICES},
        "apps": {"web": {"path": "/var/log/web.log", "format": "uwsgi"},
                 "worker": {"path": "/var/log/celery/worker.log", "format": "celery"},
                 "shop": {"path": "/var/log/shop/logai.jsonl", "format": "json"}},
        "journal": {"units": ["search-api"]},
        "ssl": {"domains": ["example.com", "api.example.com"], "warn_days": 14, "critical_days": 3},
        "thresholds": {"disk_critical_pct": 90, "ram_available_critical_mb": 150, "nginx_5xx_per_sample": 25},
        "alerts": {"cooldown_minutes": 60},
        "ai": {"model": "anthropic/claude-haiku-4.5"},
        "dashboard": {"ai_budget_usd": 2, "email_monthly_quota": 3000, "email_daily_quota": 100},
    })
    rnd = random.Random(7)
    conn = db.connect(cfg.get("db_path"))
    for i in range(288):
        ts = now - (287 - i) * 300
        hour = datetime.fromtimestamp(ts, timezone.utc).hour
        busy = 0.5 + 0.5 * math.sin((hour - 9) / 24 * 2 * math.pi)
        spike = 40 if 200 <= i <= 203 else 0
        svc = {n: {"active": "active", "sub": "running", "restarts": 1 if (n == "worker" and i >= 201) else 0}
               for n in SERVICES}
        db.insert_sample(conn, {
            "ts": ts, "cpu_pct": round(8 + 30 * busy + rnd.random() * 6 + spike, 1),
            "load1": round(0.3 + 1.6 * busy + rnd.random() * 0.3, 2), "load5": round(0.3 + 1.4 * busy, 2),
            "mem_pct": round(48 + 14 * busy + rnd.random() * 3, 1), "mem_avail_mb": round(3800 - 1100 * busy),
            "swap_pct": 2.0, "swap_total_mb": 2048,
            "disk_pct": round(61 + i * 0.004, 2), "disk_free_gb": round(77 - i * 0.003, 2),
            "nginx_total": int(400 + 2200 * busy + rnd.random() * 150),
            "nginx_5xx": (31 if i == 201 else rnd.choice([0, 0, 0, 1, 2])),
            "services": json.dumps(svc)})
    for ts, kind, key, msg in [
        (now - 86 * 300, "alert", "nginx_5xx", "31 nginx 5xx responses in the last 5 minutes (of 2410)"),
        (now - 86 * 300, "alert", "restart:worker", "worker.service restarted (1x in 5 min, now running)"),
        (now - 84 * 300, "resolved", "nginx_5xx", "31 nginx 5xx responses in the last 5 minutes (of 2410)"),
        (now - 3 * 86400, "alert", "disk", "Root disk at 91% (7.1 GB free)"),
        (now - 3 * 86400 + 5400, "resolved", "disk", "Root disk at 91% (7.1 GB free)"),
    ]:
        conn.execute("INSERT INTO alert_log(ts, kind, key, message) VALUES(?,?,?,?)", (ts, kind, key, msg))
    conn.executemany("INSERT INTO logins(ts, kind, user, ip, method, detail) VALUES(?,?,?,?,?,?)", [
        (now - 40 * 60, "ssh", "deploy", "198.51.100.10", "publickey", None),
        (now - 38 * 60, "sudo", "deploy", None, None, "/usr/bin/systemctl restart web.service"),
        (now - 5 * 3600, "ssh", "deploy", "198.51.100.10", "publickey", None),
        (now - 26 * 3600, "sudo_fail", "intern", None, None, "3 incorrect password attempts"),
        (now - 27 * 3600, "ssh", "intern", "203.0.113.50", "password", None),
        (now - 300, "failed", None, "203.0.113.4", None, json.dumps({"count": 212, "ips": {"203.0.113.4": 140, "192.0.2.77": 72}})),
    ])
    conn.executemany("INSERT INTO attacks(ts, ip, kind, count, sample, agent) VALUES(?,?,?,?,?,?)", [
        (now - 25 * 60, "203.0.113.66", "inject", 6, "GET /search?q=1' OR '1'='1 → 400", "sqlmap/1.8.2#stable"),
        (now - 25 * 60, "203.0.113.66", "tool", 41, "GET /search?q=1 → 200", "sqlmap/1.8.2#stable"),
        (now - 3 * 3600, "192.0.2.140", "probe", 23, "GET /.env → 404\nGET /wp-login.php → 404",
         "Mozilla/5.0 (compatible; scanner)"),
        (now - 9 * 3600, "198.51.100.201", "notfound", 212, "GET /backup/ → 404", "Go-http-client/1.1"),
    ])
    from . import actions
    actions.ensure_schema(conn)
    conn.executemany("INSERT INTO actions(created_ts, kind, target, reason, status, decided_by, decided_ts, done_ts, "
                     "result) VALUES(?,?,?,?,?,?,?,?,?)", [
        (now - 24 * 60, "block_ip", "203.0.113.66", "Using an attack tool: 41 requests in 5 minutes.", "done",
         "admin (12345678)", now - 22 * 60, now - 22 * 60, "203.0.113.66 blocked for 24h"),
        (now - 4 * 60, "restart_service", "worker", "worker.service is failed (failed)", "pending",
         None, None, None, None),
    ])
    conn.executemany("INSERT INTO app_errors(fingerprint, app, first_ts, last_ts, count, message, location, "
                     "traceback) VALUES(?,?,?,?,?,?,?,?)", [
        ("demo1", "shop", now - 3 * 3600, now - 12 * 60, 27, "KeyError: 'cart_id' (at shop/checkout.py:142 in add_item)",
         "shop/checkout.py:142 in add_item", "Traceback (most recent call last):\n  ...\nKeyError: 'cart_id'"),
        ("demo2", "shop", now - 6 * 86400, now - 5 * 3600, 3,
         "TimeoutError: payment provider did not answer in 10s (at shop/payments.py:88 in verify)",
         "shop/payments.py:88 in verify", ""),
    ])
    for i in range(288):
        ts = now - (287 - i) * 300
        conn.execute("INSERT INTO platform_samples(ts, platform, service, ok, requests, status_4xx, status_5xx, "
                     "errors, detail) VALUES(?,?,?,?,?,?,?,?,?)",
                     (ts, "render", "marketing-site", 1, 60 + rnd.randint(0, 40), rnd.randint(0, 4),
                      3 if i == 150 else 0, 1 if i in (150, 151) else 0, "{}"))
    month_start = int(datetime.fromtimestamp(now, timezone.utc).replace(day=1, hour=0, minute=0, second=0).timestamp())
    for d in range(max(1, (now - month_start) // 86400 + 1)):
        ts = month_start + d * 86400 + 7 * 3600
        if ts > now:
            break
        conn.execute("INSERT INTO usage(ts, kind, purpose, model, tokens_in, tokens_out, cost_usd) VALUES(?,?,?,?,?,?,?)",
                     (ts, "ai", "report", "anthropic/claude-haiku-4.5", 7400 + rnd.randint(-900, 900),
                      560 + rnd.randint(-120, 120), round(0.0102 + rnd.random() * 0.004, 5)))
        conn.execute("INSERT INTO usage(ts, kind, purpose) VALUES(?,?,?)", (ts, "email", "report"))
    for ts in (now - 86 * 300, now - 86 * 300, now - 84 * 300):
        conn.execute("INSERT INTO usage(ts, kind, purpose) VALUES(?,?,?)", (ts, "email", "alert"))
    conn.commit()
    conn.close()

    name = datetime.fromtimestamp(now - 3600, timezone.utc).strftime("%Y-%m-%dT0700")
    rep = root / "reports" / name
    rep.mkdir(parents=True)
    (rep / "report.json").write_text(json.dumps({
        "status": "warning",
        "meta": {"generated": datetime.fromtimestamp(now - 3600, timezone.utc).isoformat()},
        "findings": [
            {"level": "warning", "area": "app", "message": "web: 27 errors (threshold 25), mostly KeyError in /checkout"},
            {"level": "warning", "area": "service", "message": "worker.service restarted once (14:45 UTC)"},
        ],
        "ssl": [{"domain": "example.com", "target": "public", "days_left": 61.2},
                {"domain": "api.example.com", "target": "public", "days_left": 11.8}],
        "ai": {"summary": "**Overall: WARN.** Healthy apart from one burst of errors.\n\n"
                          "1. At 14:45 UTC `web` returned 31 5xx responses in five minutes while `worker` restarted; "
                          "the tracebacks are `KeyError: 'cart_id'` in /checkout. Check the session handling there.\n"
                          "2. The certificate for api.example.com expires in 12 days. Renew it this week.\n\n"
                          "Security: nothing notable. 14 SSH logins from known keys, 212 bans by fail2ban."},
    }))
    (rep / "email.html").write_text("<h1>Demo report</h1><p>The real email has the full report here.</p>")
    (rep / "report.md").write_text("# Demo report\n")
    return cfg


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8787)
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="logai-demo-") as tmp:
        cfg = seed(Path(tmp), int(time.time()))
        srv = ThreadingHTTPServer(("127.0.0.1", args.port), dashboard.make_handler(cfg, args.port))
        print(f"logAi demo dashboard: http://localhost:{args.port}  (Ctrl+C to stop)")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
