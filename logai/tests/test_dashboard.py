import json
from pathlib import Path
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from logai import dashboard, db, mailer, summarize
from logai.config import Config


def _cfg(tmp_path, **extra):
    data = {"host_label": "demo-host", "environment": "prod", "db_path": str(tmp_path / "m.db"),
            "reports_dir": str(tmp_path / "reports"), "services": {"names": ["webapp", "nginx"]},
            "apps": {"webapp": {"path": "/var/log/webapp.log", "format": "uwsgi"}},
            "ssl": {"domains": ["app.example.com"], "warn_days": 14, "critical_days": 3},
            "ai": {"model": "anthropic/claude-haiku-4.5"},
            "dashboard": {"ai_budget_usd": 5, "email_monthly_quota": 3000, "email_daily_quota": 100}}
    data.update(extra)
    return Config(data=data)


def _seed(cfg, now):
    conn = db.connect(cfg.get("db_path"))
    for i in range(12):
        db.insert_sample(conn, {"ts": now - 3600 + i * 300, "cpu_pct": 10 + i, "load1": 0.5, "load5": 0.4,
                                "mem_pct": 40.0, "mem_avail_mb": 4000, "swap_pct": 0, "swap_total_mb": 2048,
                                "disk_pct": 12.0, "disk_free_gb": 200, "nginx_total": 100, "nginx_5xx": i % 2,
                                "services": json.dumps({"webapp": {"active": "active", "sub": "running", "restarts": 0},
                                                        "nginx": {"active": "failed", "sub": "failed", "restarts": 1}})})
    conn.execute("INSERT INTO alerts(key, active, first_ts, last_sent_ts, detail) VALUES('service:nginx',1,?,?,?)",
                 (now - 600, now - 600, "nginx.service is failed (failed)"))
    conn.execute("INSERT INTO alert_log(ts, kind, key, message) VALUES(?,?,?,?)",
                 (now - 600, "alert", "service:nginx", "nginx.service is failed (<script>x</script>)"))
    conn.commit(); conn.close()
    db.record_usage(cfg, "ai", "report", model="m", tokens_in=9000, tokens_out=400, cost_usd=0.0123)
    db.record_usage(cfg, "email", "alert")
    db.record_usage(cfg, "email", "report")
    db.record_usage(cfg, "email", "alert", ok=False)
    rep = Path(cfg.get("reports_dir")) / "2026-12-06T0700"
    rep.mkdir(parents=True)
    (rep / "report.json").write_text(json.dumps({
        "status": "warning", "meta": {"generated": "2026-12-06T07:00:00+00:00"},
        "findings": [{"level": "warning", "area": "memory", "message": "No swap configured"}],
        "ssl": [{"domain": "app.example.com", "target": "public", "days_left": 40.2}],
        "ai": {"summary": "**Overall: WARN** all good <img src=x onerror=alert(1)>"}}))
    (rep / "email.html").write_text("<p>report</p>")


def test_spend_totals(tmp_path):
    cfg = _cfg(tmp_path); now = int(time.time()); _seed(cfg, now)
    sp = dashboard.collect(cfg, now)["spend"]
    assert round(sp["ai_month"], 4) == 0.0123 and sp["ai_calls_month"] == 1
    assert sp["emails_month"] == 2 and sp["email_failures_month"] == 1
    assert sp["emails_by_purpose"] == {"alert": 1, "report": 1}
    assert sp["tokens_in_month"] == 9000 and len(sp["daily"]) == 30


def test_render_shows_everything_escaped(tmp_path):
    cfg = _cfg(tmp_path); now = int(time.time()); _seed(cfg, now)
    page = dashboard.render(dashboard.collect(cfg, now))
    for text in ("[PROD] demo-host", "nginx.service is failed", "webapp", "/var/log/webapp.log",
                 "40 days", "No swap configured", "$0.0123", "2026-12-06 0700", "<svg"):
        assert text in page, text
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "<strong>Overall: WARN</strong>" in page and "<img" not in page


def test_empty_install_renders(tmp_path):
    page = dashboard.render(dashboard.collect(_cfg(tmp_path)))
    assert "No sample in the last 15 minutes" in page and "No daily reports yet" in page


def test_server_only_answers_localhost_and_only_reads(tmp_path):
    cfg = _cfg(tmp_path); now = int(time.time()); _seed(cfg, now)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = srv.server_address[1]
    srv.RequestHandlerClass = dashboard.make_handler(cfg, port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        body = urllib.request.urlopen(base + "/").read().decode()
        assert "logAi" in body
        assert json.load(urllib.request.urlopen(base + "/api/summary"))["status"] == "warning"
        assert urllib.request.urlopen(base + "/reports/2026-12-06T0700/email.html").read() == b"<p>report</p>"
        for path in ("/reports/../m.db", "/reports/2026-12-06T0700/../../m.db", "/reports/x/email.html"):
            try:
                urllib.request.urlopen(base + path); raise AssertionError(path)
            except urllib.error.HTTPError as e:
                assert e.code == 404, path
        tunnelled = urllib.request.Request(base + "/", headers={"Host": "localhost:9999"})
        assert urllib.request.urlopen(tunnelled).status == 200
        for evil in ("evil.example.com", "evil.example.com:%d" % port, "localhost.evil.com:%d" % port):
            try:
                urllib.request.urlopen(urllib.request.Request(base + "/", headers={"Host": evil}))
                raise AssertionError(evil)
            except urllib.error.HTTPError as e:
                assert e.code == 421, evil
        req = urllib.request.Request(base + "/", headers={"Host": "evil.example.com"})
        try:
            urllib.request.urlopen(req); raise AssertionError("host")
        except urllib.error.HTTPError as e:
            assert e.code == 421
        try:
            urllib.request.urlopen(urllib.request.Request(base + "/", data=b"x")); raise AssertionError("post")
        except urllib.error.HTTPError as e:
            assert e.code == 405
    finally:
        srv.shutdown()


def test_refuses_public_bind(tmp_path, monkeypatch, capsys):
    cfg = _cfg(tmp_path, dashboard={"bind": "0.0.0.0", "port": 0})
    monkeypatch.setattr(dashboard.config, "load", lambda *a: cfg)
    assert dashboard.main([]) == 2


def test_mailer_and_ai_record_usage(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    cfg.env = {"RESEND_API_KEY": "re_x", "MAIL_FROM": "a@example.com", "MAIL_TO": "b@example.com", "OPENROUTER_API_KEY": "k"}

    class R:
        def __init__(self, code, data): self.status_code, self._d, self.text = code, data, json.dumps(data)
        def json(self): return self._d

    import httpx
    monkeypatch.setattr(httpx, "post", lambda url, **k: R(200, {"id": "e1"}) if "resend" in url else
                        R(200, {"model": "anthropic/claude-haiku-4.5", "choices": [{"message": {"content": "ok"}}],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20, "cost": 0.0005}}))
    mailer.send(cfg, "s", "<p>h</p>", purpose="alert")
    assert summarize.summarize(cfg, "report", "OK") == ("ok", None)
    sp = dashboard.collect(cfg)["spend"]
    assert sp["emails_by_purpose"] == {"alert": 1} and sp["ai_calls_month"] == 1 and sp["ai_month"] == 0.0005


def test_demo_data_renders(tmp_path):
    from logai import demo
    now = int(time.time())
    cfg = demo.seed(tmp_path, now)
    page = dashboard.render(dashboard.collect(cfg, now))
    assert "demo-server" in page and "api.example.com" in page and "KeyError" in page
    assert "Stale" not in page
