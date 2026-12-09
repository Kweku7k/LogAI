from datetime import datetime, timezone

from logai import db, sample
from logai.collectors import attacks
from logai.config import Config

UA = "Mozilla/5.0"


def _line(ip, target, status, agent=UA, size=120, method="GET"):
    return f'{ip} - - [22/Nov/2026:10:00:00 +0000] "{method} {target} HTTP/1.1" {status} {size} "-" "{agent}"'


def _cfg(**attacks_cfg):
    return Config(data={"host_label": "h", "environment": "prod", "attacks": attacks_cfg,
                        "alerts": {"cooldown_minutes": 60}})


def ident(s):
    return s


def test_classify():
    c = lambda *a, **k: attacks.classify(attacks.parse(_line(*a, **k)))  # noqa: E731
    assert c("203.0.113.1", "/.env", 404) == "probe"
    assert c("203.0.113.1", "/wp-login.php", 403) == "probe"
    assert c("203.0.113.1", "/index.php", 200) is None          # a PHP site serving its own pages
    assert c("203.0.113.1", "/item?id=1%20UNION%20SELECT%20password", 200) == "inject"
    assert c("203.0.113.1", "/../../etc/passwd", 400) == "inject"
    assert c("203.0.113.1", "/", 200, agent="sqlmap/1.8") == "tool"
    assert c("203.0.113.1", "/nope", 404) == "notfound"
    assert c("203.0.113.1", "/api", 429) == "throttled"
    assert c("203.0.113.1", "/", 200) is None


def test_parse_handles_escaped_quotes_and_missing_agent():
    r = attacks.parse('203.0.113.1 - - [22/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "a \\"b\\" c"')
    assert r["agent"] == 'a "b" c'
    r = attacks.parse('203.0.113.1 - - [22/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 -')
    assert r["agent"] == "" and r["bytes"] == 0


def test_detect_thresholds_and_skips():
    lines = [_line("203.0.113.9", p, 404) for p in ("/.env", "/.git/config", "/phpmyadmin/", "/wp-admin/")]
    lines += [_line("10.0.0.5", "/.env", 404)] * 10               # private: never counted
    lines += [_line("104.16.0.1", "/.env", 404)] * 10              # Cloudflare edge: visitor unknown
    lines += [_line("198.51.100.7", "/.env", 404)] * 10            # trusted below
    lines += [_line("203.0.113.10", "/.env", 404)] * 3             # under the probe threshold (4)
    found = attacks.detect(_cfg(trusted_ips=["198.51.100.0/24"]), lines, ident)
    assert [(e["ip"], e["kind"], e["count"]) for e in found] == [("203.0.113.9", "probe", 4)]
    assert found[0]["samples"][0] == "GET /.env → 404"


def test_thresholds_are_configurable():
    lines = [_line("203.0.113.9", "/.env", 404)] * 2
    assert attacks.detect(_cfg(), lines, ident) == []
    assert len(attacks.detect(_cfg(thresholds={"probe": 2}), lines, ident)) == 1


def test_only_configured_kinds_alert():
    events = [{"ip": "203.0.113.9", "kind": "probe", "label": "x", "count": 9, "samples": [], "agent": ""},
              {"ip": "203.0.113.8", "kind": "tool", "label": "Using an attack tool", "count": 3,
               "samples": ["GET / → 200"], "agent": "nikto"}]
    out = attacks.alert_conditions(_cfg(), events)
    assert list(out) == ["attack:tool:203.0.113.8"]
    assert "nikto" in out["attack:tool:203.0.113.8"]
    assert set(attacks.alert_conditions(_cfg(alert_kinds=["probe"]), events)) == {"attack:probe:203.0.113.9"}


def test_attack_alerts_never_send_resolved(tmp_path):
    cfg = _cfg()
    conn = db.connect(str(tmp_path / "m.db"))
    sent = []
    send = lambda subj, body: sent.append(subj)  # noqa: E731
    sample.process_alerts(cfg, conn, {"attack:tool:203.0.113.8": "Using an attack tool"}, 1000, send)
    sample.process_alerts(cfg, conn, {}, 1300, send)
    assert sent == ["[ALERT] [PROD] h: Using an attack tool"]


def test_record_attacks_reads_only_new_lines(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(_line("203.0.113.9", "/.env", 404) * 1 + "\n")
    cfg = Config(data={"logs": {"nginx_access": str(log)}, "attacks": {}})
    conn = db.connect(str(tmp_path / "m.db"))
    assert sample.record_attacks(cfg, conn, 1000) == []          # first run starts at the end
    with log.open("a") as f:
        f.write("".join(_line("203.0.113.9", "/wp-login.php", 404, agent="nuclei") + "\n" for _ in range(3)))
    found = sample.record_attacks(cfg, conn, 1300)
    assert {(e["kind"], e["count"]) for e in found} == {("tool", 3)}
    assert conn.execute("SELECT ip, kind, count FROM attacks").fetchall()[0][:] == ("203.0.113.9", "tool", 3)


def test_summarize_flags_sensitive_files_but_not_spa_fallbacks():
    ts = datetime(2026, 11, 22, 10, tzinfo=timezone.utc)
    lines = [(ts, _line("203.0.113.9", "/", 200, size=1500)),
             (ts, _line("203.0.113.9", "/.env", 200, size=1500)),       # same size as "/": SPA fallback
             (ts, _line("203.0.113.9", "/.git/config", 200, size=312)),  # a real file
             (ts, _line("203.0.113.9", "/wp-login.php", 404)),
             (ts, _line("203.0.113.9", "/x", 200, agent="nikto"))]
    r = attacks.summarize(_cfg(), lines, ident)
    assert [x["request"] for x in r["exposed"]] == ["GET /.git/config"]
    assert r["by_kind"]["probe"]["requests"] == 1 and r["by_kind"]["tool"]["requests"] == 1
    assert r["top_offenders"][0]["ip"] == "203.0.113.9"


def test_exposed_file_is_a_finding():
    from logai import severity
    cfg = _cfg()
    report = {"attacks": {"exposed": [{"request": "GET /.git/config", "status": 200, "bytes": 312}]}}
    status, findings = severity.evaluate(report, cfg)
    assert any(f["area"] == "security" and "/.git/config" in f["message"] for f in findings)


def test_daily_report_has_attacks_section():
    from pathlib import Path

    from logai import config, main, report
    from logai.context import Context

    fx = Path(__file__).parent / "fixtures"
    cfg = config.load(str(fx / "config.toml"), "/nonexistent")
    ctx = Context(cfg=cfg, now=datetime(2026, 11, 23, 7, tzinfo=timezone.utc), fixtures=fx)
    r = main.build(ctx)
    # /.env from both scanners; /wp-login.php once (the other one came from zgrab, a tool)
    assert r["attacks"]["by_kind"]["probe"]["requests"] == 3
    assert r["attacks"]["by_kind"]["tool"]["requests"] == 2
    assert [x["request"] for x in r["attacks"]["exposed"]] == ["GET /.git/config"]
    assert any("/.git/config" in f["message"] for f in r["findings"])
    assert "## Attacks (nginx)" in report.build(r)
