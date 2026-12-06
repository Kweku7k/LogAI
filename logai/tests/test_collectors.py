from datetime import datetime, timezone

from logai import logs
from logai.collectors import apps, nginx, services, system

UTC = timezone.utc
TS = datetime(2026, 11, 22, 12, tzinfo=UTC)


def test_uwsgi_requests_tracebacks_and_events():
    lines = [
        "[pid: 1|app: 0|req: 1/1] 1.2.3.4 () {4 vars in 9 bytes} [Sun Nov 22 11:29:59 2026] GET /a?x=1 => generated 1 bytes in 1 msecs (HTTP/1.1 502) 2 headers in 9 bytes (1 switches on core 0)",
        "Traceback (most recent call last):",
        '  File "/x.py", line 1, in f',
        "KeyError: 'user_id'",
        "[pid: 1|app: 0|req: 2/2] 1.2.3.4 () {4 vars in 9 bytes} [Sun Nov 22 11:30:00 2026] GET / => generated 1 bytes in 1 msecs (HTTP/1.1 200) 2 headers in 9 bytes (1 switches on core 0)",
        "Sun Nov 22 11:31:00 2026 - *** HARAKIRI ON WORKER 1 (pid: 5, try: 1) ***",
        "ERROR:root:payment webhook rejected",
    ]
    r = apps.parse(((TS, l) for l in lines), "uwsgi")
    assert r["requests"] == 2 and r["statuses"] == {"5xx": 1, "2xx": 1}
    assert len(r["tracebacks"]) == 1 and r["tracebacks"][0][1] == "KeyError: 'user_id'"
    assert r["events"]["harakiri"] == 1
    msgs = [m for _, m in r["errors"]]
    assert "HTTP 502 GET /a" in msgs and any("payment webhook rejected" in m for m in msgs)


def test_celery_levels_and_failures():
    lines = [
        "[2026-11-22 12:41:44,974: ERROR/ForkPoolWorker-2] Task q.t[1] raised unexpected: OperationalError('x')",
        "[2026-11-22 12:42:00,000: INFO/MainProcess] celery@h ready.",
    ]
    r = apps.parse(((TS, l) for l in lines), "celery")
    assert r["levels"] == {"ERROR": 1, "INFO": 1}
    assert r["events"]["task_failures"] == 1 and r["events"]["starts"] == 1


def test_uwsgi_and_celery_timestamps():
    assert logs.uwsgi_parser(UTC)("[pid: 1|app: 0|req: 1/1] 1.2.3.4 () {4 vars} [Wed Dec  3 05:11:44 2026] GET /") == datetime(2026, 12, 3, 5, 11, 44, tzinfo=UTC)
    assert logs.celery_parser(UTC)("[2026-12-03 05:11:44,952: INFO/MainProcess] x") == datetime(2026, 12, 3, 5, 11, 44, tzinfo=UTC)
    assert logs.uwsgi_parser(UTC)("Mon Nov 23 02:11:45 2026 - *** HARAKIRI ON WORKER 3 ***") == datetime(2026, 11, 23, 2, 11, 45, tzinfo=UTC)
    assert logs.uwsgi_parser(UTC)("plain print line") is None

def test_services_history_ignores_counter_reset():
    def s(n):
        return {"services": {"webapp": {"active": "active" if n is not None else "failed", "restarts": n or 0}}}
    hist = services.history([s(2), s(3), s(None), s(0), s(1)], ["webapp"])
    assert hist["webapp"] == {"restarts_24h": 2, "samples_not_active": 1}


def test_parse_systemctl_show():
    out = "Id=webapp.service\nActiveState=failed\nSubState=failed\nNRestarts=5\n\nId=ssh.service\nActiveState=active\nSubState=running\nNRestarts=[not set]\n"
    u = services.parse_show(out)
    assert u["webapp"]["active"] == "failed" and u["webapp"]["restarts"] == 5 and u["ssh"]["restarts"] == 0


def test_oom_parsing_prefers_killed_lines():
    text = ("kernel: oom-kill:constraint=X,task=gunicorn,pid=1,uid=0\n"
            "kernel: Out of memory: Killed process 1 (gunicorn) total-vm:1kB\n")
    assert [k["process"] for k in system.oom_kills(text)] == ["gunicorn"]
    assert [k["process"] for k in system.oom_kills("kernel: oom-kill:constraint=X,task=uwsgi,pid=2\n")] == ["uwsgi"]


def _acc(status):
    return f'1.2.3.4 - - [22/Nov/2026:09:01:12 +0000] "GET / HTTP/1.1" {status} 1 "-" "ua"\n'


def test_nginx_incremental_counter_handles_rotation(tmp_path):
    p = tmp_path / "access.log"
    p.write_text(_acc(200))
    t, e, st = nginx.count_new(str(p), None)
    assert (t, e) == (0, 0)  # first run starts at the end
    with open(p, "a") as f:
        f.write(_acc(502) + _acc(200) + '1.2.3.4 - - [22/Nov/2026:09:01:12 +0000] "GET / HT')  # partial line
    t, e, st = nginx.count_new(str(p), st)
    assert (t, e) == (2, 1)
    with open(p, "a") as f:
        f.write('TP/1.1" 500 1 "-" "ua"\n')
    p.rename(tmp_path / "access.log.1")  # logrotate
    (tmp_path / "access.log").write_text(_acc(503))
    t, e, st = nginx.count_new(str(p), st)
    assert (t, e) == (2, 2)  # finished the old file's partial line + the new file


def test_nginx_access_parse():
    lines = [(TS, _acc(200)), (TS, _acc(502)), (TS, 'bad line')]
    r = nginx.parse_access(lines, lambda s: s)
    assert r["requests"] == 2 and r["pct_5xx"] == 50.0 and r["top_5xx"][0]["key"] == "502 GET /"
