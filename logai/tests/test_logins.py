import json
import os
import time
from datetime import datetime, timedelta, timezone

from logai import dashboard, db, logs, sample
from logai.collectors import auth
from logai.config import Config
from logai.redact import redact

LINES = [
    "2026-12-06T09:00:00.000000+00:00 h sshd[1]: Accepted publickey for deploy from 198.51.100.10 port 5 ssh2: ED25519 SHA256:x",
    "2026-12-06T09:00:05.000000+00:00 h sshd[2]: Failed password for root from 203.0.113.4 port 6 ssh2",
    "2026-12-06T09:00:06.000000+00:00 h sshd[3]: Failed password for invalid user admin from 203.0.113.4 port 7 ssh2",
    "2026-12-06T09:00:07.000000+00:00 h sshd[4]: Failed password for root from 203.0.113.5 port 8 ssh2",
    "2026-12-06T09:01:00.000000+00:00 h sudo:   deploy : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/env PGPASSWORD=hunter2 psql",
    "2026-12-06T09:02:00.000000+00:00 h sudo:   eve : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
    "2026-12-06T09:03:00.000000+00:00 h useradd[9]: new user: name=backdoor, UID=1002",
]


def test_read_new_follows_appends_and_rotation(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text("old line\n")
    lines, st = logs.read_new(str(p), None)
    assert lines == []                                # first run: no history
    with open(p, "a") as f:
        f.write("one\ntwo\npart")
    lines, st = logs.read_new(str(p), st)
    assert lines == ["one", "two"]                    # partial line waits
    with open(p, "a") as f:
        f.write("ial\n")
    os.rename(p, str(p) + ".1")                       # rotation
    p.write_text("new\n")
    lines, st = logs.read_new(str(p), st)
    assert lines == ["partial", "new"]


def test_events_parse_and_redact():
    ev = auth.events(LINES, timezone.utc, 2026, redact)
    kinds = [e["kind"] for e in ev]
    assert kinds == ["ssh", "sudo", "sudo_fail", "new_user", "failed"]
    assert ev[0]["user"] == "deploy" and ev[0]["ip"] == "198.51.100.10" and ev[0]["method"] == "publickey"
    assert "hunter2" not in ev[1]["detail"]
    failed = json.loads(ev[-1]["detail"])
    assert failed["count"] == 3 and failed["ips"] == {"203.0.113.4": 2, "203.0.113.5": 1}


def _cfg(tmp_path, mode="new_ip"):
    return Config(data={"host_label": "h", "db_path": str(tmp_path / "m.db"), "reports_dir": str(tmp_path / "r"),
                        "logs": {"auth": str(tmp_path / "auth.log")}, "alerts": {"ssh_login": mode},
                        "services": {"names": []}})


def test_login_alerts_only_for_new_ips(tmp_path):
    cfg = _cfg(tmp_path)
    conn = db.connect(cfg.get("db_path"))
    first = [{"ts": 1000, "kind": "ssh", "user": "deploy", "ip": "198.51.100.10", "method": "publickey"}]
    db.insert_logins(conn, first)
    assert list(sample.login_conditions(cfg, conn, first)) == ["login:deploy@198.51.100.10"]
    again = [{"ts": 2000, "kind": "ssh", "user": "deploy", "ip": "198.51.100.10", "method": "publickey"}]
    db.insert_logins(conn, again)
    assert sample.login_conditions(cfg, conn, again) == {}
    assert len(sample.login_conditions(_cfg(tmp_path, "all"), conn, again)) == 1
    assert sample.login_conditions(_cfg(tmp_path, "off"), conn, first) == {}


def _recent(lines):
    """The same lines stamped an hour ago, so they stay inside the dashboard's 24-hour window."""
    hour = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H")
    return [line.replace("2026-12-06T09", hour, 1) for line in lines]


def test_sampler_records_logins_and_dashboard_shows_them(tmp_path):
    cfg = _cfg(tmp_path)
    log = tmp_path / "auth.log"
    log.write_text("")
    conn = db.connect(cfg.get("db_path"))
    assert sample.record_logins(cfg, conn) == []      # first run starts at the end
    log.write_text("\n".join(_recent(LINES)) + "\n")
    found = sample.record_logins(cfg, conn)
    conn.commit()
    assert len(found) == 5
    sent = []
    sample.process_alerts(cfg, conn, sample.login_conditions(cfg, conn, found), int(time.time()),
                          lambda subj, body: sent.append(subj))
    assert sent == ["[ALERT] [UNSET] h: SSH login: deploy from 198.51.100.10 (publickey, first login from this IP)"]
    sample.process_alerts(cfg, conn, {}, int(time.time()) + 300, lambda subj, body: sent.append(subj))
    assert len(sent) == 1                             # no [RESOLVED] for a login
    conn.commit(); conn.close()
    page = dashboard.render(dashboard.collect(cfg, time.time()))
    for text in ("Recent logins", "SSH login", "198.51.100.10", "sudo failed", "backdoor", "3 failed attempt(s)"):
        assert text in page, text
    assert "hunter2" not in page
