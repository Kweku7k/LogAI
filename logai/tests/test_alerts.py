from logai import db, sample
from logai.config import Config


def _cfg():
    return Config(data={"host_label": "h", "environment": "sandbox", "thresholds": {}, "alerts": {"cooldown_minutes": 60}})


def _row(disk=50, active="active", restarts=0, avail=900):
    return {"disk_pct": disk, "disk_free_gb": 1, "mem_avail_mb": avail, "swap_pct": 0, "nginx_5xx": 0,
            "nginx_total": 10, "services": {"webapp": {"active": active, "sub": "x", "restarts": restarts}}}


def test_conditions():
    cfg = _cfg()
    assert sample.conditions(cfg, _row(), None) == {}
    c = sample.conditions(cfg, _row(disk=95, active="failed"), None)
    assert set(c) == {"disk", "service:webapp"}
    assert "restart:webapp" in sample.conditions(cfg, _row(restarts=2), _row(restarts=1))
    assert "memory" not in sample.conditions(cfg, _row(avail=30), _row(avail=500))  # needs 2 in a row
    assert "memory" in sample.conditions(cfg, _row(avail=30), _row(avail=40))


def test_cooldown_and_recovery(tmp_path):
    cfg = _cfg()
    conn = db.connect(str(tmp_path / "m.db"))
    sent = []
    send = lambda subj, body: sent.append(subj)  # noqa: E731
    active = {"disk": "Root disk at 95%"}
    sample.process_alerts(cfg, conn, active, 1000, send)
    sample.process_alerts(cfg, conn, active, 1300, send)        # within cooldown: silent
    sample.process_alerts(cfg, conn, active, 1000 + 3601, send)  # repeat after cooldown
    sample.process_alerts(cfg, conn, {}, 5000, send)             # cleared
    assert sent == ["[ALERT] [SANDBOX] h: Root disk at 95%", "[ALERT] [SANDBOX] h: Root disk at 95% (still ongoing)",
                    "[RESOLVED] [SANDBOX] h: Root disk at 95%"]


def test_failed_send_retries_next_sample(tmp_path):
    cfg = _cfg()
    conn = db.connect(str(tmp_path / "m.db"))
    def boom(subj, body):
        raise RuntimeError("resend down")
    sample.process_alerts(cfg, conn, {"disk": "x"}, 1000, boom)
    sent = []
    sample.process_alerts(cfg, conn, {"disk": "x"}, 1300, lambda s, b: sent.append(s))
    assert sent == ["[ALERT] [SANDBOX] h: x"]


def test_environment_label():
    assert Config(data={}).environment == "UNSET"
    assert Config(data={"environment": "sandbox"}).environment == "SANDBOX"
    # MONITOR_ENV in the monitor's .env wins over config.toml.
    cfg = Config(data={"host_label": "demo-host", "environment": "sandbox"}, env={"MONITOR_ENV": "prod"})
    assert cfg.server_name == "[PROD] demo-host"
