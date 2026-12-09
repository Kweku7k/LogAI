import importlib.util
import json
import logging
import sys
from datetime import datetime, timezone

from logai import db, handler, sample
from logai.collectors import apps
from logai.config import Config
from logai.context import Context

APP = """\
def add_item(cart, item):
    total = cart["total"]
    return cart["cart_id"], total + item
"""


def _project(tmp_path):
    proj = tmp_path / "proj"
    (proj / "app").mkdir(parents=True)
    (proj / "app" / "checkout.py").write_text(APP)
    spec = importlib.util.spec_from_file_location("checkout_under_test", proj / "app" / "checkout.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return proj, mod


def _log_error(proj, mod, out, **extra):
    log = logging.getLogger(f"test.{out.name}")
    log.propagate = False
    h = handler.LogAIHandler(str(out), root=str(proj))
    log.addHandler(h)
    try:
        mod.add_item({"total": 1}, 2)
    except KeyError:
        log.exception("checkout failed", extra=extra)
    log.warning("slow request")
    log.info("ignored: below WARNING")
    h.close()
    log.removeHandler(h)
    return [json.loads(line) for line in out.read_text().splitlines()]


def test_handler_records_where_in_own_code(tmp_path):
    proj, mod = _project(tmp_path)
    recs = _log_error(proj, mod, tmp_path / "logs" / "app.jsonl", order_id=42)
    assert [r["level"] for r in recs] == ["ERROR", "WARNING"]
    err = recs[0]
    assert err["exc_type"] == "KeyError" and err["exc_msg"] == "'cart_id'"
    assert err["where"] == {"file": "app/checkout.py", "line": 3, "func": "add_item",
                            "code": 'return cart["cart_id"], total + item'}
    assert "Traceback (most recent call last)" in err["traceback"]
    assert err["extra"] == {"order_id": 42}
    assert datetime.fromisoformat(err["ts"]).tzinfo is not None


def test_json_app_in_daily_report(tmp_path):
    proj, mod = _project(tmp_path)
    out = tmp_path / "app.jsonl"
    _log_error(proj, mod, out)
    _log_error(proj, mod, out)
    cfg = Config(data={"apps": {"shop": {"path": str(out), "format": "json"}},
                       "logs": {"max_bytes_per_file": 10**8}})
    ctx = Context(cfg=cfg, now=datetime.now(timezone.utc))
    r = apps.collect(ctx)["shop"]
    assert r["level_counts"] == {"ERROR": 2, "WARNING": 2}
    assert r["error_count"] == 2 and r["traceback_count"] == 2
    g = r["error_groups"][0]
    assert g["count"] == 2 and g["sample"] == "KeyError: 'cart_id' (at app/checkout.py:3 in add_item)"
    assert "cart_id" in r["traceback_groups"][0]["traceback_tail"]


def test_sampler_alerts_once_per_new_error(tmp_path):
    proj, mod = _project(tmp_path)
    out = tmp_path / "app.jsonl"
    out.write_text("")
    cfg = Config(data={"host_label": "h", "environment": "prod", "alerts": {"cooldown_minutes": 60},
                       "apps": {"shop": {"path": str(out), "format": "json"}}})
    conn = db.connect(str(tmp_path / "m.db"))
    assert sample.record_app_errors(cfg, conn, 1000) == []   # first run starts at the end
    _log_error(proj, mod, out)
    new = sample.record_app_errors(cfg, conn, 1300)
    assert len(new) == 1 and new[0]["location"] == "app/checkout.py:3 in add_item"
    alerts = sample.error_conditions(cfg, new)
    (key, msg), = alerts.items()
    assert key.startswith("error:shop:")
    assert msg.startswith("New error in shop: KeyError: 'cart_id' (at app/checkout.py:3 in add_item)")
    assert "KeyError: 'cart_id'" in msg.splitlines()[-1]
    _log_error(proj, mod, out)
    assert sample.record_app_errors(cfg, conn, 1600) == []   # same error again: counted, not new
    assert conn.execute("SELECT count FROM app_errors").fetchone()[0] == 2


def test_alert_new_errors_can_be_turned_off(tmp_path):
    proj, mod = _project(tmp_path)
    out = tmp_path / "app.jsonl"
    out.write_text("")
    cfg = Config(data={"apps": {"shop": {"path": str(out), "format": "json", "alert_new_errors": False}}})
    conn = db.connect(str(tmp_path / "m.db"))
    sample.record_app_errors(cfg, conn, 1000)
    _log_error(proj, mod, out)
    new = sample.record_app_errors(cfg, conn, 1300)
    assert len(new) == 1 and sample.error_conditions(cfg, new) == {}


def test_stream_handler_writes_json_to_stdout(tmp_path, capsys):
    log = logging.getLogger("test.stream")
    log.propagate = False
    h = handler.install(None, root=str(tmp_path), catch_uncaught=False)
    logging.getLogger().removeHandler(h)
    log.addHandler(h)
    try:
        log.error("payment failed")
    finally:
        log.removeHandler(h)
    rec = json.loads(capsys.readouterr().out.strip())
    assert rec["level"] == "ERROR" and rec["msg"] == "payment failed"


def test_install_logs_uncaught_exceptions(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(sys, "excepthook", lambda *a: seen.append(a[0]))
    root = logging.getLogger()
    h = handler.install(str(tmp_path / "u.jsonl"), root=str(tmp_path))
    try:
        try:
            raise ValueError("boom")
        except ValueError:
            sys.excepthook(*sys.exc_info())
    finally:
        root.removeHandler(h)
        h.close()
    rec = json.loads((tmp_path / "u.jsonl").read_text().splitlines()[0])
    assert rec["level"] == "CRITICAL" and rec["exc_type"] == "ValueError" and seen == [ValueError]
