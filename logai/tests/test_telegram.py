import httpx
import pytest

from logai import dashboard, db, notify, sample, telegram
from logai.config import Config

TOKEN = "123456:SECRET-token-value"


def _cfg(tmp_path, **env):
    return Config(data={"host_label": "h", "environment": "prod", "db_path": str(tmp_path / "m.db"),
                        "alerts": {"cooldown_minutes": 60}}, env=env)


class _Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._body = body if body is not None else {"ok": True, "result": {"message_id": 7}}
        self.headers = {"content-type": "application/json"}
        self.text = str(self._body)

    def json(self):
        return self._body


@pytest.fixture
def posts(monkeypatch):
    calls = []

    def fake_post(url, json=None, **kw):
        calls.append((url, json))
        return _Resp()
    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(telegram.time, "sleep", lambda s: None)
    return calls


def test_not_configured_without_both_secrets(tmp_path):
    assert not telegram.configured(_cfg(tmp_path))
    assert not telegram.configured(_cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN))
    assert telegram.configured(_cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="-100"))


def test_send_posts_html_and_records_usage(tmp_path, posts):
    cfg = _cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="-100")
    assert telegram.send(cfg, "<b>hi</b>") == 7
    url, payload = posts[0]
    assert url.endswith(f"/bot{TOKEN}/sendMessage")
    assert payload["chat_id"] == "-100" and payload["parse_mode"] == "HTML"
    conn = db.connect(cfg.get("db_path"))
    assert tuple(conn.execute("SELECT kind, purpose, ok FROM usage").fetchone()) == ("telegram", "alert", 1)


def test_errors_never_contain_the_token(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="-100")
    monkeypatch.setattr(telegram.time, "sleep", lambda s: None)

    def boom(url, **kw):
        raise httpx.ConnectError(f"could not reach {url}")
    monkeypatch.setattr(httpx, "post", boom)
    with pytest.raises(RuntimeError) as e:
        telegram.send(cfg, "x")
    assert TOKEN not in str(e.value) and "***" in str(e.value)


def test_alert_text_escapes_and_redacts(tmp_path):
    cfg = _cfg(tmp_path)
    text = telegram.alert_text(cfg, "[ALERT] [PROD] h: <script> down", "password=hunter2 & more")
    assert text.startswith("🔴 <b>[ALERT] [PROD] h: &lt;script&gt; down</b>")
    assert "hunter2" not in text and "&amp;" in text
    assert telegram.alert_text(cfg, "[RESOLVED] x", "y").startswith("🟢")


def test_report_text_lists_findings_and_summary(tmp_path):
    cfg = _cfg(tmp_path)
    findings = [{"level": "critical", "area": "disk", "message": "Root disk at 95%"}] + \
               [{"level": "warning", "area": "app", "message": f"w{i}"} for i in range(14)]
    text = telegram.report_text(cfg, "[CRIT] [PROD] h daily report", findings, "## Summary\n**Disk** is *full*.")
    assert text.startswith("🔴 <b>[CRIT]")
    assert "🔴 <b>disk</b>: Root disk at 95%" in text
    assert "…and 3 more" in text
    assert "Disk is full." in text and "**" not in text
    assert len(text) <= telegram.LIMIT


def test_message_is_clipped_to_telegram_limit(tmp_path, posts):
    cfg = _cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="1")
    telegram.send(cfg, "x" * 10000)
    assert len(posts[0][1]["text"]) == telegram.LIMIT


def test_notify_needs_a_channel(tmp_path):
    with pytest.raises(RuntimeError, match="No alert channel"):
        notify.alert(_cfg(tmp_path), "[ALERT] x", "y")


def test_notify_telegram_only(tmp_path, posts):
    cfg = _cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="1")
    assert notify.alert(cfg, "[ALERT] x", "y") == ["telegram"]


def test_notify_one_channel_down_still_delivers(tmp_path, monkeypatch, posts):
    cfg = _cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="1", RESEND_API_KEY="re_x",
               MAIL_FROM="a@example.com", MAIL_TO="b@example.com")

    def resend_down(*a, **kw):
        raise RuntimeError("Resend HTTP 500")
    monkeypatch.setattr(notify.mailer, "send", resend_down)
    assert notify.alert(cfg, "[ALERT] x", "y") == ["telegram"]


def test_sampler_alerts_go_to_telegram(tmp_path, posts):
    cfg = _cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="1")
    conn = db.connect(cfg.get("db_path"))
    sent = sample.process_alerts(cfg, conn, {"disk": "Root disk at 95%"}, 1000)
    assert sent == [("alert", "disk", "Root disk at 95%")]
    assert "Root disk at 95%" in posts[0][1]["text"]


def test_dashboard_counts_telegram_apart_from_email(tmp_path, posts):
    cfg = _cfg(tmp_path, TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="1")
    telegram.send(cfg, "x")
    import time
    conn = db.connect(cfg.get("db_path"))
    sp = dashboard.spend(conn, time.time())
    assert sp["telegram_month"] == 1 and sp["emails_month"] == 0
    assert sum(d["emails"] for d in sp["daily"]) == 0
