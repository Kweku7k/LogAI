import json
from datetime import datetime, timezone

import pytest

from logai import db, sample
from logai.collectors import platforms
from logai.config import Config
from logai.context import Context
from logai.platforms import render

KEY = "rnd_SECRETkey123456"
NOW = 1_800_000_000


def _req(code, path="/api/x", method="GET"):
    return {"id": f"r{code}{path}", "message": f"{method} {path} {code}", "timestamp": "2027-01-15T08:00:00Z",
            "labels": [{"name": "type", "value": "request"}, {"name": "statusCode", "value": str(code)},
                       {"name": "method", "value": method}, {"name": "path", "value": path}]}


def _app(message, level="info"):
    return {"id": message[:20], "message": message, "timestamp": "2027-01-15T08:00:01Z",
            "labels": [{"name": "type", "value": "app"}, {"name": "level", "value": level}]}


HANDLER_ERROR = json.dumps({"ts": "2027-01-15T08:00:01+00:00", "level": "ERROR", "msg": "checkout failed",
                            "exc_type": "KeyError", "exc_msg": "'cart_id'",
                            "where": {"file": "shop/checkout.py", "line": 142, "func": "add_item"},
                            "traceback": "Traceback (most recent call last):\nKeyError: 'cart_id'"})


class FakeAPI:
    """Serves /owners and paged /logs like Render's API."""

    def __init__(self, pages, owners=1, status=200):
        self.pages, self.owners, self.status, self.calls = list(pages), owners, status, []

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append((url, dict(params) if isinstance(params, dict) else params, headers))
        assert headers["Authorization"] == f"Bearer {KEY}"
        if self.status != 200:
            return _Resp(self.status, {"message": "nope"})
        if url.endswith("/owners"):
            return _Resp(200, [{"owner": {"id": f"tea-{i}", "name": "x", "email": "", "type": "team"}, "cursor": "c"}
                               for i in range(self.owners)])
        logs = self.pages.pop(0) if self.pages else []
        more = bool(self.pages)
        return _Resp(200, {"hasMore": more, "nextStartTime": "2027-01-15T08:02:00Z",
                           "nextEndTime": "2027-01-15T08:05:00Z", "logs": logs})


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body, self.headers = status, body, {}
        self.text = json.dumps(body)

    def json(self):
        return self._body


def _cfg(tmp_path, **render_cfg):
    return Config(data={"host_label": "h", "environment": "prod", "db_path": str(tmp_path / "m.db"),
                        "alerts": {"cooldown_minutes": 60},
                        "render": {"services": {"api": "srv-123"}, **render_cfg}},
                  env={"RENDER_API_KEY": KEY})


def test_summarize_counts_requests_and_errors():
    stats, records = render.summarize([_req(200), _req(404), _req(502, "/pay?token=x"), _req(500, "/pay"),
                                       _app("started"), _app("db down", "error"), _app(HANDLER_ERROR),
                                       {"message": "build ok", "labels": [{"name": "type", "value": "build"}]}])
    assert stats["requests"] == 4 and stats["status_4xx"] == 1 and stats["status_5xx"] == 2
    assert stats["errors"] == 2
    assert stats["top_5xx"][0]["key"] in ("502 GET /pay", "500 GET /pay")   # query string dropped
    assert records[1]["exc_type"] == "KeyError"


def test_sample_pages_stores_rows_and_finds_new_errors(tmp_path):
    cfg = _cfg(tmp_path)
    conn = db.connect(cfg.get("db_path"))
    api = FakeAPI([[_req(200)] * 3 + [_app(HANDLER_ERROR)], [_req(502)]])
    rows, new, failures = render.sample(cfg, conn, NOW, http=api)
    assert failures == {} and len(api.calls) == 3          # owners + 2 pages
    first = api.calls[1][1]
    assert first["ownerId"] == "tea-0" and first["resource"] == "srv-123" and first["direction"] == "forward"
    assert api.calls[2][1]["startTime"] == "2027-01-15T08:02:00Z"   # followed the cursor
    assert rows[0]["requests"] == 4 and rows[0]["status_5xx"] == 1 and rows[0]["errors"] == 1
    assert [e["location"] for e in new] == ["shop/checkout.py:142 in add_item"]
    assert db.get_state(conn, "render:srv-123")["since"] == "2027-01-15T08:00:00+00:00"
    # The same error again is counted, not new.
    _, new, _ = render.sample(cfg, conn, NOW + 300, http=FakeAPI([[_app(HANDLER_ERROR)]]))
    assert new == []


def test_api_key_never_in_errors_and_repeated_failure_alerts(tmp_path, monkeypatch):
    monkeypatch.setattr(render.time, "sleep", lambda s: None)
    cfg = _cfg(tmp_path, owner_id="tea-9")
    conn = db.connect(cfg.get("db_path"))
    rows, _, failures = render.sample(cfg, conn, NOW, http=FakeAPI([], status=401))
    assert KEY not in failures["api"] and "401" in failures["api"]
    assert render.conditions(cfg, rows, failures, conn) == {}        # one failure: not yet
    rows, _, failures = render.sample(cfg, conn, NOW + 300, http=FakeAPI([], status=401))
    assert list(render.conditions(cfg, rows, failures, conn)) == ["render_api:api"]


def test_several_workspaces_need_owner_id(tmp_path):
    cfg = _cfg(tmp_path)
    with pytest.raises(render.RenderError, match="owner_id"):
        render.owner_id(cfg, http=FakeAPI([], owners=2))


def test_5xx_spike_alerts_and_resolves(tmp_path):
    cfg = _cfg(tmp_path, status_5xx_per_sample=2)
    conn = db.connect(cfg.get("db_path"))
    rows, _, _ = render.sample(cfg, conn, NOW, http=FakeAPI([[_req(500), _req(503)]]))
    active = render.conditions(cfg, rows, {}, conn)
    assert active == {"render_5xx:api": "Render api: 2 5xx responses in the last 5 minutes (of 2)"}
    sent = []
    sample.process_alerts(cfg, conn, active, NOW, lambda s, b: sent.append(s))
    sample.process_alerts(cfg, conn, {}, NOW + 300, lambda s, b: sent.append(s))
    assert sent[1].startswith("[RESOLVED]")


def test_daily_report_section(tmp_path):
    cfg = _cfg(tmp_path)
    conn = db.connect(cfg.get("db_path"))
    render.sample(cfg, conn, NOW, http=FakeAPI([[_req(200), _req(500, "/pay"), _app(HANDLER_ERROR)]]))
    conn.commit()
    ctx = Context(cfg=cfg, now=datetime.fromtimestamp(NOW + 60, timezone.utc))
    r = platforms.collect(ctx)["api"]
    assert r["requests"] == 2 and r["status_5xx"] == 1 and r["pct_5xx"] == 50.0
    assert r["error_groups"][0]["location"] == "shop/checkout.py:142 in add_item" and r["error_groups"][0]["new"]
    from logai import severity
    _, findings = severity.evaluate({"platforms": {"api": r}}, cfg)
    assert any("Render api: 50.0% of 2 requests were 5xx" in f["message"] for f in findings)


def test_nothing_happens_without_config(tmp_path):
    cfg = Config(data={"db_path": str(tmp_path / "m.db")})
    assert render.sample(cfg, db.connect(cfg.get("db_path")), NOW) == ([], [], {})
