"""The hosted web app: accounts, sources, ingest, platform pulls, alerts and AI explanations.

Synthetic data only; no network (platform and AI calls go to fakes).
"""
import json
import re
import time
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("starlette")
from starlette.testclient import TestClient  # noqa: E402

from logai.hosted import crypto, pipeline, sources, worker  # noqa: E402
from logai.hosted.web import create_app  # noqa: E402

SECRET = "x" * 40
PY_TB = '''Traceback (most recent call last):
  File "/usr/lib/python3.12/site-packages/flask/app.py", line 880, in full_dispatch_request
    rv = self.dispatch_request()
  File "/app/shop/checkout.py", line 142, in add_item
    cart = session["cart_id"]
KeyError: 'cart_id\''''
JS_STACK = """TypeError: Cannot read properties of undefined (reading 'id')
    at getUser (/var/task/.next/server/app/api/user/route.js:17:23)
    at /var/task/node_modules/next/dist/server/base-server.js:900:12"""


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGAI_INSECURE_COOKIES", "1")
    return create_app(str(tmp_path / "h.db"), SECRET, run_worker=False)


def csrf(page: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


def signup(client, email="ama@example.com", pw="correct horse battery"):
    r = client.post("/signup", data={"email": email, "password": pw}, follow_redirects=True)
    assert r.status_code == 200
    return r


def test_signup_login_logout_and_validation(app):
    c = TestClient(app)
    assert "Create an account" in c.get("/").text
    assert "Use at least 10 characters" in c.post("/signup", data={"email": "a@example.com", "password": "short"}).text
    r = signup(c)
    assert "Add a source" in r.text and "Account created" in r.text
    assert "already an account" in TestClient(app).post(
        "/signup", data={"email": "AMA@example.com", "password": "another long one"}).text
    c.post("/logout", data={"csrf": csrf(c.get("/app/settings").text)})
    assert c.get("/app", follow_redirects=False).headers["location"] == "/login"
    bad = c.post("/login", data={"email": "ama@example.com", "password": "wrong password!"})
    assert "match an account" in bad.text
    ok = c.post("/login", data={"email": "ama@example.com", "password": "correct horse battery"}, follow_redirects=False)
    assert ok.status_code == 303 and "lsid" in ok.headers["set-cookie"] and "HttpOnly" in ok.headers["set-cookie"]


def test_login_is_rate_limited(app):
    c = TestClient(app)
    signup(TestClient(app))
    for _ in range(10):
        c.post("/login", data={"email": "ama@example.com", "password": "wrong password!"})
    r = c.post("/login", data={"email": "ama@example.com", "password": "correct horse battery"})
    assert "Too many failed attempts" in r.text


def test_forms_need_csrf_and_same_origin(app):
    c = TestClient(app)
    signup(c)
    page = c.get("/app/sources/new?kind=ingest").text
    r = c.post("/app/sources/new", data={"kind": "ingest", "name": "x"}, follow_redirects=False)
    assert "m=csrf" in r.headers["location"]
    r = c.post("/app/sources/new", data={"kind": "ingest", "name": "x", "csrf": csrf(page)},
               headers={"origin": "https://evil.example"}, follow_redirects=False)
    assert "m=csrf" in r.headers["location"]
    assert app.state.store.one("SELECT COUNT(*) AS n FROM sources")["n"] == 0
    h = c.get("/app/settings").headers
    assert "frame-ancestors 'none'" in h["content-security-policy"] and h["cache-control"] == "no-store"


def add_source(c, kind, **fields):
    page = c.get(f"/app/sources/new?kind={kind}").text
    r = c.post("/app/sources/new", data={"kind": kind, "csrf": csrf(page), **fields}, follow_redirects=True)
    assert "Source added" in r.text, r.text[:500]
    return r


def test_ingest_groups_errors_by_location_and_alerts_once(app):
    c = TestClient(app)
    signup(c)
    page = add_source(c, "ingest", name="shop").text
    url = re.search(r"https?://[^\s<]+/ingest/[\w-]+", page).group(0)
    path = url.split("testserver", 1)[1]
    sent = []
    pipeline_send = pipeline.send_telegram
    pipeline.send_telegram = lambda user, text, http=None: sent.append(text) or True
    try:
        handler_rec = {"level": "ERROR", "logger": "shop", "msg": "checkout failed", "exc_type": "KeyError",
                       "exc_msg": "'cart_id'", "traceback": PY_TB}
        r = c.post(path, json=handler_rec)
        assert r.json() == {"accepted": 1, "new_errors": 1}
        assert c.post(path, json=handler_rec).json()["new_errors"] == 0
        r = c.post(path, json=[{"level": "error", "message": JS_STACK},
                               {"level": "info", "message": "GET / 200"},
                               {"type": "request", "proxy": {"statusCode": 502, "path": "/api"}}])
        assert r.json()["new_errors"] == 1
    finally:
        pipeline.send_telegram = pipeline_send
    errs = app.state.store.all("SELECT * FROM errors ORDER BY id")
    assert errs[0]["location"] == "/app/shop/checkout.py:142 in add_item" and errs[0]["count"] == 2
    assert errs[1]["location"] == "/var/task/.next/server/app/api/user/route.js:17 in getUser"
    assert len(sent) == 2 and "checkout.py:142" in sent[0]
    overview = c.get("/app").text
    assert "route.js:17" in overview and "new error" in overview.lower()
    assert c.post("/ingest/nope", json={}).status_code == 404


def test_secrets_are_encrypted_and_sources_are_private(app, tmp_path):
    c = TestClient(app)
    signup(c)
    add_source(c, "vercel", name="site", token="vercel_tok_SECRET123456", project="site")
    raw = (tmp_path / "h.db").read_bytes()
    assert b"vercel_tok_SECRET123456" not in raw
    src = app.state.store.one("SELECT * FROM sources")
    assert crypto.unseal(src["secret"]) == "vercel_tok_SECRET123456"
    other = TestClient(app)
    signup(other, "kofi@example.com")
    assert "doesn't exist" in other.get(f"/app/sources/{src['id']}").text
    r = other.post(f"/app/sources/{src['id']}/delete", data={"csrf": csrf(other.get("/app/settings").text)},
                   follow_redirects=False)
    assert app.state.store.one("SELECT COUNT(*) AS n FROM sources")["n"] == 1 and "m=csrf" in r.headers["location"]


def test_record_parsing():
    r = sources.record(PY_TB, "error")
    assert r["exc_type"] == "KeyError" and r["exc_msg"] == "'cart_id'"
    assert r["where"] == {"file": "/app/shop/checkout.py", "line": 142, "func": "add_item"}
    j = sources.record(JS_STACK, "")
    assert j["exc_type"] == "TypeError" and j["where"]["line"] == 17
    assert sources.record("all good", "info") is None
    assert sources.record("Deprecated option", "warning") is None
    ev = sources.from_vercel({"source": "request", "responseStatusCode": 500, "timestampInMs": 1_700_000_000_000,
                              "level": "error", "message": JS_STACK, "requestPath": "/api/user"})
    assert [e["status"] for e in ev] == [500, None] and ev[1]["rec"]["path"] == "/api/user"


class FakeHTTP:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def post(self, url, **kw):
        self.calls.append((url, kw))
        return self.handler(url, kw)

    def get(self, url, **kw):
        self.calls.append((url, kw))
        return self.handler(url, kw)


class Resp:
    def __init__(self, status, body):
        self.status_code, self._body, self.text, self.headers = status, body, json.dumps(body), {}

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            import httpx
            raise httpx.HTTPStatusError("bad", request=None, response=self)


def test_railway_pull_reads_logs_and_http_status():
    now = datetime(2027, 1, 15, 8, 0, tzinfo=timezone.utc)
    t = lambda m: (now - timedelta(minutes=m)).isoformat().replace("+00:00", "Z")  # noqa: E731

    def handler(url, kw):
        q = kw["json"]["query"]
        assert kw["headers"]["Authorization"] == "Bearer rw_tok"
        if "latestDeployment" in q:
            return Resp(200, {"data": {"serviceInstance": {"latestDeployment": {"id": "dep1", "status": "SUCCESS"}}}})
        if "deploymentLogs" in q:
            return Resp(200, {"data": {"deploymentLogs": [
                {"timestamp": t(3), "message": PY_TB, "attributes": [{"key": "level", "value": "error"}]},
                {"timestamp": t(2), "message": "listening on 8080", "attributes": [{"key": "level", "value": "info"}]}]}})
        return Resp(200, {"data": {"httpLogs": [{"timestamp": t(2), "httpStatus": 200},
                                                {"timestamp": t(1), "httpStatus": 503}]}})
    events, state = sources.railway_pull("rw_tok", {"service_id": "s", "environment_id": "e"}, {}, now, http=FakeHTTP(handler))
    assert sorted(e["status"] for e in events if e["status"]) == [200, 503]
    assert [e["rec"]["where"]["line"] for e in events if e["rec"]] == [142]
    assert state["deployment"] == "dep1" and state["since"].startswith("2027-01-15T07:59")


def test_pull_failure_backs_off_hides_token_and_alerts_on_third(app):
    store = app.state.store
    uid = store.run("INSERT INTO users(email, pw, created_ts) VALUES ('a@example.com','x',0)")
    sid = store.run("INSERT INTO sources(user_id, kind, name, conf, secret, created_ts) VALUES (?,?,?,?,?,0)",
                    uid, "railway", "api", json.dumps({"service_id": "s", "environment_id": "e"}),
                    crypto.seal("rw_secret_token"))
    bad = FakeHTTP(lambda url, kw: Resp(401, {"error": "bad token rw_secret_token"}))
    for i in range(3):
        src = store.one("SELECT * FROM sources WHERE id=?", sid)
        out = worker.pull_one(store, src, http=bad, now=datetime.now(timezone.utc))
        assert "error" in out
    src = store.one("SELECT * FROM sources WHERE id=?", sid)
    assert src["fails"] == 3 and "rw_secret_token" not in src["last_error"] and "***" in src["last_error"]
    assert src["next_ts"] > time.time() + 1000
    assert store.one("SELECT kind FROM alerts")["kind"] == "source"


def test_spike_alerts_once_per_hour(app):
    store = app.state.store
    uid = store.run("INSERT INTO users(email, pw, created_ts) VALUES ('a@example.com','x',0)")
    sid = store.run("INSERT INTO sources(user_id, kind, name, conf, created_ts) VALUES (?,?,?,?,0)",
                    uid, "ingest", "api", json.dumps({"spike": 3}))
    src = store.one("SELECT * FROM sources WHERE id=?", sid)
    now = int(time.time())
    sent = []
    ev = [{"ts": now, "status": 500, "rec": None}] * 4
    pipeline.process(store, src, ev, notify=lambda u, t: sent.append(t) or True, explain=False)
    pipeline.process(store, src, ev, notify=lambda u, t: sent.append(t) or True, explain=False)
    assert len(sent) == 1 and "4 5xx" in sent[0]
    assert store.one("SELECT s5xx FROM stats")["s5xx"] == 8


def test_explain_uses_the_users_key_within_the_cap(app, monkeypatch):
    store = app.state.store
    uid = store.run("INSERT INTO users(email, pw, created_ts, ai_provider, ai_key) VALUES ('a@example.com','x',0,?,?)",
                    "anthropic", crypto.seal("sk-ant-user-key"))
    user = store.one("SELECT * FROM users WHERE id=?", uid)
    seen = {}

    def handler(url, kw):
        seen["url"], seen["headers"], seen["body"] = url, kw["headers"], kw["json"]
        return Resp(200, {"content": [{"type": "text", "text": "session['cart_id'] is missing; use .get()."}]})
    err = {"message": "KeyError: 'cart_id' password=hunter2", "location": "shop/checkout.py:142 in add_item", "traceback": ""}
    text = pipeline.explain_error(store, user, err, http=FakeHTTP(handler))
    assert "cart_id" in text and seen["url"].startswith("https://api.anthropic.com/")
    assert seen["headers"]["x-api-key"] == "sk-ant-user-key" and seen["body"]["model"] == "claude-haiku-5-5"
    assert "hunter2" not in json.dumps(seen["body"])
    monkeypatch.setattr(pipeline, "AI_DAILY_CAP", 1)
    assert pipeline.explain_error(store, user, err, http=FakeHTTP(handler)) == ""


def test_landing_page_static_files_and_csp(app):
    c = TestClient(app)
    r = c.get("/")
    assert "One line that matters" in r.text and 'class="belt"' in r.text and "/static/landing.js" in r.text
    assert r.text.count('class="card ') == r.text.count('class="code"') == 6
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "font-src 'self'" in csp and "unsafe-eval" not in csp
    for path in ("/static/theme.css", "/static/landing.css", "/static/landing.js", "/static/fonts/inter-var.woff2"):
        s = c.get(path)
        assert s.status_code == 200 and "max-age" in s.headers["cache-control"], path
    assert c.get("/static/../web.py").status_code == 404
