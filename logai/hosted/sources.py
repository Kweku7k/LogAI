"""Where logs come from, turned into one shape.

Every source produces events: {"ts": unix seconds, "status": HTTP status or None, "rec": dict or None}.
A request carries a status; an app log line carries rec = {"level", "msg", ...} in the shape
logai.handler writes (exc_type, exc_msg, where, traceback), so errors keep their file and line.

    render   pull Render's logs API every 5 minutes (any plan; API key + service id)
    railway  pull Railway's GraphQL API every 5 minutes (any plan; API token + service + environment)
    vercel   stream Vercel's runtime logs for the latest production deployment (any plan, including
             Hobby; Hobby keeps only an hour of logs, which is why logAi keeps the stream open)
    ingest   the app or a log drain posts to /ingest/<token> (anything: logai.handler over HTTP,
             a few lines of JS, Vercel Pro log drains, curl)
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from ..collectors import apps

KINDS = {
    "vercel": "Vercel",
    "railway": "Railway",
    "render": "Render",
    "ingest": "Any app (HTTP)",
}

_ERROR_LEVELS = {"error", "err", "fatal", "critical", "crit", "panic", "emerg", "alert"}
_ERRORISH = re.compile(r"\b(Traceback \(most recent call last\)|Unhandled|Uncaught|[A-Z]\w*(Error|Exception)\b)")
_PY_FRAME = re.compile(r'File "([^"]+)", line (\d+), in (\S+)')
_JS_FRAME = re.compile(r"at (?:(?P<func>[^\s(]+) )?\(?(?P<file>(?:/|[A-Za-z]:\\|file://|webpack://)[^():\s]+):(?P<line>\d+):\d+\)?")


def guess_where(text: str) -> dict | None:
    """The innermost own-code frame in a Python or JavaScript stack trace inside a log line."""
    py = [m for m in _PY_FRAME.finditer(text) if "site-packages" not in m.group(1) and "/lib/python" not in m.group(1)]
    if py:
        m = py[-1]
        return {"file": m.group(1), "line": int(m.group(2)), "func": m.group(3)}
    for m in _JS_FRAME.finditer(text):
        f = m.group("file")
        if "node_modules" in f or f.startswith("node:") or "/.next/server/chunks/" in f and "webpack-runtime" in f:
            continue
        return {"file": f.replace("file://", ""), "line": int(m.group("line")), "func": m.group("func") or "?"}
    return None


def record(message: str, level: str = "", ts: int | None = None) -> dict | None:
    """One log line -> a handler-shaped record, or None when it isn't an error."""
    msg = (message or "").strip()
    rec = apps.json_record(msg) if msg.startswith("{") else None
    if rec is not None and ("level" in rec or "exc_type" in rec):
        lvl = str(rec.get("level", "")).lower()
        if lvl not in _ERROR_LEVELS and not rec.get("exc_type"):
            return None
        rec = dict(rec, level="ERROR")
        rec.setdefault("msg", rec.get("message") or "")
        if not (rec.get("where") or {}).get("file") and rec.get("traceback"):
            where = guess_where(str(rec["traceback"]))
            if where:
                rec["where"] = where
        return rec
    lvl = (level or "").lower()
    if lvl not in _ERROR_LEVELS and not (lvl in ("", "stderr", "warning", "warn") and _ERRORISH.search(msg)):
        return None
    if lvl in ("warning", "warn") and not _ERRORISH.search(msg):
        return None
    lines = [ln for ln in msg.splitlines() if ln.strip()]
    # A Python traceback ends with the exception; a JavaScript stack starts with it.
    first = (lines[-1] if "Traceback (most recent call last)" in msg else lines[0] if lines else "")[:500]
    m = re.search(r"\b([A-Z]\w*(?:Error|Exception))\b:?\s*(.*)", first)
    rec = {"level": "ERROR", "msg": first}
    if m:
        rec["exc_type"], rec["exc_msg"] = m.group(1), m.group(2)[:300]
    where = guess_where(msg)
    if where:
        rec["where"] = where
    if "\n" in msg:
        rec["traceback"] = msg[-3000:]
    return rec


def _ts(value) -> int:
    if isinstance(value, (int, float)):
        return int(value / 1000) if value > 1e11 else int(value)
    try:
        return int(datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp())
    except ValueError:
        return int(datetime.now(timezone.utc).timestamp())


# ---------------------------------------------------------------- ingest (push)

def from_ingest(payload) -> list[dict]:
    """Anything posted to /ingest: logai.handler JSON, Vercel log drain entries, {level, message}."""
    items = payload if isinstance(payload, list) else [payload]
    events = []
    for it in items[:2000]:
        if isinstance(it, str):
            it = {"message": it}
        if not isinstance(it, dict):
            continue
        ts = _ts(it.get("timestamp") or it.get("ts") or it.get("time") or datetime.now(timezone.utc).isoformat())
        proxy = it.get("proxy") if isinstance(it.get("proxy"), dict) else {}
        status = proxy.get("statusCode") or it.get("statusCode") or it.get("status")
        if isinstance(status, int) and 100 <= status < 600 and (proxy or it.get("type") == "request"):
            events.append({"ts": ts, "status": status, "rec": None})
            if status < 500 or not it.get("message"):
                continue
        if "exc_type" in it or ("level" in it and "logger" in it):   # logai.handler's own JSON
            rec = record(json.dumps(it))
        else:
            msg = it.get("message") or it.get("msg") or ""
            lvl = it.get("level") or ("stderr" if it.get("type") == "stderr" else "")
            rec = record(str(msg), str(lvl))
        if rec:
            events.append({"ts": ts, "status": None, "rec": rec})
    return events


def from_lines(text: str) -> list[dict]:
    """A body of newline-delimited JSON (or plain lines)."""
    out = []
    for line in text.splitlines()[:5000]:
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"message": line})
    return out


# ---------------------------------------------------------------- Render (pull)

class _RenderCfg:
    def __init__(self, key: str, owner: str = ""):
        self._key, self._owner = key, owner

    def get(self, name, default=None):
        return self._owner if name == "render.owner_id" else default

    def secret(self, name):
        return self._key


def render_pull(key: str, conf: dict, state: dict, now: datetime, http=None) -> tuple[list[dict], dict]:
    from ..platforms import render
    cfg = _RenderCfg(key, conf.get("owner_id", ""))
    owner = state.get("owner") or render.owner_id(cfg, http)
    since = state.get("since")
    start = datetime.fromisoformat(since) if since else now - timedelta(minutes=15)
    start = max(start, now - timedelta(hours=6))
    entries, until = render.fetch(cfg, owner, conf["service_id"], start, now, http=http)
    events = []
    for e in entries:
        lb = render.labels(e)
        ts = _ts(e.get("timestamp"))
        if lb.get("type") == "request":
            code = str(lb.get("statusCode") or "")
            events.append({"ts": ts, "status": int(code) if code.isdigit() else None, "rec": None})
        elif lb.get("type") != "build":
            rec = record(str(e.get("message") or ""), str(lb.get("level") or ""))
            if rec:
                events.append({"ts": ts, "status": None, "rec": rec})
    return events, {"owner": owner, "since": until.isoformat()}


# ---------------------------------------------------------------- Railway (pull)

RAILWAY_API = "https://backboard.railway.com/graphql/v2"
_RW_LATEST = """query($s: String!, $e: String!) { serviceInstance(environmentId: $e, serviceId: $s) {
  latestDeployment { id status } } }"""
_RW_LOGS = """query($d: String!, $start: DateTime, $end: DateTime, $limit: Int) {
  deploymentLogs(deploymentId: $d, startDate: $start, endDate: $end, limit: $limit) {
    timestamp message attributes { key value } } }"""
_RW_HTTP = """query($d: String!, $anchor: String, $after: Int) {
  httpLogs(deploymentId: $d, anchorDate: $anchor, beforeLimit: 0, afterLimit: $after) {
    timestamp httpStatus } }"""


class PlatformError(RuntimeError):
    pass


def _gql(http, token: str, token_kind: str, query: str, variables: dict) -> dict:
    headers = {"Content-Type": "application/json", "User-Agent": "logai-hosted"}
    headers |= ({"Project-Access-Token": token} if token_kind == "project" else {"Authorization": f"Bearer {token}"})
    r = http.post(RAILWAY_API, json={"query": query, "variables": variables}, headers=headers, timeout=25)
    if r.status_code != 200:
        raise PlatformError(f"Railway API HTTP {r.status_code}: {r.text[:200].replace(token, '***')}")
    body = r.json()
    if body.get("errors"):
        raise PlatformError("Railway API: " + "; ".join(str(e.get("message"))[:200] for e in body["errors"][:3]))
    return body.get("data") or {}


def railway_pull(token: str, conf: dict, state: dict, now: datetime, http=None) -> tuple[list[dict], dict]:
    import httpx
    http = http or httpx
    kind = conf.get("token_kind", "account")
    latest = _gql(http, token, kind, _RW_LATEST, {"s": conf["service_id"], "e": conf["environment_id"]})
    dep = ((latest.get("serviceInstance") or {}).get("latestDeployment") or {}).get("id")
    if not dep:
        raise PlatformError("No deployment found for that service and environment")
    since = datetime.fromisoformat(state["since"]) if state.get("since") else now - timedelta(minutes=15)
    since = max(since, now - timedelta(hours=6))
    iso = since.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    events = []
    logs = _gql(http, token, kind, _RW_LOGS, {"d": dep, "start": iso,
                                               "end": now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                                               "limit": 1000}).get("deploymentLogs") or []
    newest = since
    for e in logs:
        ts = _ts(e.get("timestamp"))
        if ts <= since.timestamp():
            continue
        attrs = {a.get("key"): a.get("value") for a in e.get("attributes") or [] if isinstance(a, dict)}
        rec = record(str(e.get("message") or ""), str(attrs.get("level") or attrs.get("severity") or ""))
        if rec:
            events.append({"ts": ts, "status": None, "rec": rec})
        newest = max(newest, datetime.fromtimestamp(ts, timezone.utc))
    try:
        reqs = _gql(http, token, kind, _RW_HTTP, {"d": dep, "anchor": iso, "after": 1000}).get("httpLogs") or []
    except PlatformError:
        reqs = []  # HTTP logs exist only for services with a public domain
    for h in reqs:
        ts = _ts(h.get("timestamp"))
        if ts > since.timestamp():
            events.append({"ts": ts, "status": int(h.get("httpStatus") or 0) or None, "rec": None})
            newest = max(newest, datetime.fromtimestamp(ts, timezone.utc))
    return events, {"since": newest.isoformat(), "deployment": dep}


# ---------------------------------------------------------------- Vercel (stream)

VERCEL_API = "https://api.vercel.com"


def vercel_params(conf: dict) -> dict:
    return {"teamId": conf["team_id"]} if conf.get("team_id") else {}


def vercel_latest(http, token: str, conf: dict) -> str:
    r = http.get(f"{VERCEL_API}/v7/deployments", headers={"Authorization": f"Bearer {token}"}, timeout=20,
                 params={"projectId": conf["project"], "target": "production", "state": "READY", "limit": 5}
                 | vercel_params(conf))
    if r.status_code != 200:
        raise PlatformError(f"Vercel API HTTP {r.status_code}: {r.text[:200].replace(token, '***')}")
    deps = sorted(r.json().get("deployments") or [], key=lambda d: d.get("created") or d.get("createdAt") or 0)
    if not deps:
        raise PlatformError("No ready production deployment for that project")
    return deps[-1].get("uid") or deps[-1]["id"]


def from_vercel(entry: dict) -> list[dict]:
    """One runtime-log entry (GET /v1/projects/{p}/deployments/{d}/runtime-logs)."""
    ts = _ts(entry.get("timestampInMs") or entry.get("timestamp") or 0)
    events = []
    status = entry.get("responseStatusCode")
    if entry.get("source") == "request" and isinstance(status, int) and status > 0:
        events.append({"ts": ts, "status": status, "rec": None})
    rec = record(str(entry.get("message") or ""), str(entry.get("level") or ""))
    if rec:
        if entry.get("requestPath"):
            rec.setdefault("path", entry["requestPath"])
        events.append({"ts": ts, "status": None, "rec": rec})
    return events
