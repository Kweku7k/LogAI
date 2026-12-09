"""Render (render.com): pull a service's logs through Render's API every 5 minutes, for apps that
have no server of yours to read logs on.

    [render.services]
    api = "srv-abc123"         # name shown by logAi = Render service id (Dashboard -> service -> Settings)

Check the key and service ids with `python -m logai.platforms.render --check`.

RENDER_API_KEY goes in the monitor .env (Account Settings -> API Keys). The workspace id is found
by itself when the key sees one workspace; otherwise set [render] owner_id ("tea-..." or "usr-...").

Per sample and service this records requests, 4xx and 5xx (from Render's request logs) and the
app's error lines. Errors written by logai.handler (install(None) logs JSON to stdout) keep their
exception type and file:line; other lines at level error count by their message.
"""
from __future__ import annotations

import time
from collections import Counter
from datetime import datetime, timedelta, timezone

API = "https://api.render.com/v1"
PAGE = 100


def services(cfg) -> dict[str, str]:
    return {str(k): str(v) for k, v in (cfg.get("render.services") or {}).items() if v}


def configured(cfg) -> bool:
    return bool(services(cfg) and cfg.secret("RENDER_API_KEY"))


class RenderError(RuntimeError):
    pass


def _get(cfg, path: str, params: dict | list, http=None):
    """GET with the API key; retries once on 429/5xx. The key never appears in an error."""
    import httpx
    http = http or httpx
    key = cfg.secret("RENDER_API_KEY")
    if not key:
        raise RenderError("RENDER_API_KEY is not set in the monitor .env")
    last = ""
    for attempt in range(2):
        try:
            r = http.get(f"{API}{path}", params=params, timeout=20,
                         headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {str(exc).replace(key, '***')}"
            continue
        if r.status_code == 200:
            return r.json()
        last = f"Render API HTTP {r.status_code}: {r.text[:200].replace(key, '***')}"
        if r.status_code not in (429, 500, 502, 503):
            break
        if attempt == 0:
            time.sleep(min(float(r.headers.get("Retry-After", 2) or 2), 10))
    raise RenderError(last)


def owner_id(cfg, http=None) -> str:
    oid = str(cfg.get("render.owner_id", "") or "").strip()
    if oid:
        return oid
    owners = _get(cfg, "/owners", {"limit": 20}, http)
    ids = [o["owner"]["id"] for o in owners if isinstance(o, dict) and o.get("owner")]
    if len(ids) != 1:
        raise RenderError(f"The API key sees {len(ids)} workspaces: set [render] owner_id to one of {ids}")
    return ids[0]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def fetch(cfg, owner: str, resource: str, start: datetime, end: datetime, max_pages: int = 20,
          http=None) -> tuple[list[dict], datetime]:
    """Logs of one service from start to end, oldest first. Returns (entries, where to continue)."""
    entries: list[dict] = []
    params = {"ownerId": owner, "resource": resource, "direction": "forward", "limit": PAGE,
              "startTime": _iso(start), "endTime": _iso(end)}
    for _ in range(max_pages):
        page = _get(cfg, "/logs", params, http)
        entries += page.get("logs") or []
        if not page.get("hasMore"):
            return entries, end
        params = params | {"startTime": page["nextStartTime"], "endTime": page["nextEndTime"]}
    # Too much to read in one sample: carry on from the next page next time.
    return entries, datetime.fromisoformat(params["startTime"].replace("Z", "+00:00"))


def labels(entry: dict) -> dict[str, str]:
    return {lb.get("name"): lb.get("value") for lb in entry.get("labels") or [] if isinstance(lb, dict)}


_ERROR_LEVELS = {"error", "err", "fatal", "critical", "crit", "panic", "emerg", "alert"}


def summarize(entries: list[dict]) -> tuple[dict, list[dict]]:
    """Entries -> ({requests, status_4xx, status_5xx, errors, top_5xx}, error records for ingest)."""
    from ..collectors import apps
    out = {"requests": 0, "status_4xx": 0, "status_5xx": 0, "errors": 0}
    paths_5xx: Counter = Counter()
    records = []
    for e in entries:
        lb = labels(e)
        if lb.get("type") == "request":
            out["requests"] += 1
            code = str(lb.get("statusCode") or "")
            if code.startswith("5"):
                out["status_5xx"] += 1
                paths_5xx[f"{code} {lb.get('method') or '-'} {(lb.get('path') or '-').split('?', 1)[0][:120]}"] += 1
            elif code.startswith("4"):
                out["status_4xx"] += 1
            continue
        if lb.get("type") == "build":
            continue
        msg = str(e.get("message") or "")
        rec = apps.json_record(msg) if msg.startswith("{") else None
        if rec is None:
            level = str(lb.get("level") or "").lower()
            rec = {"level": "ERROR" if level in _ERROR_LEVELS else level.upper(), "msg": msg[:2000]}
        if str(rec.get("level", "")).upper() in ("ERROR", "CRITICAL"):
            out["errors"] += 1
            records.append(rec)
    out["top_5xx"] = [{"key": k, "count": c} for k, c in paths_5xx.most_common(5)]
    return out, records


def sample(cfg, conn, now: int, http=None) -> tuple[list[dict], list[dict], dict[str, str]]:
    """Every configured service: read logs since the last sample. Returns
    (per-service rows stored, newly seen errors, {service: API error})."""
    import json

    from .. import db, sample as sampler
    rows, new_errors, failures = [], [], {}
    if not configured(cfg):
        return rows, new_errors, failures
    now_dt = datetime.fromtimestamp(now, timezone.utc)
    try:
        owner = owner_id(cfg, http)
    except Exception as exc:  # noqa: BLE001
        return rows, new_errors, {name: str(exc) for name in services(cfg)}
    for name, sid in services(cfg).items():
        key = f"render:{sid}"
        state = db.get_state(conn, key) or {}
        start = (datetime.fromisoformat(state["since"]) if state.get("since")
                 else now_dt - timedelta(minutes=5))
        try:
            entries, cont = fetch(cfg, owner, sid, start, now_dt, http=http)
        except Exception as exc:  # noqa: BLE001
            failures[name] = str(exc)[:300]
            db.insert_platform_sample(conn, {"ts": now, "platform": "render", "service": name, "ok": 0,
                                             "detail": json.dumps({"error": str(exc)[:300]})})
            continue
        db.set_state(conn, key, {"since": cont.isoformat()})
        stats, records = summarize(entries)
        row = {"ts": now, "platform": "render", "service": name, "ok": 1, "requests": stats["requests"],
               "status_4xx": stats["status_4xx"], "status_5xx": stats["status_5xx"], "errors": stats["errors"],
               "detail": json.dumps({"top_5xx": stats["top_5xx"]})}
        db.insert_platform_sample(conn, row)
        rows.append(row)
        alert = bool((cfg.get("render") or {}).get("alert_new_errors", True))
        new_errors += sampler.ingest_errors(cfg, conn, name, records, now, alert=alert)
    return rows, new_errors, failures


def conditions(cfg, rows: list[dict], failures: dict[str, str], conn=None) -> dict[str, str]:
    """5xx spikes per service, and a Render API that keeps failing (two samples in a row)."""
    limit = int(cfg.get("render.status_5xx_per_sample", cfg.get("thresholds.nginx_5xx_per_sample", 25)))
    out = {}
    for r in rows:
        if r["status_5xx"] >= limit:
            out[f"render_5xx:{r['service']}"] = (f"Render {r['service']}: {r['status_5xx']} 5xx responses in the last "
                                                 f"5 minutes (of {r['requests']})")
    for name, err in failures.items():
        if conn is None:
            continue
        prev = conn.execute("SELECT ok FROM platform_samples WHERE platform='render' AND service=? "
                            "ORDER BY ts DESC LIMIT 1 OFFSET 1", (name,)).fetchone()
        if prev is not None and not prev[0]:
            out[f"render_api:{name}"] = f"Render API failing for {name}: {err}"
    return out


def main(argv=None) -> int:
    import argparse
    import sys

    from .. import config
    ap = argparse.ArgumentParser(description="Check the Render API key and the configured services.")
    ap.add_argument("--config")
    ap.add_argument("--env")
    ap.add_argument("--check", action="store_true", required=True)
    args = ap.parse_args(argv)
    cfg = config.load(args.config, args.env)
    if not cfg.secret("RENDER_API_KEY"):
        print("Set RENDER_API_KEY in the monitor .env.", file=sys.stderr)
        return 1
    try:
        owner = owner_id(cfg)
    except RenderError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"workspace {owner}")
    if not services(cfg):
        print("No services under [render.services] yet.")
    now = datetime.now(timezone.utc)
    ok = True
    for name, sid in services(cfg).items():
        try:
            entries, _ = fetch(cfg, owner, sid, now - timedelta(hours=1), now, max_pages=3)
            stats, _ = summarize(entries)
            print(f"{name} ({sid}): {len(entries)} log lines in the last hour, {stats['requests']} requests, "
                  f"{stats['status_5xx']} 5xx, {stats['errors']} errors")
        except RenderError as exc:
            ok = False
            print(f"{name} ({sid}): {exc}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
