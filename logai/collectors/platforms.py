"""Hosted services (Render ...) for the daily report, from what the 5-minute sampler stored."""
from __future__ import annotations

import json
from collections import Counter


def collect(ctx) -> dict:
    """{service: {platform, requests, status_4xx, status_5xx, pct_5xx, errors, samples, failed_samples,
    top_5xx, error_groups}} over the report window. Empty when no platform is configured."""
    from .. import db
    from ..platforms import render

    if ctx.fixtures:
        return ctx.fixture_json("platforms.json", {}) or {}
    names = set(render.services(ctx.cfg))
    if not names:
        return {}
    conn = db.connect(ctx.cfg.get("db_path"))
    try:
        since, until = int(ctx.since.timestamp()), int(ctx.now.timestamp())
        out: dict = {}
        tops: dict[str, Counter] = {}
        for r in conn.execute("SELECT * FROM platform_samples WHERE ts>=? AND ts<=? ORDER BY ts", (since, until)):
            s = out.setdefault(r["service"], {"platform": r["platform"], "requests": 0, "status_4xx": 0,
                                              "status_5xx": 0, "errors": 0, "samples": 0, "failed_samples": 0})
            s["samples"] += 1
            if not r["ok"]:
                s["failed_samples"] += 1
                continue
            for k in ("requests", "status_4xx", "status_5xx", "errors"):
                s[k] += r[k] or 0
            for t in json.loads(r["detail"] or "{}").get("top_5xx", []):
                tops.setdefault(r["service"], Counter())[t["key"]] += t["count"]
        for name, s in out.items():
            s["pct_5xx"] = round(100 * s["status_5xx"] / s["requests"], 2) if s["requests"] else 0.0
            s["top_5xx"] = [{"key": ctx.clean(k), "count": c} for k, c in tops.get(name, Counter()).most_common(5)]
            s["error_groups"] = [
                {"count": e["count"], "message": e["message"], "location": e["location"],
                 "new": e["first_ts"] >= since}
                for e in conn.execute("SELECT * FROM app_errors WHERE app=? AND last_ts>=? ORDER BY count DESC "
                                      "LIMIT 10", (name, since))]
        for name in names - set(out):
            out[name] = {"platform": "render", "samples": 0, "missing": True}
        return out
    finally:
        conn.close()
