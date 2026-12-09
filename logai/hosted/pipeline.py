"""Events in, errors and alerts out: the same rules for every source.

- Errors are grouped by source + exception type (or message shape) + file:line. The first time a
  group appears, the user gets a Telegram alert, with a short AI explanation when they saved a key.
- A 5-minute bucket with at least `spike` 5xx responses (default 20) alerts once per hour.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import time
from datetime import datetime, timezone

from .. import aggregate, redact
from ..collectors import apps
from . import crypto

AI_DAILY_CAP = int(os.environ.get("LOGAI_AI_DAILY_CAP", "40"))
PROVIDERS = {
    "openrouter": ("OpenRouter", "anthropic/claude-haiku-4.5"),
    "anthropic": ("Anthropic", "claude-haiku-5-5"),
    "openai": ("OpenAI", "gpt-4o-mini"),
}


def clean(text: str) -> str:
    return redact.redact(text or "")


def process(store, src: dict, events: list[dict], notify=None, explain=None) -> dict:
    """Store events for one source; alert on new error groups and 5xx spikes. Returns counts."""
    notify = notify or send_telegram
    explain = explain if explain is not None else explain_error
    buckets: dict[int, dict] = {}
    groups: dict[str, dict] = {}
    for ev in events:
        b = buckets.setdefault(ev["ts"] - ev["ts"] % 300, {"requests": 0, "s4xx": 0, "s5xx": 0, "errors": 0})
        st = ev.get("status")
        if st:
            b["requests"] += 1
            if st >= 500:
                b["s5xx"] += 1
            elif st >= 400:
                b["s4xx"] += 1
        rec = ev.get("rec")
        if rec:
            b["errors"] += 1
            where = apps.location(rec)
            kind = rec.get("exc_type") or aggregate.signature(str(rec.get("msg", "")))[:120]
            fp = hashlib.sha256(f"{kind}|{where}".encode()).hexdigest()[:16]
            g = groups.setdefault(fp, {"fp": fp, "source_id": src["id"], "ts": ev["ts"], "count": 0, "location": where,
                                       "message": clean(apps.error_message(rec))[:500],
                                       "traceback": clean(str(rec.get("traceback") or ""))[-3000:]})
            g["count"] += 1
            g["ts"] = max(g["ts"], ev["ts"])
    with store.tx():
        for ts, b in buckets.items():
            store.add_stats(src["id"], ts, **b)
        new = [g for g in groups.values() if store.upsert_error(src["id"], g)]
    user = store.one("SELECT * FROM users WHERE id=?", src["user_id"])
    for g in new[:5]:
        what = g["message"]
        if g["location"] and what.endswith(f" (at {g['location']})"):
            what = what[: -len(f" (at {g['location']})")]
        text = f"New error in <b>{html.escape(src['name'])}</b>\n<code>{html.escape(what[:400])}</code>"
        if g["location"]:
            text += f"\nat <code>{html.escape(g['location'])}</code>"
        note = explain(store, user, g) if explain else ""
        if note:
            text += "\n\n" + html.escape(note[:1200])
        ok = notify(user, text)
        store.add_alert(user["id"], src["id"], "error", g["message"], ok)
    if len(new) > 5:
        notify(user, f"…and {len(new) - 5} more new errors in <b>{html.escape(src['name'])}</b>.")
    spike = int((json.loads(src.get("conf") or "{}")).get("spike") or 20)
    worst = max((b["s5xx"] for b in buckets.values()), default=0)
    if worst >= spike and not store.recent_alert(src["id"], "spike", 3600):
        msg = f"{worst} 5xx responses in 5 minutes on {src['name']}"
        ok = notify(user, f"<b>{html.escape(msg)}</b>")
        store.add_alert(user["id"], src["id"], "spike", msg, ok)
    return {"events": len(events), "new_errors": len(new), "requests": sum(b["requests"] for b in buckets.values())}


# ---------------------------------------------------------------- Telegram (the user's own bot)

def send_telegram(user: dict | None, text_html: str, http=None) -> bool:
    if not user or not user.get("tg_chat"):
        return False
    token = crypto.unseal(user.get("tg_token"))
    if not token:
        return False
    import httpx
    http = http or httpx
    try:
        r = http.post(f"https://api.telegram.org/bot{token}/sendMessage", timeout=15,
                      json={"chat_id": user["tg_chat"], "text": text_html[:4000], "parse_mode": "HTML",
                            "disable_web_page_preview": True})
        return r.status_code == 200
    except Exception:  # noqa: BLE001 - an alert channel must never break ingestion
        return False


# ---------------------------------------------------------------- AI (the user's own key)

PROMPT = ("You help a developer fix an error from their app's production logs. In under 120 words: "
          "what went wrong, the most likely cause, and the fix. Name the file and line if given. "
          "Plain text, no headings.")


def _ai_call(provider: str, model: str, key: str, content: str, http=None) -> str:
    import httpx
    http = http or httpx
    if provider == "anthropic":
        r = http.post("https://api.anthropic.com/v1/messages", timeout=45,
                      headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                      json={"model": model, "max_tokens": 400, "system": PROMPT,
                            "messages": [{"role": "user", "content": content}]})
        r.raise_for_status()
        return "".join(b.get("text", "") for b in r.json().get("content") or [] if b.get("type") == "text").strip()
    url = ("https://openrouter.ai/api/v1/chat/completions" if provider == "openrouter"
           else "https://api.openai.com/v1/chat/completions")
    r = http.post(url, timeout=45, headers={"Authorization": f"Bearer {key}", "X-Title": "logAi"},
                  json={"model": model, "max_tokens": 400,
                        "messages": [{"role": "system", "content": PROMPT}, {"role": "user", "content": content}]})
    r.raise_for_status()
    return (r.json()["choices"][0]["message"]["content"] or "").strip()


def explain_error(store, user: dict | None, err: dict, http=None) -> str:
    """Explain one error group with the user's key, within their daily cap. Empty when not possible."""
    if not user or not user.get("ai_key") or user.get("ai_provider") not in PROVIDERS:
        return ""
    key = crypto.unseal(user["ai_key"])
    if not key:
        return ""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    calls = user["ai_calls"] if user.get("ai_day") == today else 0
    if calls >= AI_DAILY_CAP:
        return ""
    store.run("UPDATE users SET ai_day=?, ai_calls=? WHERE id=?", today, calls + 1, user["id"])
    user["ai_day"], user["ai_calls"] = today, calls + 1
    content = f"Error: {err['message']}\nWhere: {err.get('location') or 'unknown'}\n"
    if err.get("traceback"):
        content += f"Traceback (redacted):\n{err['traceback'][-2000:]}\n"
    model = user.get("ai_model") or PROVIDERS[user["ai_provider"]][1]
    try:
        text = _ai_call(user["ai_provider"], model, key, clean(content), http)
    except Exception as exc:  # noqa: BLE001
        return f"(AI explanation failed: {type(exc).__name__}{_status(exc)})"
    if text and err.get("fp") and err.get("source_id"):
        store.run("UPDATE errors SET explained=? WHERE source_id=? AND fp=?", text[:4000], err["source_id"], err["fp"])
    return text


def _status(exc) -> str:
    resp = getattr(exc, "response", None)
    return f" HTTP {resp.status_code}" if resp is not None else ""


def now_ts() -> int:
    return int(time.time())
