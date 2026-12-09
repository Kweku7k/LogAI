"""Telegram: alerts and the daily report as chat messages, next to (or instead of) email.

Needs TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in the monitor .env. Make a bot with @BotFather,
add it to your group (or message it), then find the chat id with:

    python -m logai.telegram --chat-id     # lists the chats that recently wrote to the bot
    python -m logai.telegram --test        # sends a test message
"""
from __future__ import annotations

import argparse
import html
import re
import sys
import time

API = "https://api.telegram.org"
LIMIT = 4096  # Telegram's maximum message length
ICON = {"alert": "🔴", "repeat": "🔴", "resolved": "🟢", "failure": "⚠️", "OK": "🟢", "WARN": "🟠", "CRIT": "🔴"}


def configured(cfg) -> bool:
    return bool(cfg.get("telegram.enabled", True) and cfg.secret("TELEGRAM_BOT_TOKEN")
                and cfg.secret("TELEGRAM_CHAT_ID"))


def esc(text) -> str:
    return html.escape(str(text), quote=False)


def _clip(text: str) -> str:
    return text if len(text) <= LIMIT else text[: LIMIT - 2] + " …"


def _redact(cfg, text: str) -> str:
    from . import redact
    return redact.redact(text, mask_ips=bool(cfg.get("telegram.mask_ips", False)))


def call(cfg, method: str, payload: dict, timeout: float = 20) -> dict:
    """One Bot API call with a few retries. The token never appears in an error message."""
    import httpx

    token = cfg.secret("TELEGRAM_BOT_TOKEN")
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN is not set in the monitor .env")
    last = None
    for attempt in range(3):
        try:
            r = httpx.post(f"{API}/bot{token}/{method}", json=payload, timeout=timeout)
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            if r.status_code < 300 and body.get("ok"):
                return body.get("result") or {}
            last = f"Telegram HTTP {r.status_code}: {body.get('description') or r.text[:200]}"
            if r.status_code == 429:
                time.sleep(min(int((body.get("parameters") or {}).get("retry_after", 2)), 10))
                continue
            if 400 <= r.status_code < 500:
                break
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {str(exc).replace(token, '***')}"
        if attempt < 2:
            time.sleep(1 + attempt)
    raise RuntimeError(last)


def send(cfg, text_html: str, purpose: str = "alert", buttons: list[list[dict]] | None = None) -> int:
    """Send an HTML-formatted message to TELEGRAM_CHAT_ID. Returns the message id."""
    from . import db

    payload = {"chat_id": cfg.secret("TELEGRAM_CHAT_ID"), "text": _clip(text_html), "parse_mode": "HTML",
               "disable_web_page_preview": True}
    if buttons:
        payload["reply_markup"] = {"inline_keyboard": buttons}
    try:
        result = call(cfg, "sendMessage", payload)
    except Exception:
        db.record_usage(cfg, "telegram", purpose, ok=False)
        raise
    db.record_usage(cfg, "telegram", purpose, ok=True)
    return int(result.get("message_id") or 0)


def alert_text(cfg, subject: str, body: str) -> str:
    """[ALERT] / [RESOLVED] subject and plain-text body -> a short Telegram message."""
    kind = "resolved" if subject.startswith("[RESOLVED]") else "failure" if subject.startswith("[FAIL]") else "alert"
    subject, body = _redact(cfg, subject), _redact(cfg, body)
    return f"{ICON[kind]} <b>{esc(subject)}</b>\n{esc(body.strip())}"


def _plain(md: str) -> str:
    """Markdown from the AI summary -> plain text that reads fine in a chat."""
    md = re.sub(r"```.*?```", "", md or "", flags=re.S)
    md = re.sub(r"^#+\s*", "", md, flags=re.M)
    md = re.sub(r"[*_`]{1,2}([^*_`\n]+)[*_`]{1,2}", r"\1", md)
    return re.sub(r"\n{3,}", "\n\n", md).strip()


def report_text(cfg, subject: str, findings: list[dict], ai_md: str | None, max_findings: int = 12) -> str:
    label = subject[1:subject.index("]")] if subject.startswith("[") else ""
    lines = [f"{ICON.get(label, '📋')} <b>{esc(_redact(cfg, subject))}</b>", ""]
    if not findings:
        lines.append("No issues crossed a threshold.")
    dot = {"critical": "🔴", "warning": "🟠"}
    for f in findings[:max_findings]:
        lines.append(f"{dot.get(f['level'], '•')} <b>{esc(f['area'])}</b>: {esc(_redact(cfg, f['message']))}")
    if len(findings) > max_findings:
        lines.append(f"…and {len(findings) - max_findings} more in the email / dashboard.")
    if ai_md:
        lines += ["", "<b>Summary</b>", esc(_redact(cfg, _plain(ai_md)))]
    return "\n".join(lines)


def main(argv=None) -> int:
    from . import config

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config")
    ap.add_argument("--env")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--test", action="store_true", help="send a test message to TELEGRAM_CHAT_ID")
    g.add_argument("--chat-id", action="store_true", help="list chats that recently messaged the bot")
    args = ap.parse_args(argv)
    cfg = config.load(args.config, args.env)
    if args.chat_id:
        seen = {}
        for u in call(cfg, "getUpdates", {"timeout": 0}) or []:
            msg = u.get("message") or u.get("channel_post") or u.get("my_chat_member") or {}
            chat = msg.get("chat") or {}
            if chat.get("id") is not None:
                seen[chat["id"]] = chat.get("title") or chat.get("username") or chat.get("first_name") or ""
        if not seen:
            print("No chats yet. Send the bot a message (or add it to a group and post there), then run this again.")
        for cid, name in seen.items():
            print(f"{cid}\t{name}")
        return 0
    if not configured(cfg):
        print("Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in the monitor .env first.", file=sys.stderr)
        return 1
    send(cfg, f"✅ <b>{esc(cfg.server_name)}</b>: logAi can reach this chat.", purpose="test")
    print("sent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
