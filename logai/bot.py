"""logai-bot.service: the Telegram side of approval-gated actions (user monitor).

Long-polls the bot for button presses on action proposals, records decisions from approvers only,
expires old proposals, and records what root did. Use a bot of its own for logAi: a bot with a
webhook set elsewhere can't be polled.

    python -m logai.bot            # run (systemd)
    python -m logai.bot --once     # one poll, for testing
"""
from __future__ import annotations

import argparse
import sys
import time

from . import actions, config, db, telegram


def handle(cfg, conn, update: dict, now: int, call=None) -> str | None:
    """One Telegram update. Returns what was said to the person (for tests), or None."""
    call = call or (lambda method, payload: telegram.call(cfg, method, payload))
    q = update.get("callback_query")
    if not q or not str(q.get("data", "")).startswith("act:"):
        return None
    msg = q.get("message") or {}
    if q["data"] == "act:done":
        answer = "Already decided."
    elif str((msg.get("chat") or {}).get("id")) != cfg.secret("TELEGRAM_CHAT_ID"):
        answer = "Not this chat."
    else:
        try:
            _, aid, choice = q["data"].split(":")
            user = q.get("from") or {}
            name = user.get("username") or user.get("first_name") or "?"
            answer, _ = actions.decide(cfg, conn, int(aid), choice == "yes", str(user.get("id")), name, now)
        except ValueError:
            answer = "Malformed button."
    try:
        call("answerCallbackQuery", {"callback_query_id": q.get("id"), "text": answer[:190]})
        if answer.startswith(("Approved", "Rejected")) and msg.get("message_id"):
            who = (q.get("from") or {}).get("username") or (q.get("from") or {}).get("first_name") or "?"
            call("editMessageReplyMarkup", {"chat_id": msg["chat"]["id"], "message_id": msg["message_id"],
                                            "reply_markup": {"inline_keyboard": [[{
                                                "text": f"{'✅ Approved' if answer.startswith('Approved') else '✖️ Rejected'} by {who}",
                                                "callback_data": "act:done"}]]}})
    except Exception as exc:  # noqa: BLE001
        print(f"telegram reply failed: {exc}", file=sys.stderr)
    return answer


def poll_once(cfg, conn, timeout: int = 50, call=None) -> int:
    call = call or (lambda method, payload: telegram.call(cfg, method, payload, timeout=timeout + 10))
    offset = int(db.get_state(conn, "bot_offset") or 0)
    updates = call("getUpdates", {"offset": offset, "timeout": timeout, "allowed_updates": ["callback_query"]}) or []
    now = int(time.time())
    for u in updates:
        handle(cfg, conn, u, now, call)
        offset = max(offset, int(u["update_id"]) + 1)
    db.set_state(conn, "bot_offset", offset)
    conn.commit()
    for aid in actions.expire(cfg, conn, now):
        print(f"action {aid} expired")
    for r in actions.collect_results(cfg, conn):
        print(f"action {r['id']}: {r['status']}: {r.get('result')}")
    return len(updates)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config")
    ap.add_argument("--env")
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args(argv)
    cfg = config.load(args.config, args.env)
    if not actions.enabled(cfg):
        print("Actions are off: set [actions] enabled = true and approvers, plus TELEGRAM_BOT_TOKEN and "
              "TELEGRAM_CHAT_ID.", file=sys.stderr)
        return 2
    conn = db.connect(cfg.get("db_path"))
    actions.ensure_schema(conn)
    while True:
        try:
            poll_once(cfg, conn, timeout=1 if args.once else 50)
        except Exception as exc:  # noqa: BLE001 - Telegram hiccups: back off and keep going
            print(f"poll failed: {exc}", file=sys.stderr)
            time.sleep(10)
        if args.once:
            return 0


if __name__ == "__main__":
    sys.exit(main())
