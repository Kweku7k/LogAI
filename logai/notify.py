"""Where alerts go: email (Resend), Telegram, or both. Whichever are configured."""
from __future__ import annotations

import sys

from . import mailer, render, telegram


def email_configured(cfg) -> bool:
    return bool(cfg.secret("RESEND_API_KEY") and cfg.mail_from and cfg.mail_to)


def channels(cfg) -> list[str]:
    out = []
    if email_configured(cfg):
        out.append("email")
    if telegram.configured(cfg):
        out.append("telegram")
    return out


def alert(cfg, subject: str, body: str, purpose: str = "alert") -> list[str]:
    """Send one alert on every configured channel. Succeeds if at least one channel delivered it,
    so a Resend outage doesn't silence Telegram (or the other way round). Raises if none did."""
    chans = channels(cfg)
    if not chans:
        raise RuntimeError("No alert channel configured: set RESEND_API_KEY, MAIL_FROM and MAIL_TO, "
                           "or TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID, in the monitor .env")
    delivered, errors = [], []
    for ch in chans:
        try:
            if ch == "email":
                mailer.send(cfg, subject, render.simple_html(subject, body), purpose=purpose)
            else:
                telegram.send(cfg, telegram.alert_text(cfg, subject, body), purpose=purpose)
            delivered.append(ch)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{ch}: {exc}")
    for e in errors:
        print(f"alert channel failed: {e}", file=sys.stderr)
    if not delivered:
        raise RuntimeError("; ".join(errors))
    return delivered
