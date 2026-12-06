"""Resend email + optional healthcheck ping."""
from __future__ import annotations

import base64

RESEND_URL = "https://api.resend.com/emails"


def send(cfg, subject: str, html: str, attachments: dict[str, bytes] | None = None, text: str | None = None,
         purpose: str = "report") -> str:
    from . import db
    try:
        msg_id = _send(cfg, subject, html, attachments, text)
    except Exception:
        db.record_usage(cfg, "email", purpose, ok=False)
        raise
    db.record_usage(cfg, "email", purpose, ok=True)
    return msg_id


def _send(cfg, subject, html, attachments, text) -> str:
    import httpx

    key = cfg.secret("RESEND_API_KEY")
    if not key or not cfg.mail_from or not cfg.mail_to:
        raise RuntimeError("RESEND_API_KEY, MAIL_FROM and MAIL_TO must be set in the monitor .env")
    payload = {"from": cfg.mail_from, "to": cfg.mail_to, "subject": subject, "html": html}
    if text:
        payload["text"] = text
    if attachments:
        payload["attachments"] = [{"filename": name, "content": base64.b64encode(data).decode()}
                                  for name, data in attachments.items()]
    last = None
    for _ in range(3):
        try:
            r = httpx.post(RESEND_URL, json=payload, headers={"Authorization": f"Bearer {key}"}, timeout=30)
            if r.status_code < 300:
                return r.json().get("id", "")
            last = f"Resend HTTP {r.status_code}: {r.text[:300]}"
            if 400 <= r.status_code < 500 and r.status_code != 429:
                break
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {exc}"
    raise RuntimeError(last)


def ping(cfg, ok: bool, body: str = "") -> None:
    """Dead-man's switch (healthchecks.io style). Never raises."""
    url = cfg.secret("HEALTHCHECK_URL")
    if not url:
        return
    try:
        import httpx
        httpx.post(url if ok else url.rstrip("/") + "/fail", content=body[:10000].encode(), timeout=10)
    except Exception:  # noqa: BLE001
        pass
