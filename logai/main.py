"""Daily report: collect -> redact -> aggregate -> severity -> report.md/json -> AI -> HTML -> email.

    python -m logai.main                     # normal run (systemd timer)
    python -m logai.main --dry-run --no-ai   # write ./out, send nothing
    python -m logai.main --dry-run --fixtures logai/tests/fixtures --at 2026-11-23T07:00:00Z
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

from . import config, db, mailer, notify, redact, render, report, severity, summarize, telegram
from .collectors import apps, attacks, auth, fail2ban, journal, nginx, platforms, services, ssl, system
from .context import Context, utcnow


def collect_all(ctx: Context, samples: list[dict]) -> dict:
    r: dict = {}
    steps = [
        ("system", lambda: system.collect(ctx, samples)),
        ("services", lambda: services.collect(ctx, samples)),
        ("apps", lambda: apps.collect(ctx)),
        ("journal", lambda: journal.collect(ctx)),
        ("nginx", lambda: nginx.collect(ctx)),
        ("attacks", lambda: attacks.collect(ctx)),
        ("auth", lambda: auth.collect(ctx)),
        ("fail2ban", lambda: fail2ban.collect(ctx)),
        ("ssl", lambda: ssl.collect(ctx)),
        ("platforms", lambda: platforms.collect(ctx)),
    ]
    for name, fn in steps:
        try:
            r[name] = fn()
        except Exception as exc:  # noqa: BLE001 - one broken collector must not kill the report
            ctx.fail(name, exc)
    return r


def load_samples(ctx: Context) -> list[dict]:
    if ctx.fixtures:
        return ctx.fixture_json("samples.json", [])
    conn = db.connect(ctx.cfg.get("db_path"))
    try:
        return db.samples_between(conn, int(ctx.since.timestamp()), int(ctx.now.timestamp()))
    finally:
        conn.close()


def build(ctx: Context) -> dict:
    samples = load_samples(ctx)
    r = collect_all(ctx, samples)
    r["collector_errors"] = ctx.errors
    r["_samples"] = samples
    status, findings = severity.evaluate(r, ctx.cfg)
    del r["_samples"]
    r = redact.redact_obj(r, mask_ips=bool(ctx.cfg.get("redaction.mask_ips_for_inbox", False)))
    r["status"], r["findings"] = status, findings
    r["meta"] = {"host": ctx.cfg.host_label, "environment": ctx.cfg.environment, "since": ctx.since.isoformat(), "until": ctx.now.isoformat(),
                 "hours": ctx.hours, "generated": utcnow().isoformat(), "samples": len(samples)}
    return r


def prune(cfg, now: datetime) -> None:
    conn = db.connect(cfg.get("db_path"))
    try:
        db.prune(conn, int(now.timestamp()) - int(cfg.get("retention_days", 30)) * 86400)
        conn.commit()
    finally:
        conn.close()
    rdir = Path(cfg.get("reports_dir"))
    if rdir.is_dir():
        olds = sorted(p for p in rdir.iterdir() if p.is_dir())
        for p in olds[: max(0, len(olds) - int(cfg.get("keep_reports", 14)))]:
            shutil.rmtree(p, ignore_errors=True)


def run(args) -> int:
    cfg = config.load(args.config, args.env)
    now = (datetime.fromisoformat(args.at.replace("Z", "+00:00")) if args.at else utcnow()).astimezone(timezone.utc)
    ctx = Context(cfg=cfg, now=now, hours=args.hours, fixtures=Path(args.fixtures).resolve() if args.fixtures else None)

    r = build(ctx)
    status, label = r["status"], severity.LABEL[r["status"]]
    report_md = report.build(r)
    findings_md = report.findings_md(status, r["findings"])

    ai_md = ai_err = None
    if cfg.get("ai.enabled", True) and not args.no_ai:
        ai_input = redact.redact(report_md, mask_ips=bool(cfg.get("redaction.mask_ips_for_ai", True)))
        ai_md, ai_err = summarize.summarize(cfg, ai_input, label)
        if ai_md:
            ai_md = redact.redact(ai_md)
    r["ai"] = {"summary": ai_md, "error": ai_err, "model": cfg.get("ai.model") if ai_md else None}

    date = now.strftime("%Y-%m-%d")
    title = f"{cfg.server_name} daily report {date}"
    subject = f"[{label}] {title}"
    html = render.email_html(title=title, status=status, status_label=label, findings_md=findings_md,
                             ai_md=ai_md, ai_error=ai_err, report_md=report_md)
    report_json = json.dumps(r, indent=2, default=str).encode()
    files = {"report.json": report_json, "report.md": report_md.encode()}

    out_dir = Path(args.out) if args.dry_run else Path(cfg.get("reports_dir")) / now.strftime("%Y-%m-%dT%H%M")
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, data in {**files, "email.html": html.encode()}.items():
        (out_dir / name).write_bytes(data)
    print(f"{subject} -> {out_dir}")

    if args.dry_run:
        return 0
    chans = notify.channels(cfg)
    if not chans:
        raise RuntimeError("No report channel configured: set RESEND_API_KEY, MAIL_FROM and MAIL_TO, "
                           "or TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID, in the monitor .env")
    if "email" in chans:
        msg_id = mailer.send(cfg, subject, html, files)
        print(f"sent via Resend id={msg_id}")
    if "telegram" in chans and cfg.get("telegram.daily_report", True):
        try:
            telegram.send(cfg, telegram.report_text(cfg, subject, r["findings"], ai_md), purpose="report")
            print("sent via Telegram")
        except Exception as exc:  # noqa: BLE001 - the email already went; only fail if Telegram was the only channel
            if "email" not in chans:
                raise
            print(f"Telegram report failed: {exc}", file=sys.stderr)
    prune(cfg, now)
    mailer.ping(cfg, ok=True, body=subject)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config")
    ap.add_argument("--env")
    ap.add_argument("--dry-run", action="store_true", help="write files to --out, send nothing")
    ap.add_argument("--no-ai", action="store_true", help="skip the AI summary")
    ap.add_argument("--fixtures", help="read logs/commands from this dir instead of the system")
    ap.add_argument("--out", default="out")
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--at", help="ISO time to treat as 'now' (fixtures)")
    ap.add_argument("--now", action="store_true", help="run immediately (no-op; for smoke tests)")
    args = ap.parse_args(argv)
    try:
        return run(args)
    except Exception as exc:  # noqa: BLE001
        tb = redact.redact(traceback.format_exc())
        print(tb, file=sys.stderr)
        if args.dry_run:
            return 1
        try:
            cfg = config.load(args.config, args.env)
            subj = f"[FAIL] {cfg.server_name} daily report failed: {type(exc).__name__}"
            notify.alert(cfg, subj, f"The daily report crashed.\n\n```\n{tb[-4000:]}\n```", purpose="failure")
            mailer.ping(cfg, ok=False, body=tb)
        except Exception as exc2:  # noqa: BLE001
            print(f"failure email also failed: {exc2}", file=sys.stderr)
            try:
                mailer.ping(config.load(args.config, args.env), ok=False, body=tb)
            except Exception:  # noqa: BLE001
                pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
