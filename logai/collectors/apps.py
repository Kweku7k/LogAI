"""App log files: uwsgi `logto` logs, Celery `--logfile` logs, and JSON lines from logai.handler.

Each app is listed in config under [apps.<name>] with `path` and `format` ("uwsgi", "celery" or
"json").

uwsgi request: '[pid: 12|app: 0|req: 5/9] 1.2.3.4 () {40 vars in 700 bytes} [Wed Dec  3 05:11:44 2026]
                GET /x => generated 12 bytes in 5 msecs (HTTP/1.1 500) 3 headers in 99 bytes ...'
celery:        '[2026-12-03 05:11:44,952: ERROR/ForkPoolWorker-2] Task q.tasks.x[id] raised unexpected: ...'
Anything an app print()s has no timestamp and inherits the last one seen (see logs.window_lines),
so tracebacks stay attached to the request that produced them.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from .. import aggregate, logs

_REQ = re.compile(r"^\[pid: \d+\|app: [^|]*\|req: [^\]]*\] .*?\] (\w+) (\S+) => generated .*?\(HTTP/[\d.]+ (\d{3})\)")
_CELERY = re.compile(r"^\[[^\]]*: (DEBUG|INFO|WARNING|ERROR|CRITICAL)/([^\]]+)\] (.*)$")
# Python logging lines the apps write themselves: '... ERROR ...', 'ERROR:root:...', '[ERROR] ...'
_PYLOG = re.compile(r"(?:^|[\s\[])(ERROR|CRITICAL)(?:[\]:\s])")
_EXC_LINE = re.compile(r"^[A-Za-z_][\w.]*(Error|Exception|Exit|Interrupt|Warning|Timeout|Refused|Failure)\b.*")

UWSGI_EVENTS = {
    "harakiri": re.compile(r"HARAKIRI", re.I),
    "worker_deaths": re.compile(r"DAMN ! worker|worker \d+ \(pid: \d+\) (?:died|killed)", re.I),
    "respawns": re.compile(r"Respawned uWSGI worker", re.I),
    "listen_queue_full": re.compile(r"listen queue of socket .* full", re.I),
    "starts": re.compile(r"Starting uWSGI", re.I),
    "client_disconnects": re.compile(r"uwsgi_response_\w+.*(?:Broken pipe|Connection reset|IOError)", re.I),
}
CELERY_EVENTS = {
    "task_failures": re.compile(r"raised unexpected", re.I),
    "task_retries": re.compile(r"Retry in \d", re.I),
    "worker_lost": re.compile(r"WorkerLostError|exited prematurely|signal \d+ \(SIG", re.I),
    "starts": re.compile(r"\bready\.$|beat: Starting", re.I),
}


def parse(lines, fmt: str) -> dict:
    """lines: iterable of (ts, raw_line) already windowed."""
    levels: Counter = Counter()
    events: Counter = Counter()
    statuses: Counter = Counter()
    errors: list = []
    tracebacks: list = []
    requests = 0
    tb: list[str] | None = None
    tb_ts = None
    event_pats = UWSGI_EVENTS if fmt == "uwsgi" else CELERY_EVENTS

    def close_tb():
        nonlocal tb
        if tb:
            last = next((l for l in reversed(tb) if _EXC_LINE.match(l.strip())), tb[-1]).strip()
            tracebacks.append((tb_ts, last, "\n".join(tb[-12:])))
        tb = None

    def structured(line: str) -> bool:
        return bool(_REQ.match(line) or _CELERY.match(line) or line.startswith("[pid: ") or line.startswith("*** "))

    for ts, line in lines:
        if "Traceback (most recent call last)" in line:
            close_tb()
            tb, tb_ts = [line], ts
            continue
        if tb is not None:
            if structured(line):
                close_tb()
            else:
                tb.append(line)
                if _EXC_LINE.match(line.strip()):
                    close_tb()
                continue

        for key, pat in event_pats.items():
            if pat.search(line):
                events[key] += 1

        if fmt == "uwsgi":
            m = _REQ.match(line)
            if m:
                requests += 1
                method, path, status = m.groups()
                statuses[status[0] + "xx"] += 1
                if status.startswith("5"):
                    # Path only: query strings carry tokens and phone numbers.
                    errors.append((ts, f"HTTP {status} {method} {path.split('?', 1)[0]}"))
                continue
            if line.startswith("[pid: "):
                continue  # other uwsgi request-log lines
            if any(p.search(line) for k, p in UWSGI_EVENTS.items() if k in ("harakiri", "worker_deaths", "listen_queue_full")):
                errors.append((ts, line.strip()))
                continue
        else:
            c = _CELERY.match(line)
            if c:
                level, _proc, msg = c.groups()
                levels[level] += 1
                if level in ("ERROR", "CRITICAL"):
                    errors.append((ts, f"{level} {msg}"))
                continue

        p = _PYLOG.search(line)
        if p:
            levels[p.group(1)] += 1
            errors.append((ts, line.strip()))
    close_tb()
    return {"levels": levels, "events": events, "statuses": statuses, "errors": errors,
            "tracebacks": tracebacks, "requests": requests}


def json_record(line: str) -> dict | None:
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


def location(rec: dict) -> str:
    """Where an error happened: the handler's innermost own-code frame, else the logging call."""
    w = rec.get("where") or {}
    if w.get("file"):
        return f"{w['file']}:{w.get('line')} in {w.get('func')}"
    return f"{rec.get('file')}:{rec.get('line')} in {rec.get('func')}" if rec.get("file") else ""


def error_message(rec: dict) -> str:
    what = f"{rec['exc_type']}: {rec.get('exc_msg', '')}" if rec.get("exc_type") else rec.get("msg", "")
    where = location(rec)
    return f"{what} (at {where})" if where else what


def parse_json(lines) -> dict:
    """JSON lines from logai.handler: levels, errors with their location, and tracebacks."""
    levels: Counter = Counter()
    errors, tracebacks = [], []
    for ts, line in lines:
        rec = json_record(line)
        if rec is None:
            continue
        level = str(rec.get("level", "")).upper()
        levels[level] += 1
        if level not in ("ERROR", "CRITICAL"):
            continue
        errors.append((ts, error_message(rec)))
        if rec.get("traceback"):
            tracebacks.append((ts, error_message(rec), rec["traceback"]))
    return {"levels": levels, "events": Counter(), "statuses": Counter(), "errors": errors,
            "tracebacks": tracebacks, "requests": 0}


def _parser(fmt: str, tz):
    if fmt == "json":
        return logs.json_parser(tz)
    return logs.uwsgi_parser(tz) if fmt == "uwsgi" else logs.celery_parser(tz)


def collect_one(ctx, path: str, fmt: str) -> dict:
    if ctx.fixtures:
        path = str(ctx.fixtures / Path(path).name)
    if not logs.rotated_files(path):
        return {"log_path": path, "format": fmt, "missing": True}
    lines = logs.window_lines(path, ctx.since, ctx.now, _parser(fmt, ctx.tz),
                              ctx.cfg.get("logs.max_bytes_per_file"))
    r = parse_json(lines) if fmt == "json" else parse(lines, fmt)
    errors = [(ts, ctx.clean(m)) for ts, m in r["errors"]]
    tbs = [(ts, ctx.clean(last)) for ts, last, _ in r["tracebacks"]]
    tb_samples = {ctx.clean(last): ctx.clean(full) for _, last, full in r["tracebacks"]}
    grouped_tb = aggregate.group(tbs, top=10)
    for g in grouped_tb:
        g["traceback_tail"] = tb_samples.get(g["sample"], "")[-1500:]
    events = {} if fmt == "json" else UWSGI_EVENTS if fmt == "uwsgi" else CELERY_EVENTS
    return {
        "log_path": path,
        "format": fmt,
        "requests": r["requests"],
        "status_classes": dict(r["statuses"]),
        "status_5xx": r["statuses"].get("5xx", 0),
        "level_counts": dict(r["levels"]),
        "error_count": len(errors),
        "error_groups": aggregate.group(errors, top=15),
        "traceback_count": len(tbs),
        "traceback_groups": grouped_tb,
        "events": {k: r["events"].get(k, 0) for k in events},
    }


def collect(ctx) -> dict:
    out: dict = {}
    for name, spec in (ctx.cfg.get("apps") or {}).items():
        try:
            out[name] = collect_one(ctx, spec["path"], spec.get("format", "uwsgi"))
        except Exception as exc:  # noqa: BLE001 - one unreadable log must not hide the others
            ctx.fail(f"apps.{name}", exc)
    return out
