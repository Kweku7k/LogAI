"""nginx access.log (combined format) and error.log, plus a 5-min incremental counter
for the sampler that survives log rotation."""
from __future__ import annotations

import ipaddress
import os
import re
from collections import Counter

from .. import aggregate, logs

# $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
_ACCESS = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(?:(\S+) (\S+)(?: \S+)?|[^"]*)" (\d{3}) (\d+|-)')
_ERROR = re.compile(r"^\S+ \S+ \[(\w+)\] \d+#\d+: (?:\*\d+ )?(.*?)(?:, client: .*)?$")

# Cloudflare edge ranges (https://www.cloudflare.com/ips-v4). Used only to warn that
# "top IPs" are proxy IPs unless nginx is configured with real_ip_header.
_CF = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]


def _is_cf(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and any(a in n for n in _CF)


def status_of(line: str) -> int | None:
    m = _ACCESS.match(line)
    return int(m.group(4)) if m else None


def parse_access(lines, clean) -> dict:
    total = 0
    statuses: Counter = Counter()
    classes: Counter = Counter()
    ips: Counter = Counter()
    paths: Counter = Counter()
    paths_5xx: Counter = Counter()
    paths_4xx: Counter = Counter()
    hourly: Counter = Counter()
    hourly_5xx: Counter = Counter()
    cf_hits = 0
    for ts, line in lines:
        m = _ACCESS.match(line)
        if not m:
            continue
        ip, method, path, status, _ = m.groups()
        status = int(status)
        total += 1
        statuses[status] += 1
        classes[f"{status // 100}xx"] += 1
        ips[ip] += 1
        if _is_cf(ip):
            cf_hits += 1
        p = clean((path or "-").split("?", 1)[0])[:120]
        paths[f"{method or '-'} {p}"] += 1
        hour = ts.strftime("%H:00")
        hourly[hour] += 1
        if status >= 500:
            paths_5xx[f"{status} {method or '-'} {p}"] += 1
            hourly_5xx[hour] += 1
        elif status >= 400:
            paths_4xx[f"{status} {p}"] += 1
    top_ips = [{"key": clean(k), "count": c} for k, c in ips.most_common(10)]
    return {
        "requests": total,
        "status_classes": dict(sorted(classes.items())),
        "status_codes": {str(k): v for k, v in sorted(statuses.items())},
        "pct_5xx": round(100 * classes.get("5xx", 0) / total, 2) if total else 0.0,
        "unique_ips": len(ips),
        "top_ips": top_ips,
        "top_paths": aggregate.top(paths),
        "top_5xx": aggregate.top(paths_5xx),
        "top_4xx": aggregate.top(paths_4xx),
        "hourly_requests": dict(sorted(hourly.items())),
        "hourly_5xx": dict(sorted(hourly_5xx.items())),
        "behind_cloudflare_without_real_ip": bool(total) and cf_hits / total > 0.5,
    }


def parse_error(lines, clean) -> dict:
    levels: Counter = Counter()
    items = []
    for ts, line in lines:
        m = _ERROR.match(line)
        if not m:
            continue
        level, msg = m.groups()
        levels[level] += 1
        if level in ("error", "crit", "alert", "emerg"):
            items.append((ts, clean(msg)))
    return {"levels": dict(levels), "groups": aggregate.group(items, top=10)}


def collect(ctx) -> dict:
    maxb = ctx.cfg.get("logs.max_bytes_per_file")
    access = logs.window_lines(ctx.log_path("nginx_access"), ctx.since, ctx.now, logs.nginx_access_ts, maxb)
    error = logs.window_lines(ctx.log_path("nginx_error"), ctx.since, ctx.now, logs.nginx_error_parser(ctx.tz), maxb)
    return {"access": parse_access(access, ctx.clean), "error": parse_error(error, ctx.clean)}


# ---- incremental counter for the 5-minute sampler ---------------------------

def count_new(path: str, state: dict | None, max_bytes: int = 50_000_000) -> tuple[int, int, dict]:
    """Count requests and 5xx appended since the last call. `state` = {inode, offset}.
    On rotation, finishes the rest of the old file (now path.1) before the new one."""
    total = errors = 0

    def scan(p: str, start: int) -> int:
        nonlocal total, errors
        with open(p, "rb") as f:
            f.seek(start)
            data = f.read(max_bytes)
        cut = data.rfind(b"\n") + 1  # leave a trailing partial line for next time
        for raw in data[:cut].splitlines():
            st = status_of(raw.decode("utf-8", "replace"))
            if st is not None:
                total += 1
                if st >= 500:
                    errors += 1
        return start + cut

    try:
        stat = os.stat(path)
    except FileNotFoundError:
        return 0, 0, state or {}
    if not state:  # first run: start from the end, don't count history
        return 0, 0, {"inode": stat.st_ino, "offset": stat.st_size}
    if state.get("inode") != stat.st_ino:
        old = path + ".1"
        try:
            if os.stat(old).st_ino == state.get("inode"):
                scan(old, state.get("offset", 0))
        except FileNotFoundError:
            pass
        offset = 0
    else:
        offset = state.get("offset", 0)
        if stat.st_size < offset:  # truncated (copytruncate)
            offset = 0
    new_offset = scan(path, offset)
    return total, errors, {"inode": stat.st_ino, "offset": new_offset}
