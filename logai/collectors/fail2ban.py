"""/var/log/fail2ban.log (readable by group adm, so no root needed)."""
from __future__ import annotations

import re
from collections import Counter, defaultdict

from .. import aggregate, logs

_ACTION = re.compile(r"fail2ban\.actions\s*\[\d+\]:\s*\w+\s+\[([^\]]+)\]\s+(Ban|Unban|Restore Ban|Increase Ban)\s+(\S+)")


def parse(lines, clean) -> dict:
    bans: Counter = Counter()
    unbans: Counter = Counter()
    ips: Counter = Counter()
    per_jail_ips: dict[str, set] = defaultdict(set)
    for _, line in lines:
        m = _ACTION.search(line)
        if not m:
            continue
        jail, action, ip = m.groups()
        if action in ("Ban", "Restore Ban", "Increase Ban"):
            bans[jail] += 1
            ips[clean(ip)] += 1
            per_jail_ips[jail].add(ip)
        else:
            unbans[jail] += 1
    jails = sorted(set(bans) | set(unbans))
    return {
        "bans_total": sum(bans.values()),
        "jails": {j: {"bans": bans[j], "unbans": unbans[j], "unique_ips": len(per_jail_ips[j])} for j in jails},
        "top_banned_ips": aggregate.top(ips),
    }


def collect(ctx) -> dict:
    path = ctx.log_path("fail2ban")
    lines = logs.window_lines(path, ctx.since, ctx.now, logs.iso_parser(ctx.tz),
                              ctx.cfg.get("logs.max_bytes_per_file"))
    return parse(lines, ctx.clean)
