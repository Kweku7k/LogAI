"""Units that log to journald (the MCP services): warnings and above in the window, per unit."""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone

from .. import aggregate

PRIORITY = {0: "emerg", 1: "alert", 2: "crit", 3: "err", 4: "warning"}
_LEVEL = re.compile(r"(?:^|\s|\[)(WARNING|ERROR|CRITICAL)(?:\s|\]|:)|(Traceback) \(most recent")
_TEXT_PRIO = {"WARNING": "warning", "ERROR": "err", "CRITICAL": "crit", "Traceback": "err"}


def collect_unit(ctx, unit: str) -> dict:
    out = ctx.run(f"journal_{unit}", [
        "journalctl", "-u", f"{unit}.service", "--since", f"@{int(ctx.since.timestamp())}",
        "--until", f"@{int(ctx.now.timestamp())}", "-o", "json", "--no-pager", "-q",
        "--output-fields", "MESSAGE,PRIORITY,__REALTIME_TIMESTAMP"])
    by_prio: Counter = Counter()
    items = []
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        msg = e.get("MESSAGE")
        if isinstance(msg, list):  # binary messages come back as byte arrays
            msg = bytes(msg).decode("utf-8", "replace")
        msg = str(msg or "")
        prio_num = int(e.get("PRIORITY", 6))
        # Python logging under systemd arrives at priority 6 (info) whatever its level,
        # so also take the level from the text ("... ERROR [mod] ...").
        lvl = _LEVEL.search(msg)
        if prio_num > 4 and not lvl:
            continue
        prio = PRIORITY.get(prio_num) if prio_num <= 4 else _TEXT_PRIO[lvl.group(1) or lvl.group(2)]
        ts = datetime.fromtimestamp(int(e.get("__REALTIME_TIMESTAMP", 0)) / 1e6, timezone.utc)
        by_prio[prio] += 1
        items.append((ts, ctx.clean(msg)))
    return {"unit": unit, "count": len(items), "by_priority": dict(by_prio),
            "groups": aggregate.group(items, top=10)}


def collect(ctx) -> dict:
    out: dict = {}
    for unit in ctx.cfg.get("journal.units", []):
        try:
            out[unit] = collect_unit(ctx, unit)
        except Exception as exc:  # noqa: BLE001
            ctx.fail(f"journal.{unit}", exc)
    return out
