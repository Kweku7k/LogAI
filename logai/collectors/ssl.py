"""Certificate expiry: the public (edge) cert and, optionally, the origin cert nginx serves."""
from __future__ import annotations

import re
from datetime import datetime, timezone

_END = re.compile(r"notAfter=(.+)")


def _enddate(ctx, key: str, connect: str, domain: str) -> datetime:
    # openssl handles unverifiable/self-signed origin certs, which ssl.getpeercert() won't parse.
    cmd = ["sh", "-c",
           'echo | timeout 15 openssl s_client -connect "$1:443" -servername "$2" 2>/dev/null '
           '| openssl x509 -noout -enddate', "sh", connect, domain]
    out = ctx.run(key, cmd, timeout=30)
    m = _END.search(out)
    if not m:
        raise RuntimeError(f"no certificate returned by {connect} for {domain}")
    return datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def collect(ctx) -> list[dict]:
    results = []
    for domain in ctx.cfg.get("ssl.domains", []):
        targets = [("public", domain)]
        if ctx.cfg.get("ssl.check_origin", True):
            targets.append(("origin", "127.0.0.1"))
        for kind, connect in targets:
            key = f"ssl_{kind}_{domain}".replace(".", "_")
            try:
                end = _enddate(ctx, key, connect, domain)
                days = (end - ctx.now).total_seconds() / 86400
                results.append({"domain": domain, "target": kind, "expires": end.isoformat(),
                                "days_left": round(days, 1)})
            except Exception as exc:  # noqa: BLE001 - recorded in the report
                results.append({"domain": domain, "target": kind, "error": str(exc)[:200]})
    return results
