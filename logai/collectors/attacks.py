"""Attack watch: vulnerability scanners, injection attempts, attack tools and crawlers, read from
the nginx access log (combined format).

Each request is sorted into at most one kind:

  tool       the User-Agent announces an attack tool (sqlmap, nikto, nuclei ...)
  inject     SQL injection, script or path-traversal text in the address
  probe      a request for a file this kind of app doesn't have (/.env, /wp-login.php,
             /phpmyadmin ...) that was refused (403/404/405 ...): a vulnerability scanner
  notfound   a 404 for anything else: in a burst, someone crawling for hidden pages
  throttled  a 429: in a burst, a flood the rate limits are holding back

The sampler counts kinds per IP over each 5-minute batch; an IP that reaches a kind's threshold
is recorded (dashboard, MCP) and, for the kinds in [attacks] alert_kinds, alerted on. The daily
report summarises the day and flags sensitive files (/.env, /.git/ ...) that were answered with
a 2xx: those may really be public.

Private and loopback addresses, Cloudflare edge addresses (nginx without real_ip_header: the
visitor is unknown) and [attacks] trusted_ips are never counted against an IP.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from urllib.parse import unquote_plus

from .. import logs
from .nginx import _is_cf

# kind: (label, default threshold per 5-minute sample)
RULES = {
    "tool": ("Using an attack tool", 2),
    "inject": ("Injection attempt (SQL, script or path traversal)", 3),
    "probe": ("Scanning for vulnerable files", 4),
    "notfound": ("Crawling for hidden pages", 40),
    "throttled": ("Flooding (rate limits hit repeatedly)", 30),
}

# Combined format: ip - user [time] "request" status bytes "referer" "user-agent"
_LINE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(?:(\S+) (\S+)(?: \S+)?|[^"]*)" (\d{3}) (\d+|-)'
                   r'(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?')

_PROBE = re.compile(
    r"\.(php\d?|aspx?|jsp|cgi|env|bak|sql|ini|old|swp)(/|$)"
    r"|/\.(env|git|aws|ssh|svn|ds_store|htaccess|htpasswd|vscode|docker)"
    r"|/wp-(admin|login|content|includes|json)|/xmlrpc|/phpmyadmin|/pma/|/cgi-bin|/phpunit"
    r"|/actuator|/solr/|/boaform|/hnap1|/owa/|/autodiscover|/_profiler|/telescope|/server-status"
    r"|/etc/passwd|/manager/html|/console/|/jenkins|/\.well-known/\.",
    re.IGNORECASE,
)
_INJECT = re.compile(
    r"union[\s+/*]+(all[\s+/*]+)?select|information_schema|<script|javascript:|onerror\s*=|\.\./\.\./|/etc/passwd"
    r"|\$\{jndi:|sleep\(\d|benchmark\(|waitfor\s+delay|'\s*or\s*'?1'?\s*=\s*'?1|;\s*(cat|wget|curl|nc|bash)\s"
    r"|base64_decode\(|\bxp_cmdshell\b|<\?php",
    re.IGNORECASE,
)
_TOOL = re.compile(
    r"sqlmap|nikto|nuclei|masscan|zgrab|nmap|wpscan|dirbuster|gobuster|feroxbuster|ffuf|acunetix|nessus|openvas"
    r"|havij|metasploit|burpsuite|jaeles|whatweb|l9explore|zmeu|morfeus|fimap",
    re.IGNORECASE,
)
# Files that must never be served. A 2xx for one of these is worth a look.
_SENSITIVE = re.compile(
    r"/\.env(\.[\w-]+)?$|/\.git/(config|HEAD)$|/\.aws/credentials$|/\.ssh/|/\.htpasswd$"
    r"|/[\w.-]*(backup|dump|db|database)[\w.-]*\.(sql|sql\.gz|zip|tar|tar\.gz|tgz)$|/wp-config\.php\.(bak|old|save|txt)$",
    re.IGNORECASE,
)
_REFUSED = {400, 401, 403, 404, 405, 406, 410, 444}
# Your own network: never an attacker worth blocking (RFC 1918, CGNAT, loopback, link-local, ULA).
_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "0.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10", "::/128")]


def parse(line: str) -> dict | None:
    m = _LINE.match(line)
    if not m:
        return None
    ip, method, target, status, size, agent = m.groups()
    return {"ip": ip, "method": method or "-", "target": target or "-", "status": int(status),
            "bytes": 0 if size == "-" else int(size), "agent": (agent or "").replace('\\"', '"')}


def classify(req: dict) -> str | None:
    if _TOOL.search(req["agent"]):
        return "tool"
    target = unquote_plus(req["target"])[:2000]
    if _INJECT.search(target):
        return "inject"
    path = target.split("?", 1)[0]
    status = req["status"]
    if status in _REFUSED and _PROBE.search(path):
        return "probe"
    if status == 404:
        return "notfound"
    if status == 429:
        return "throttled"
    return None


class _Trust:
    def __init__(self, cfg):
        self.nets = []
        for raw in cfg.get("attacks.trusted_ips", []) or []:
            try:
                self.nets.append(ipaddress.ip_network(str(raw), strict=False))
            except ValueError:
                pass

    def countable(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(a.version == n.version and a in n for n in _INTERNAL):
            return False
        return not _is_cf(ip) and not any(a.version == n.version and a in n for n in self.nets)


def _sample(req: dict, clean) -> str:
    return clean(f"{req['method']} {req['target'][:160]} → {req['status']}")


def threshold(cfg, kind: str) -> int:
    return int(cfg.get(f"attacks.thresholds.{kind}", RULES[kind][1]))


def detect(cfg, lines: list[str], clean) -> list[dict]:
    """One 5-minute batch of access-log lines -> the (ip, kind) pairs that reached their threshold."""
    trust = _Trust(cfg)
    counts: Counter = Counter()
    samples: dict = defaultdict(list)
    agents: dict = {}
    for line in lines:
        req = parse(line)
        if not req:
            continue
        kind = classify(req)
        if kind is None or not trust.countable(req["ip"]):
            continue
        key = (req["ip"], kind)
        counts[key] += 1
        if len(samples[key]) < 3:
            samples[key].append(_sample(req, clean))
        agents[key] = req["agent"]
    out = []
    for (ip, kind), n in counts.items():
        if n >= threshold(cfg, kind):
            out.append({"ip": ip, "kind": kind, "label": RULES[kind][0], "count": n,
                        "samples": samples[(ip, kind)], "agent": clean(agents[(ip, kind)][:140])})
    out.sort(key=lambda e: (list(RULES).index(e["kind"]), -e["count"]))
    return out


def alert_conditions(cfg, events: list[dict]) -> dict[str, str]:
    """One-shot alerts for the kinds in [attacks] alert_kinds."""
    kinds = set(cfg.get("attacks.alert_kinds", ["tool", "inject"]) or [])
    out = {}
    for e in events:
        if e["kind"] not in kinds:
            continue
        lines = [f"{e['label']} from {e['ip']}: {e['count']} requests in 5 minutes"]
        lines += [f"  {s}" for s in e["samples"]]
        if e["agent"]:
            lines.append(f"  User-Agent: {e['agent']}")
        out[f"attack:{e['kind']}:{e['ip']}"] = "\n".join(lines)
    return out


def summarize(cfg, timed_lines, clean, top: int = 10) -> dict:
    """A day of (ts, line) pairs -> counts per kind, the worst offenders, and sensitive files served."""
    trust = _Trust(cfg)
    by_kind: Counter = Counter()
    ips_by_kind: dict = defaultdict(set)
    per_ip: Counter = Counter()
    first: dict = {}
    home_sizes: set = set()
    exposed_raw = []
    for ts, line in timed_lines:
        req = parse(line)
        if not req:
            continue
        path = req["target"].split("?", 1)[0]
        if path == "/" and req["status"] == 200:
            home_sizes.add(req["bytes"])
        if 200 <= req["status"] < 300 and req["bytes"] > 0 and _SENSITIVE.search(path):
            exposed_raw.append((ts, req))
        kind = classify(req)
        if kind is None:
            continue
        by_kind[kind] += 1
        if not trust.countable(req["ip"]):
            continue
        ips_by_kind[kind].add(req["ip"])
        per_ip[(req["ip"], kind)] += 1
        first.setdefault((req["ip"], kind), (req, ts))
    # A single-page app answers every unknown path with index.html: same size as "/", not a leak.
    exposed, seen = [], set()
    for ts, req in exposed_raw:
        path = req["target"].split("?", 1)[0]
        if req["bytes"] in home_sizes or path in seen:
            continue
        seen.add(path)
        exposed.append({"ts": ts.isoformat(), "request": clean(f"{req['method']} {path[:160]}"),
                        "status": req["status"], "bytes": req["bytes"], "ip": clean(req["ip"])})
    offenders = []
    for (ip, kind), n in per_ip.most_common(top):
        req, ts = first[(ip, kind)]
        offenders.append({"ip": clean(ip), "kind": kind, "label": RULES[kind][0], "count": n,
                          "sample": _sample(req, clean), "agent": clean(req["agent"][:140])})
    return {
        "by_kind": {k: {"label": RULES[k][0], "requests": by_kind[k], "ips": len(ips_by_kind[k])}
                    for k in RULES if by_kind[k]},
        "top_offenders": offenders,
        "exposed": exposed[:10],
    }


def collect(ctx) -> dict:
    lines = logs.window_lines(ctx.log_path("nginx_access"), ctx.since, ctx.now, logs.nginx_access_ts,
                              ctx.cfg.get("logs.max_bytes_per_file"))
    return summarize(ctx.cfg, lines, ctx.clean)
