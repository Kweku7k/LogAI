"""Report JSON -> deterministic Markdown. Works with no AI at all."""
from __future__ import annotations

from .severity import LABEL

ICON = {"critical": "🔴", "warning": "🟠", "ok": "🟢"}


def _esc(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list]) -> list[str]:
    if not rows:
        return ["_None._", ""]
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(_esc(c) for c in r) + " |" for r in rows]
    return out + [""]


def _code(text: str) -> list[str]:
    return ["```", text.replace("```", "'''"), "```", ""]


def findings_md(status: str, findings: list[dict]) -> str:
    lines = [f"**Status: {ICON[status]} {LABEL[status]}**", ""]
    if not findings:
        lines.append("No issues crossed a threshold.")
    for x in findings:
        lines.append(f"- {ICON[x['level']]} **{x['area']}**: {x['message']}")
    return "\n".join(lines) + "\n"


def _stat(d: dict | None, unit="") -> str:
    if not d or d.get("avg") is None:
        return "n/a"
    return f"avg {d['avg']}{unit} / peak {d['peak']}{unit}"


def build(r: dict) -> str:
    L: list[str] = []
    m = r["meta"]
    env = m.get("environment", "UNSET")
    L += [f"# [{env}] {m['host']} daily report", "",
          f"Environment: **{env}**", "",
          f"Window: {m['since']} → {m['until']} ({m['hours']}h). Generated {m['generated']}.", ""]
    L += ["## Findings", "", findings_md(r["status"], r["findings"])]

    s = r.get("system") or {}
    L += ["## System", ""]
    L += _table(["Metric", "Value"], [
        ["CPU", _stat(s.get("cpu_pct"), "%")],
        ["Load (1m)", f"{_stat(s.get('load1'))} on {s.get('cpu_count')} CPUs"],
        ["RAM used", _stat(s.get("mem_pct"), "%") + f" of {s.get('mem_total_mb', '?')} MB"],
        ["RAM available (lowest)", f"{(s.get('mem_avail_mb') or {}).get('min')} MB"],
        ["Swap", f"{s.get('swap_total_mb') or 0} MB total, " + _stat(s.get("swap_pct"), "%")],
        ["Disk /", f"{s.get('disk_pct_now')}% used, {s.get('disk_free_gb_now')} GB free"],
        ["Uptime", f"{s.get('uptime_hours', '?')} h (boot {s.get('boot_time', '?')})"],
        ["OOM kills", len(s.get("oom_kills") or [])],
        ["Updates pending", f"{s.get('updates_pending', '?')} ({s.get('security_updates_pending', '?')} security)"],
        ["Reboot required", s.get("reboot_required", "?")],
        ["Sampler coverage", f"{s.get('samples')}/{s.get('samples_expected')} ({s.get('coverage_pct')}%)"],
    ])
    for k in s.get("oom_kills") or []:
        L += [f"- OOM: `{_esc(k['line'])}`"]
    L.append("")

    L += ["## Services", ""]
    L += _table(["Unit", "State", "Since", "Restarts (24h)", "Down samples"], [
        [n, f"{v.get('active')} ({v.get('sub')})", v.get("since"), v.get("restarts_24h"), v.get("samples_not_active")]
        for n, v in (r.get("services") or {}).items()])

    apps = r.get("apps") or {}
    if apps:
        L += ["## Apps", ""]
        L += _table(["App", "Requests", "5xx", "Errors", "Tracebacks", "Events"], [
            [n, v.get("requests", "-") if v.get("format") == "uwsgi" else "-", v.get("status_5xx", "-"),
             "log missing" if v.get("missing") else v.get("error_count", 0), v.get("traceback_count", 0),
             ", ".join(f"{k}={c}" for k, c in (v.get("events") or {}).items() if c) or "-"]
            for n, v in apps.items()])
        for name, v in apps.items():
            if v.get("missing") or not (v.get("error_groups") or v.get("traceback_groups")):
                continue
            L += [f"### {name} ({v.get('log_path')})", ""]
            if v.get("error_groups"):
                L += _table(["Count", "First", "Last", "Message"],
                            [[g["count"], g["first_seen"][11:19], g["last_seen"][11:19], g["sample"][:300]]
                             for g in v["error_groups"]])
            for g in (v.get("traceback_groups") or [])[:5]:
                L += [f"**{g['count']}×** `{_esc(g['sample'][:200])}` (last {g['last_seen'][11:19]})", ""]
                L += _code(g.get("traceback_tail", "")[-800:])

    pf = r.get("platforms") or {}
    if pf:
        L += ["## Hosted services", ""]
        L += _table(["Service", "Platform", "Requests", "4xx", "5xx", "Errors", "API failures"], [
            [n, v.get("platform"), v.get("requests", "-"), v.get("status_4xx", "-"), v.get("status_5xx", "-"),
             "no data" if v.get("missing") else v.get("errors", 0), v.get("failed_samples", 0)]
            for n, v in pf.items()])
        for n, v in pf.items():
            if v.get("top_5xx"):
                L += [f"### {n}: 5xx by path", ""] + _table(["Count", "Request"],
                                                            [[x["count"], x["key"]] for x in v["top_5xx"]])
            if v.get("error_groups"):
                L += [f"### {n}: errors", ""] + _table(["Count", "Error", "Where", "New"], [
                    [g["count"], g["message"][:300], g["location"] or "-", "yes" if g["new"] else ""]
                    for g in v["error_groups"]])

    jr = r.get("journal") or {}
    if jr:
        L += ["## journald units (warning and above)", ""]
        L += _table(["Unit", "Entries", "By priority"],
                    [[u, j.get("count", 0), j.get("by_priority") or "-"] for u, j in jr.items()])
        for u, j in jr.items():
            if j.get("groups"):
                L += [f"### {u}", ""]
                L += _table(["Count", "Last", "Message"],
                            [[g["count"], g["last_seen"][11:19], g["sample"][:300]] for g in j["groups"]])

    n = r.get("nginx") or {}
    a = n.get("access") or {}
    if a:
        L += ["## nginx", "",
              f"{a.get('requests', 0)} requests, {a.get('unique_ips', 0)} unique IPs. "
              f"Status: {a.get('status_classes')}. 5xx share: {a.get('pct_5xx')}%.", ""]
        if a.get("behind_cloudflare_without_real_ip"):
            L += ["> Most client IPs are Cloudflare edge IPs. Configure `real_ip_header CF-Connecting-IP` "
                  "in nginx to see real visitors.", ""]
        L += ["### 5xx by path", ""] + _table(["Count", "Request"], [[x["count"], x["key"]] for x in a.get("top_5xx", [])])
        L += ["### Top paths", ""] + _table(["Count", "Request"], [[x["count"], x["key"]] for x in a.get("top_paths", [])])
        L += ["### Top IPs", ""] + _table(["Count", "IP"], [[x["count"], x["key"]] for x in a.get("top_ips", [])])
        L += ["### Top 4xx", ""] + _table(["Count", "Request"], [[x["count"], x["key"]] for x in a.get("top_4xx", [])])
        if a.get("hourly_5xx"):
            L += ["5xx per hour: " + ", ".join(f"{h} {c}" for h, c in a["hourly_5xx"].items()), ""]
    e = n.get("error") or {}
    if e:
        L += ["### nginx error.log", "", f"Levels: {e.get('levels')}", ""]
        L += _table(["Count", "Message"], [[g["count"], g["sample"][:300]] for g in e.get("groups") or []])

    at = r.get("attacks") or {}
    if at.get("by_kind") or at.get("exposed"):
        L += ["## Attacks (nginx)", ""]
        L += _table(["Kind", "Requests", "IPs"],
                    [[v["label"], v["requests"], v["ips"]] for v in (at.get("by_kind") or {}).values()])
        if at.get("exposed"):
            L += ["### Sensitive files answered with 2xx", ""]
            L += _table(["Time", "Request", "Status", "Bytes", "IP"],
                        [[x["ts"][11:19], x["request"], x["status"], x["bytes"], x["ip"]] for x in at["exposed"]])
        if at.get("top_offenders"):
            L += ["### Top offenders", ""]
            L += _table(["Requests", "IP", "Kind", "Example", "User-Agent"],
                        [[x["count"], x["ip"], x["label"], x["sample"], x["agent"][:80]] for x in at["top_offenders"]])

    au = r.get("auth") or {}
    f2 = r.get("fail2ban") or {}
    L += ["## Security", ""]
    if au:
        L += [f"SSH: {au.get('ssh_failed_attempts', 0)} failed attempts from {au.get('ssh_failed_unique_ips', 0)} IPs, "
              f"{au.get('ssh_accepted_count', 0)} successful logins.", ""]
        L += ["### Successful SSH logins", ""]
        L += _table(["Time", "User", "Method", "From"],
                    [[x["ts"][:19], x["user"], x["method"], x["ip"]] for x in au.get("ssh_accepted", [])])
        L += ["### Failed SSH: top IPs / usernames", ""]
        L += _table(["Count", "IP"], [[x["count"], x["key"]] for x in au.get("ssh_failed_top_ips", [])])
        L += _table(["Count", "Username tried"], [[x["count"], x["key"]] for x in au.get("ssh_failed_top_users", [])])
        L += [f"### sudo ({au.get('sudo_by_user') or {}})", ""]
        L += _table(["Time", "User", "Command"],
                    [[x["ts"][:19], x["user"], x["command"]] for x in au.get("sudo_commands", [])[-10:]])
        for key, title in (("sudo_failures", "Failed sudo"), ("new_users", "New users"),
                           ("group_changes", "Group changes"), ("password_changes", "Password changes")):
            if au.get(key):
                L += [f"**{title}:** " + "; ".join(", ".join(f"{k}={v}" for k, v in x.items()) for x in au[key]), ""]
    if f2:
        L += [f"fail2ban: {f2.get('bans_total', 0)} bans. Jails: {f2.get('jails')}", ""]
        L += _table(["Bans", "IP"], [[x["count"], x["key"]] for x in f2.get("top_banned_ips", [])])

    if r.get("ssl"):
        L += ["## TLS certificates", ""]
        L += _table(["Domain", "Target", "Expires", "Days left"],
                    [[c["domain"], c["target"], c.get("expires", c.get("error", "")), c.get("days_left", "")]
                     for c in r["ssl"]])

    if r.get("collector_errors"):
        L += ["## Collector errors", ""]
        L += [f"- **{e['collector']}**: {e['error']}" for e in r["collector_errors"]] + [""]
    return "\n".join(L)
