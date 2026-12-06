"""/var/log/auth.log: SSH logins (failed/accepted), sudo use, new users."""
from __future__ import annotations

import json
import re
from collections import Counter

from .. import aggregate, logs

_FAILED = re.compile(r"sshd\[\d+\]: Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+)")
_INVALID = re.compile(r"sshd\[\d+\]: Invalid user (\S*) from (\S+)")
_ACCEPTED = re.compile(r"sshd\[\d+\]: Accepted (\S+) for (\S+) from (\S+)")
_SUDO = re.compile(r"sudo(?:\[\d+\])?: +(\S+) : .*?COMMAND=(.*)$")
_SUDO_FAIL = re.compile(r"sudo(?:\[\d+\])?: +(\S+) : .*(incorrect password attempts|user NOT in sudoers)")
_NEWUSER = re.compile(r"useradd\[\d+\]: new user: name=([^,\s]+)")
_NEWGROUP_MEMBER = re.compile(r"usermod\[\d+\]: add '([^']+)' to (?:shadow )?group '([^']+)'")
_PASSWD = re.compile(r"(?:passwd|chpasswd)\[\d+\]: .*password changed for (\S+)")


def parse(lines, clean) -> dict:
    failed_ips: Counter = Counter()
    failed_users: Counter = Counter()
    accepted = []
    sudo_users: Counter = Counter()
    sudo_cmds = []
    sudo_failures = []
    new_users, group_changes, pw_changes = [], [], []
    failed_total = 0
    for ts, line in lines:
        if m := _ACCEPTED.search(line):
            accepted.append({"ts": ts.isoformat(), "method": m.group(1), "user": m.group(2), "ip": clean(m.group(3))})
        elif m := _FAILED.search(line):
            failed_total += 1
            failed_users[m.group(1)] += 1
            failed_ips[clean(m.group(2))] += 1
        elif m := _INVALID.search(line):
            failed_users[m.group(1) or "(empty)"] += 1
        elif m := _SUDO_FAIL.search(line):
            sudo_failures.append({"ts": ts.isoformat(), "user": m.group(1), "reason": m.group(2)})
        elif m := _SUDO.search(line):
            sudo_users[m.group(1)] += 1
            sudo_cmds.append({"ts": ts.isoformat(), "user": m.group(1), "command": clean(m.group(2))[:200]})
        elif m := _NEWUSER.search(line):
            new_users.append({"ts": ts.isoformat(), "user": m.group(1)})
        elif m := _NEWGROUP_MEMBER.search(line):
            group_changes.append({"ts": ts.isoformat(), "user": m.group(1), "group": m.group(2)})
        elif m := _PASSWD.search(line):
            pw_changes.append({"ts": ts.isoformat(), "user": m.group(1)})
    return {
        "ssh_failed_attempts": failed_total,
        "ssh_failed_unique_ips": len(failed_ips),
        "ssh_failed_top_ips": aggregate.top(failed_ips),
        "ssh_failed_top_users": aggregate.top(failed_users),
        "ssh_accepted": accepted[-50:],
        "ssh_accepted_count": len(accepted),
        "sudo_by_user": dict(sudo_users),
        "sudo_commands": sudo_cmds[-25:],
        "sudo_failures": sudo_failures,
        "new_users": new_users,
        "group_changes": group_changes,
        "password_changes": pw_changes,
    }


def collect(ctx) -> dict:
    path = ctx.log_path("auth")
    lines = logs.window_lines(path, ctx.since, ctx.now, logs.syslog_parser(ctx.tz, ctx.now.year),
                              ctx.cfg.get("logs.max_bytes_per_file"))
    return parse(lines, ctx.clean)


def events(lines: list[str], tz, year: int, clean) -> list[dict]:
    """Login-related events in freshly read auth.log lines, for the 5-minute sampler.
    Failed SSH attempts (mostly bots) are summed into one 'failed' event."""
    ts_of = logs.syslog_parser(tz, year)
    out: list[dict] = []
    failed: Counter = Counter()
    last_ts = None
    for line in lines:
        ts = ts_of(line)
        if ts is None:
            continue
        last_ts = int(ts.timestamp())
        if m := _ACCEPTED.search(line):
            out.append({"ts": last_ts, "kind": "ssh", "method": m.group(1), "user": m.group(2), "ip": m.group(3)})
        elif m := _FAILED.search(line):
            failed[m.group(2)] += 1
        elif m := _SUDO_FAIL.search(line):
            out.append({"ts": last_ts, "kind": "sudo_fail", "user": m.group(1), "detail": m.group(2)})
        elif m := _SUDO.search(line):
            out.append({"ts": last_ts, "kind": "sudo", "user": m.group(1), "detail": clean(m.group(2))[:200]})
        elif m := _NEWUSER.search(line):
            out.append({"ts": last_ts, "kind": "new_user", "user": m.group(1)})
    if failed:
        out.append({"ts": last_ts, "kind": "failed", "ip": failed.most_common(1)[0][0],
                    "detail": json.dumps({"count": sum(failed.values()), "ips": dict(failed.most_common(5))})})
    return out
