"""Approval-gated actions: logAi proposes a fix in Telegram, a person approves it, root runs it.

Only these actions exist, each with fixed arguments that are re-checked before anything runs:

  block_ip         drop all traffic from one public IP for [actions] block_hours (nftables set
                   with a timeout, so it expires by itself; works for Docker-published ports too)
  unblock_ip       remove it again
  restart_service  systemctl restart one unit listed in [services] names

Flow: the sampler proposes (an attack-watch hit -> block_ip, a service down -> restart_service)
and posts the proposal in Telegram with Approve / Reject buttons. logai-bot.service (user monitor)
long-polls Telegram and records the decision, but only from the user ids in [actions] approvers.
An approved action is written to <data dir>/act/queue/, which wakes logai-act.service (root,
oneshot): it validates the action again against the root-owned config and the system's own login records
(root never opens logAi's database), runs it, and leaves the result in act/done/ for the bot. The AI never writes a command,
and nothing runs without a person approving it.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from pathlib import Path

KINDS = {
    "block_ip": "Block IP",
    "unblock_ip": "Unblock IP",
    "restart_service": "Restart service",
}
_UNIT = re.compile(r"^[A-Za-z0-9@._-]{1,120}$")
NFT_TABLE = "logai"

SCHEMA = """
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_ts INTEGER NOT NULL,
    kind TEXT NOT NULL, target TEXT NOT NULL, reason TEXT,
    status TEXT NOT NULL DEFAULT 'pending',   -- pending, approved, rejected, expired, running, done, failed
    decided_by TEXT, decided_ts INTEGER, done_ts INTEGER, result TEXT,
    message_id INTEGER
);
CREATE INDEX IF NOT EXISTS actions_status ON actions(status);
"""


def enabled(cfg) -> bool:
    from . import telegram
    return bool(cfg.get("actions.enabled", False) and telegram.configured(cfg) and approvers(cfg))


def approvers(cfg) -> set[str]:
    return {str(a).strip() for a in cfg.get("actions.approvers", []) or [] if str(a).strip()}


def ensure_schema(conn) -> None:
    conn.executescript(SCHEMA)


# ---------------------------------------------------------------- validation (also run as root)

def _trusted_nets(cfg):
    nets = []
    for raw in list(cfg.get("attacks.trusted_ips", []) or []) + list(cfg.get("actions.never_block", []) or []):
        try:
            nets.append(ipaddress.ip_network(str(raw), strict=False))
        except ValueError:
            pass
    return nets


def db_login_ips(conn, now: float) -> set[str] | None:
    """IPs that logged in over SSH in the last 30 days, from logAi's own logins table."""
    try:
        return {r[0] for r in conn.execute("SELECT DISTINCT ip FROM logins WHERE kind='ssh' AND ts>=? AND ip IS NOT NULL",
                                           (int(now) - 30 * 86400,))}
    except Exception:  # noqa: BLE001
        return None


_IP_TOKEN = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})(?![\w.:])")


def system_login_ips(runner=None) -> set[str] | None:
    """Root's own view: who is logged in now and who logged in in the last 30 days (wtmp)."""
    run = runner or _run
    out = set()
    try:
        text = run(["who", "--ips"]) + "\n" + run(["last", "-i", "-s", "-30days"])
    except Exception:  # noqa: BLE001
        return None
    for tok in _IP_TOKEN.findall(text):
        try:
            out.add(str(ipaddress.ip_address(tok)))
        except ValueError:
            pass
    return out


def check(cfg, kind: str, target: str, login_ips: set[str] | None) -> str | None:
    """Why this action must not run, or None if it may. Called when proposing and again as root.
    login_ips: recent SSH login addresses; None means they couldn't be read, so no block runs."""
    if kind not in KINDS:
        return f"unknown action {kind!r}"
    if kind in ("block_ip", "unblock_ip"):
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return f"{target!r} is not an IP address"
        if kind == "unblock_ip":
            return None
        if not ip.is_global:
            return f"{ip} is not a public address"
        if any(ip.version == n.version and ip in n for n in _trusted_nets(cfg)):
            return f"{ip} is in trusted_ips / never_block"
        if login_ips is None:
            return "can't read recent SSH logins: refusing rather than risk locking you out"
        if str(ip) in login_ips:
            return f"{ip} logged in over SSH in the last 30 days: blocking it could lock you out"
        return None
    if not _UNIT.match(target):
        return f"{target!r} is not a unit name"
    names = {str(n).removesuffix(".service") for n in cfg.get("services.names", []) or []}
    if target.removesuffix(".service") not in names:
        return f"{target} is not in [services] names"
    return None


# ---------------------------------------------------------------- proposing (sampler, user monitor)

def propose(cfg, conn, kind: str, target: str, reason: str, now: int, send=None) -> int | None:
    """Store a proposal and post it with Approve / Reject buttons. None if it isn't allowed, is
    already pending, or the same action was decided in the last day."""
    from . import telegram
    ensure_schema(conn)
    if check(cfg, kind, target, db_login_ips(conn, now)):
        return None
    recent = conn.execute("SELECT 1 FROM actions WHERE kind=? AND target=? AND (status IN ('pending','approved',"
                          "'running') OR created_ts>=?) LIMIT 1", (kind, target, now - 86400)).fetchone()
    if recent:
        return None
    cur = conn.execute("INSERT INTO actions(created_ts, kind, target, reason) VALUES(?,?,?,?)",
                       (now, kind, target, reason[:1000]))
    aid = cur.lastrowid
    conn.commit()
    text = proposal_text(cfg, kind, target, reason)
    buttons = [[{"text": "✅ Approve", "callback_data": f"act:{aid}:yes"},
                {"text": "✖️ Reject", "callback_data": f"act:{aid}:no"}]]
    try:
        mid = (send or telegram.send)(cfg, text, purpose="action", buttons=buttons)
        conn.execute("UPDATE actions SET message_id=? WHERE id=?", (mid, aid))
    except Exception as exc:  # noqa: BLE001 - nobody can approve what they never saw
        conn.execute("UPDATE actions SET status='failed', result=? WHERE id=?", (f"not posted: {exc}"[:300], aid))
    conn.commit()
    return aid


def proposal_text(cfg, kind: str, target: str, reason: str) -> str:
    from . import telegram
    hours = int(cfg.get("actions.block_hours", 24))
    what = {"block_ip": f"Block <code>{telegram.esc(target)}</code> for {hours} hours",
            "unblock_ip": f"Unblock <code>{telegram.esc(target)}</code>",
            "restart_service": f"Restart <code>{telegram.esc(target)}</code>"}[kind]
    expires = int(cfg.get("actions.expire_minutes", 60))
    return (f"🛠 <b>{telegram.esc(cfg.server_name)}: proposed action</b>\n{what}?\n\n{telegram.esc(reason)}\n\n"
            f"<i>Only listed approvers can decide. Expires in {expires} minutes.</i>")


def proposals_from(cfg, attack_hits: list[dict], active: dict[str, str]) -> list[tuple[str, str, str]]:
    """(kind, target, reason) for this sample's attack-watch hits and failed services."""
    out = []
    block_kinds = set(cfg.get("actions.block_kinds", ["tool", "inject", "probe"]) or [])
    for e in attack_hits:
        if e["kind"] in block_kinds:
            lines = [f"{e['label']}: {e['count']} requests in 5 minutes."] + [f"• {s}" for s in e["samples"]]
            if e.get("agent"):
                lines.append(f"User-Agent: {e['agent']}")
            out.append(("block_ip", e["ip"], "\n".join(lines)))
    if cfg.get("actions.restart_failed_services", True):
        for key, msg in active.items():
            if key.startswith("service:"):
                out.append(("restart_service", key.split(":", 1)[1], msg))
    return out


# ---------------------------------------------------------------- deciding (bot, user monitor)

def decide(cfg, conn, action_id: int, approve: bool, user_id: str, user_name: str, now: int) -> tuple[str, bool]:
    """Record a decision from Telegram. Returns (text for the person, whether to wake root)."""
    ensure_schema(conn)
    if str(user_id) not in approvers(cfg):
        return "You're not on this server's approvers list.", False
    row = conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
    if row is None:
        return "Unknown action.", False
    if row["status"] != "pending":
        return f"Already {row['status']}.", False
    if now - row["created_ts"] > int(cfg.get("actions.expire_minutes", 60)) * 60:
        conn.execute("UPDATE actions SET status='expired' WHERE id=?", (action_id,))
        conn.commit()
        return "This proposal expired.", False
    status = "approved" if approve else "rejected"
    cur = conn.execute("UPDATE actions SET status=?, decided_by=?, decided_ts=? WHERE id=? AND status='pending'",
                       (status, f"{user_name} ({user_id})", now, action_id))
    conn.commit()
    if cur.rowcount != 1:
        return "Already decided.", False
    if approve:
        enqueue(cfg, action_id, row["kind"], row["target"])
    return ("Approved: running it now." if approve else "Rejected."), approve


def expire(cfg, conn, now: int) -> list[int]:
    ensure_schema(conn)
    limit = now - int(cfg.get("actions.expire_minutes", 60)) * 60
    ids = [r[0] for r in conn.execute("SELECT id FROM actions WHERE status='pending' AND created_ts<?", (limit,))]
    if ids:
        conn.executemany("UPDATE actions SET status='expired' WHERE id=?", [(i,) for i in ids])
        conn.commit()
    return ids


def spool(cfg) -> tuple[Path, Path]:
    base = Path(cfg.get("db_path")).parent / "act"
    return base / "queue", base / "done"


def enqueue(cfg, action_id: int, kind: str, target: str) -> None:
    """Hand an approved action to root (logai-act.path watches the queue folder)."""
    queue, _ = spool(cfg)
    queue.mkdir(parents=True, exist_ok=True)
    tmp = queue / f".{action_id}.tmp"
    tmp.write_text(json.dumps({"id": action_id, "kind": kind, "target": target}))
    tmp.rename(queue / f"{action_id}.json")


def collect_results(cfg, conn) -> list[dict]:
    """Bot: record what root did (act/done/<id>.json) in the database."""
    ensure_schema(conn)
    _, done = spool(cfg)
    out = []
    for f in sorted(done.glob("*.json")) if done.is_dir() else []:
        try:
            r = json.loads(f.read_text())
            conn.execute("UPDATE actions SET status=?, result=?, done_ts=? WHERE id=?",
                         (r["status"], str(r.get("result", ""))[:500], int(r.get("ts", time.time())), int(r["id"])))
            out.append(r)
        except (ValueError, KeyError, OSError):
            pass
        f.unlink(missing_ok=True)
    conn.commit()
    return out


# ---------------------------------------------------------------- running (root)

def _run(cmd: list[str], stdin: str | None = None) -> str:
    import subprocess
    res = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise RuntimeError(f"{cmd[0]} exited {res.returncode}: {(res.stderr or res.stdout).strip()[:300]}")
    return res.stdout.strip()


def _nft_setup() -> None:
    """A table of logAi's own, hooked before Docker's forwarding, with self-expiring sets."""
    _run(["nft", "-f", "-"], stdin=f"""
table inet {NFT_TABLE} {{
  set blocked4 {{ type ipv4_addr; flags timeout; }}
  set blocked6 {{ type ipv6_addr; flags timeout; }}
  chain pre {{
    type filter hook prerouting priority -300; policy accept;
    ip saddr @blocked4 drop
    ip6 saddr @blocked6 drop
  }}
}}
""")


def execute(cfg, kind: str, target: str, runner=None) -> str:
    """Run one validated action as root. `runner` is injectable for tests."""
    run = runner or _run
    if kind in ("block_ip", "unblock_ip"):
        ip = ipaddress.ip_address(target)
        family = "blocked4" if ip.version == 4 else "blocked6"
        if runner is None:
            _nft_setup()
        if kind == "block_ip":
            hours = max(1, min(int(cfg.get("actions.block_hours", 24)), 24 * 30))
            run(["nft", "add", "element", "inet", NFT_TABLE, family, f"{{ {ip} timeout {hours}h }}"])
            return f"{ip} blocked for {hours}h"
        run(["nft", "delete", "element", "inet", NFT_TABLE, family, f"{{ {ip} }}"])
        return f"{ip} unblocked"
    unit = target if target.endswith(".service") else f"{target}.service"
    run(["systemctl", "restart", unit])
    state = run(["systemctl", "is-active", unit]) if runner is None else "active"
    return f"{unit} restarted, now {state}"


def process_queue(cfg, now: int, runner=None, notify=None, chown=None) -> list[dict]:
    """Root: run each queued action once, after checking it again against the root-owned config and
    the system's own login records. Root never opens logAi's database."""
    import os

    from . import telegram
    queue, done = spool(cfg)
    if not queue.is_dir():
        return []
    done.mkdir(parents=True, exist_ok=True)
    owner = queue.stat()
    files = sorted(queue.glob("*.json"))
    login_ips = system_login_ips(runner) if files else set()
    out = []
    for f in files:
        try:
            req = json.loads(f.read_text())
            aid, kind, target = int(req["id"]), str(req["kind"]), str(req["target"])
        except Exception:  # noqa: BLE001 - a malformed file is dropped, never run
            f.unlink(missing_ok=True)
            continue
        f.unlink(missing_ok=True)
        if why_not := check(cfg, kind, target, login_ips):
            status, result = "failed", f"refused: {why_not}"
        else:
            try:
                status, result = "done", execute(cfg, kind, target, runner)
            except Exception as exc:  # noqa: BLE001
                status, result = "failed", str(exc)[:500]
        item = {"id": aid, "kind": kind, "target": target, "status": status, "result": result, "ts": now}
        res = done / f"{aid}.json"
        res.write_text(json.dumps(item))
        (chown or os.chown)(res, owner.st_uid, owner.st_gid)
        out.append(item)
        icon = "✅" if status == "done" else "⚠️"
        text = f"{icon} <b>{telegram.esc(KINDS.get(kind, kind))}</b> <code>{telegram.esc(target)}</code>: {telegram.esc(result)}"
        try:
            # telegram.call, not telegram.send: send records usage in the database, which root never opens.
            (notify or (lambda t: telegram.call(cfg, "sendMessage", {
                "chat_id": cfg.secret("TELEGRAM_CHAT_ID"), "text": t, "parse_mode": "HTML"})))(text)
        except Exception:  # noqa: BLE001
            pass
    return out


def recent(conn, limit: int = 20) -> list[dict]:
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM actions ORDER BY id DESC LIMIT ?", (limit,))]
    except Exception:  # noqa: BLE001
        return []


def main(argv=None) -> int:
    """logai-act.service (root): run approved actions."""
    import argparse

    from . import config
    ap = argparse.ArgumentParser(description="Run approved logAi actions (root).")
    ap.add_argument("--config")
    ap.add_argument("--env")
    args = ap.parse_args(argv)
    cfg = config.load(args.config, args.env)
    queue, _ = spool(cfg)
    if not cfg.get("actions.enabled", False):
        for f in queue.glob("*.json") if queue.is_dir() else []:
            f.unlink(missing_ok=True)   # turned off: never run anything left in the queue
        return 0
    for item in process_queue(cfg, int(time.time())):
        print(json.dumps(item))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
