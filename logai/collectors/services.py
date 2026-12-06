"""systemd unit state, plus restart/downtime history from the 5-minute samples."""
from __future__ import annotations

import subprocess

PROPS = "Id,ActiveState,SubState,NRestarts,ActiveEnterTimestamp,MainPID"


def parse_show(text: str) -> dict[str, dict]:
    """Parse `systemctl show -p ... unit1 unit2` output (blank line between units)."""
    units: dict[str, dict] = {}
    for block in text.strip().split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        uid = props.get("Id", "")
        if not uid:
            continue
        name = uid.removesuffix(".service")
        try:
            restarts = int(props.get("NRestarts") or 0)
        except ValueError:
            restarts = 0
        units[name] = {
            "active": props.get("ActiveState", "unknown"),
            "sub": props.get("SubState", ""),
            "restarts": restarts,
            "since": props.get("ActiveEnterTimestamp", ""),
        }
    return units


def current(names: list[str], run=None) -> dict[str, dict]:
    cmd = ["systemctl", "show", "-p", PROPS, *[f"{n}.service" for n in names]]
    if run is None:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
    else:
        out = run("systemctl_show", cmd)
    found = parse_show(out)
    for n in names:
        found.setdefault(n, {"active": "unknown", "sub": "", "restarts": 0, "since": ""})
    return found


def history(samples: list[dict], names: list[str]) -> dict[str, dict]:
    """Restarts = sum of positive NRestarts deltas between samples (counter resets on
    reboot/reload, so negative deltas are ignored). Down = samples not 'active'."""
    out = {}
    for n in names:
        restarts, down, prev = 0, 0, None
        for s in samples:
            st = s["services"].get(n)
            if not st:
                continue
            if st.get("active") != "active":
                down += 1
            r = st.get("restarts", 0)
            if prev is not None and r > prev:
                restarts += r - prev
            prev = r
        out[n] = {"restarts_24h": restarts, "samples_not_active": down}
    return out


def collect(ctx, samples: list[dict]) -> dict:
    names = ctx.cfg.get("services.names", [])
    now = current(names, ctx.run)
    hist = history(samples, names)
    return {n: {**now[n], **hist[n]} for n in names}
