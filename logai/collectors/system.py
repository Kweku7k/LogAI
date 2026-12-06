"""Host metrics: peaks/averages from samples, plus uptime, OOM kills, reboot/updates."""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path

_KILLED = re.compile(r"Killed process (\d+) \(([^)]+)\)")
_OOM_TASK = re.compile(r"oom-kill:.*\btask=([^,\s]+)")


def _stats(values: list[float]) -> dict:
    vals = [v for v in values if v is not None]
    if not vals:
        return {"avg": None, "peak": None, "min": None}
    return {"avg": round(sum(vals) / len(vals), 1), "peak": round(max(vals), 1), "min": round(min(vals), 1)}


def from_samples(samples: list[dict], expected: int) -> dict:
    last = samples[-1] if samples else {}
    return {
        "samples": len(samples),
        "samples_expected": expected,
        "coverage_pct": round(100 * len(samples) / expected, 1) if expected else None,
        "cpu_pct": _stats([s["cpu_pct"] for s in samples]),
        "load1": _stats([s["load1"] for s in samples]),
        "mem_pct": _stats([s["mem_pct"] for s in samples]),
        "mem_avail_mb": _stats([s["mem_avail_mb"] for s in samples]),
        "swap_pct": _stats([s["swap_pct"] for s in samples]),
        "swap_total_mb": last.get("swap_total_mb"),
        "disk_pct": _stats([s["disk_pct"] for s in samples]),
        "disk_pct_now": last.get("disk_pct"),
        "disk_free_gb_now": last.get("disk_free_gb"),
    }


def oom_kills(text: str) -> list[dict]:
    """One entry per killed process. Prefer 'Killed process' lines; fall back to
    'oom-kill:' summary lines when the kernel only logged those."""
    killed = [{"process": m.group(2), "line": line.strip()[:300]}
              for line in text.splitlines() if (m := _KILLED.search(line))]
    if killed:
        return killed
    return [{"process": m.group(1), "line": line.strip()[:300]}
            for line in text.splitlines() if (m := _OOM_TASK.search(line))]


def collect(ctx, samples: list[dict]) -> dict:
    cpus = os.cpu_count() or 1
    expected = int(ctx.hours * 12)
    data = {"cpu_count": cpus, **from_samples(samples, expected)}

    if ctx.fixtures:
        live = ctx.fixture_json("system.json", {})
        data.update(live)
    else:
        import psutil
        boot = datetime.fromtimestamp(psutil.boot_time(), timezone.utc)
        data["boot_time"] = boot.isoformat()
        data["rebooted_in_window"] = boot > ctx.since
        data["uptime_hours"] = round((ctx.now - boot).total_seconds() / 3600, 1)
        vm, sw, du = psutil.virtual_memory(), psutil.swap_memory(), psutil.disk_usage("/")
        data["mem_total_mb"] = round(vm.total / 2**20)
        data["swap_total_mb"] = round(sw.total / 2**20)
        data["disk_total_gb"] = round(du.total / 2**30, 1)
        data["disk_pct_now"] = du.percent
        data["disk_free_gb_now"] = round(du.free / 2**30, 1)

        rr = Path("/var/run/reboot-required")
        data["reboot_required"] = rr.exists()
        pkgs = Path("/var/run/reboot-required.pkgs")
        data["reboot_required_pkgs"] = pkgs.read_text().split()[:20] if pkgs.exists() else []
        upd = Path("/var/lib/update-notifier/updates-available")
        if upd.exists():
            text = upd.read_text()
            m = re.search(r"(\d+) updates? can be applied", text)
            s = re.search(r"(\d+) of these updates? (?:is a|are) (?:standard )?security", text)
            data["updates_pending"] = int(m.group(1)) if m else 0
            data["security_updates_pending"] = int(s.group(1)) if s else 0

    kernel = ctx.run("journal_kernel", ["journalctl", "_TRANSPORT=kernel", "--since", f"@{int(ctx.since.timestamp())}",
                                        "--until", f"@{int(ctx.now.timestamp())}", "--no-pager", "-q",
                                        "--grep", "Out of memory|oom-kill|Killed process"])
    data["oom_kills"] = [{**k, "line": ctx.clean(k["line"])} for k in oom_kills(kernel)]
    return data
