"""Deterministic status from thresholds. The AI never decides this."""
from __future__ import annotations

RANK = {"ok": 0, "warning": 1, "critical": 2}
LABEL = {"ok": "OK", "warning": "WARN", "critical": "CRIT"}


def evaluate(report: dict, cfg) -> tuple[str, list[dict]]:
    t = lambda k, d=None: cfg.get(f"thresholds.{k}", d)  # noqa: E731
    f: list[dict] = []

    def add(level, area, msg):
        f.append({"level": level, "area": area, "message": msg})

    sysd = report.get("system") or {}
    disk = sysd.get("disk_pct_now")
    if disk is not None:
        if disk >= t("disk_critical_pct", 90):
            add("critical", "disk", f"Root disk at {disk:.0f}% ({sysd.get('disk_free_gb_now')} GB free)")
        elif disk >= t("disk_warn_pct", 80):
            add("warning", "disk", f"Root disk at {disk:.0f}% ({sysd.get('disk_free_gb_now')} GB free)")
    mem_peak = (sysd.get("mem_pct") or {}).get("peak")
    if mem_peak is not None and mem_peak >= t("ram_peak_warn_pct", 90):
        add("warning", "memory", f"RAM peaked at {mem_peak:.0f}% (lowest available "
                                 f"{(sysd.get('mem_avail_mb') or {}).get('min')} MB)")
    if not sysd.get("swap_total_mb"):
        add("warning", "memory", "No swap configured: memory spikes go straight to the OOM killer")
    for k in sysd.get("oom_kills") or []:
        add("critical", "memory", f"OOM killer killed '{k['process']}'")
    load_peak = (sysd.get("load1") or {}).get("peak")
    cpus = sysd.get("cpu_count") or 1
    if load_peak is not None and load_peak / cpus >= t("load_per_cpu_warn", 2.0):
        add("warning", "cpu", f"Load peaked at {load_peak} on {cpus} CPUs")
    if sysd.get("rebooted_in_window"):
        add("warning", "system", f"Server rebooted in the window (boot {sysd.get('boot_time')})")
    if sysd.get("reboot_required"):
        add("warning", "system", "Reboot required to finish updates")
    if sysd.get("security_updates_pending"):
        add("warning", "system", f"{sysd['security_updates_pending']} security updates pending")
    cov = sysd.get("coverage_pct")
    if cov is not None and cov < t("sample_coverage_warn_pct", 80):
        add("warning", "monitor", f"Sampler only ran {sysd.get('samples')}/{sysd.get('samples_expected')} "
                                  f"times ({cov}%) - metrics are incomplete")

    for name, s in (report.get("services") or {}).items():
        if s.get("active") != "active":
            add("critical", "service", f"{name} is {s.get('active')} ({s.get('sub')}) right now")
        if s.get("restarts_24h"):
            add("warning", "service", f"{name} restarted {s['restarts_24h']}x")
        if s.get("samples_not_active"):
            add("warning", "service", f"{name} was down in {s['samples_not_active']} sample(s) "
                                      f"(~{5 * s['samples_not_active']} min)")

    for name, v in (report.get("apps") or {}).items():
        if v.get("missing"):
            add("warning", "app", f"{name}: log file {v.get('log_path')} not found")
            continue
        ev = v.get("events") or {}
        if ev.get("harakiri"):
            add("warning", "app", f"{name}: {ev['harakiri']} uwsgi HARAKIRI (request killed for running too long)")
        if ev.get("worker_deaths"):
            add("warning", "app", f"{name}: {ev['worker_deaths']} uwsgi worker death(s)")
        if ev.get("listen_queue_full"):
            add("critical", "app", f"{name}: uwsgi listen queue full {ev['listen_queue_full']}x (requests being dropped)")
        if ev.get("worker_lost"):
            add("warning", "app", f"{name}: {ev['worker_lost']} Celery worker(s) lost mid-task")
        if ev.get("task_failures", 0) >= t("celery_task_failures_warn", 10):
            add("warning", "app", f"{name}: {ev['task_failures']} Celery task failures")
        crit = (v.get("level_counts") or {}).get("CRITICAL", 0)
        if crit:
            add("warning", "app", f"{name}: {crit} CRITICAL log line(s)")
        if v.get("status_5xx", 0) >= t("app_5xx_warn", 25):
            add("warning", "app", f"{name}: {v['status_5xx']} 5xx responses of {v.get('requests', 0)} requests")
        if v.get("error_count", 0) >= t("app_errors_warn", 25):
            add("warning", "app", f"{name}: {v['error_count']} errors, {v.get('traceback_count', 0)} tracebacks")

    for unit, j in (report.get("journal") or {}).items():
        bad = sum(c for p, c in (j.get("by_priority") or {}).items() if p != "warning")
        if bad >= t("journal_errors_warn", 10):
            add("warning", "app", f"{unit}: {bad} error lines in the journal")

    acc = (report.get("nginx") or {}).get("access") or {}
    if acc.get("requests") and acc.get("pct_5xx", 0) >= t("nginx_5xx_daily_pct", 2.0):
        add("warning", "nginx", f"{acc['pct_5xx']}% of {acc['requests']} requests were 5xx")
    peak_5xx = max((s.get("nginx_5xx") or 0 for s in report.get("_samples", [])), default=0)
    if peak_5xx >= t("nginx_5xx_per_sample", 25):
        add("warning", "nginx", f"5xx spike: {peak_5xx} in a single 5-minute window")

    for x in (report.get("attacks") or {}).get("exposed") or []:
        add("warning", "security", f"{x['request']} was answered {x['status']} ({x['bytes']} bytes): "
                                    "check this file isn't publicly readable")

    for name, v in (report.get("platforms") or {}).items():
        where = f"{v.get('platform', 'platform').capitalize()} {name}"
        if v.get("missing"):
            add("warning", "app", f"{where}: no logs read in the window (is the sampler running?)")
            continue
        if v.get("failed_samples"):
            add("warning", "monitor", f"{where}: the log API failed in {v['failed_samples']} of {v['samples']} samples")
        if v.get("requests") and v.get("pct_5xx", 0) >= t("nginx_5xx_daily_pct", 2.0):
            add("warning", "app", f"{where}: {v['pct_5xx']}% of {v['requests']} requests were 5xx")
        if v.get("errors", 0) >= t("app_errors_warn", 25):
            add("warning", "app", f"{where}: {v['errors']} error lines")

    for c in report.get("ssl") or []:
        if "error" in c:
            add("warning", "ssl", f"Could not check {c['target']} cert for {c['domain']}: {c['error']}")
        elif c["days_left"] <= cfg.get("ssl.critical_days", 3):
            add("critical", "ssl", f"{c['target']} cert for {c['domain']} expires in {c['days_left']:.0f} days")
        elif c["days_left"] <= cfg.get("ssl.warn_days", 14):
            add("warning", "ssl", f"{c['target']} cert for {c['domain']} expires in {c['days_left']:.0f} days")

    a = report.get("auth") or {}
    for u in a.get("new_users") or []:
        add("warning", "security", f"New system user created: {u['user']}")
    for g in a.get("group_changes") or []:
        if g["group"] in ("sudo", "adm", "root", "wheel"):
            add("warning", "security", f"{g['user']} added to group {g['group']}")
    if a.get("sudo_failures"):
        add("warning", "security", f"{len(a['sudo_failures'])} failed sudo attempt(s)")

    for e in report.get("collector_errors") or []:
        add("warning", "monitor", f"Collector '{e['collector']}' failed: {e['error']}")

    status = max((x["level"] for x in f), key=RANK.get, default="ok")
    f.sort(key=lambda x: -RANK[x["level"]])
    return status, f
