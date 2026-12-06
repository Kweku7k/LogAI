import json
from pathlib import Path

import pytest

pytest.importorskip("markdown")

from logai import main, render  # noqa: E402

FIX = Path(__file__).parent / "fixtures"


def test_dry_run_with_fixtures(tmp_path):
    rc = main.main(["--dry-run", "--no-ai", "--fixtures", str(FIX), "--at", "2026-11-23T07:00:00Z",
                    "--out", str(tmp_path), "--config", str(FIX / "config.toml"), "--env", "/nonexistent"])
    assert rc == 0
    r = json.loads((tmp_path / "report.json").read_text())
    md = (tmp_path / "report.md").read_text()
    html = (tmp_path / "email.html").read_text()
    assert r["status"] == "critical"  # OOM kill in fixtures
    areas = {f["area"] for f in r["findings"]}
    assert {"memory", "disk", "service", "app", "nginx", "ssl", "security"} <= areas
    q = r["apps"]["q"]
    assert q["events"]["harakiri"] == 1 and q["events"]["worker_deaths"] == 1
    assert q["status_5xx"] == 2 and q["requests"] == 5 and q["traceback_count"] == 1
    w = r["apps"]["celery-worker"]
    assert w["events"]["task_failures"] == 1 and w["events"]["worker_lost"] == 1 and w["traceback_count"] == 1
    assert r["apps"]["tickets"]["missing"] is True
    assert r["journal"]["search-mcp"]["by_priority"].get("err", 0) >= 1
    assert r["services"]["webapp"]["restarts_24h"] == 1
    assert "?token" not in json.dumps(r)
    assert r["auth"]["ssh_accepted_count"] == 1 and r["fail2ban"]["bans_total"] == 2
    blob = json.dumps(r) + md + html
    for secret in ("SuperSecretPw123", "abc123secret", "hunter2hunter2", "kofi.mensah", "eyJhbGciOiJIUzI1NiJ9"):
        assert secret not in blob, secret
    assert "outside window" not in blob and "/old" not in md


def test_raw_html_in_logs_is_escaped():
    out = render.md_to_html("| a |\n|---|\n| <script>alert(1)</script> |\n\n<img src=x onerror=y>")
    assert "<script>" not in out and "<img" not in out and "&lt;script&gt;" in out
