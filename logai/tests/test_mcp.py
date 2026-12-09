import asyncio
import json
import time
from pathlib import Path

import pytest

pytest.importorskip("mcp")
from logai import demo, mcp_server  # noqa: E402

TOKEN = "t" * 32


@pytest.fixture()
def cfg(tmp_path):
    return demo.seed(Path(tmp_path), int(time.time()))


def test_tool_data(cfg):
    st = mcp_server.status(cfg)
    assert st["monitor_running"] and st["services_watched"] == 6
    assert st["last_report"]["status"] == "warning" and st["logins_24h"]["failed_attempts"] == 212
    lg = mcp_server.logins(cfg, hours=48)
    assert [e["kind"] for e in lg["events"]][:2] == ["sudo", "ssh"]
    assert mcp_server.alerts(cfg, hours=24 * 7)["history"]
    assert mcp_server.metrics(cfg)["cpu_pct"]["max"] > 40
    assert mcp_server.spend(cfg)["ai_budget_usd"] == 2
    assert "markdown" in mcp_server.latest_report(cfg, include_markdown=True)


def test_ips_masked_by_default(cfg):
    out = json.dumps(mcp_server._clean(cfg, mcp_server.logins(cfg, hours=48)))
    assert "198.51.100.10" not in out and "198.51.100.x" in out


def test_tools_listed_and_called_over_mcp(cfg):
    async def run():
        srv = mcp_server.build_server(cfg)
        tools = await srv.list_tools()
        names = {t.name for t in tools}
        assert names == {"get_status", "list_alerts", "recent_logins", "get_latest_report", "get_metrics", "get_spend",
                         "list_attacks", "list_app_errors"}
        assert all(t.annotations.read_only_hint for t in tools)
        res = await srv.call_tool("recent_logins", {"hours": 48})
        assert "deploy" in json.dumps(res, default=str)
    asyncio.run(run())


def test_http_requires_token_and_local_host(cfg):
    from starlette.testclient import TestClient
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    hdr = {"accept": "application/json, text/event-stream", "content-type": "application/json",
           "mcp-protocol-version": "2025-06-18"}
    with TestClient(mcp_server.http_app(cfg, TOKEN), base_url="http://127.0.0.1:8790") as c:
        assert c.post("/mcp", json=body, headers=hdr).status_code == 401
        assert c.post("/mcp", json=body, headers=hdr | {"authorization": "Bearer wrong"}).status_code == 401
        ok = c.post("/mcp", json=body, headers=hdr | {"authorization": f"Bearer {TOKEN}"})
        assert ok.status_code == 200, ok.text
        assert "get_status" in ok.text
        evil = c.post("/mcp", json=body, headers=hdr | {"authorization": f"Bearer {TOKEN}", "host": "evil.example.com"})
        assert evil.status_code in (400, 421)


def test_refuses_without_token_or_public_bind(cfg, tmp_path, capsys):
    toml = tmp_path / "c.toml"
    toml.write_text(f'db_path = "{cfg.get("db_path")}"\n[mcp]\nbind = "0.0.0.0"\n')
    env = tmp_path / ".env"
    env.write_text("")
    assert mcp_server.main(["--config", str(toml), "--env", str(env)]) == 2
    env.write_text(f"LOGAI_MCP_TOKEN={TOKEN}\n")
    assert mcp_server.main(["--config", str(toml), "--env", str(env)]) == 2
    assert "refusing" in capsys.readouterr().err
