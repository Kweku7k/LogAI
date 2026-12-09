import json

from logai import actions, bot, db
from logai.config import Config

ATTACKER = "8.8.4.4"      # any global address
MINE = "1.1.1.1"          # "logged in over SSH" in these tests
NOW = 1_800_000_000


def _cfg(tmp_path, **act):
    return Config(data={"host_label": "h", "environment": "prod", "db_path": str(tmp_path / "m.db"),
                        "services": {"names": ["nginx", "worker"]},
                        "attacks": {"trusted_ips": ["9.9.9.0/24"]},
                        "actions": {"enabled": True, "approvers": ["111"], **act}},
                  env={"TELEGRAM_BOT_TOKEN": "1:x", "TELEGRAM_CHAT_ID": "-100"})


def _conn(cfg):
    conn = db.connect(cfg.get("db_path"))
    actions.ensure_schema(conn)
    return conn


def test_check_refuses_anything_unsafe(tmp_path):
    cfg = _cfg(tmp_path)
    ok = {MINE}
    assert actions.check(cfg, "block_ip", ATTACKER, ok) is None
    assert "not a public" in actions.check(cfg, "block_ip", "10.0.0.5", ok)
    assert "trusted" in actions.check(cfg, "block_ip", "9.9.9.9", ok)
    assert "lock you out" in actions.check(cfg, "block_ip", MINE, ok)
    assert "can't read" in actions.check(cfg, "block_ip", ATTACKER, None)
    assert "not an IP" in actions.check(cfg, "block_ip", "8.8.4.4; rm -rf /", ok)
    assert actions.check(cfg, "restart_service", "worker", ok) is None
    assert actions.check(cfg, "restart_service", "worker.service", ok) is None
    assert "not in [services]" in actions.check(cfg, "restart_service", "sshd", ok)
    assert "not a unit" in actions.check(cfg, "restart_service", "worker; reboot", ok)
    assert "unknown action" in actions.check(cfg, "shell", "ls", ok)


def test_propose_posts_buttons_once(tmp_path):
    cfg = _cfg(tmp_path)
    conn = _conn(cfg)
    sent = []
    send = lambda cfg, text, purpose, buttons: sent.append((text, buttons)) or 42  # noqa: E731
    aid = actions.propose(cfg, conn, "block_ip", ATTACKER, "Using an attack tool", NOW, send)
    assert aid and "Block <code>8.8.4.4</code> for 24 hours?" in sent[0][0]
    assert [b["callback_data"] for b in sent[0][1][0]] == [f"act:{aid}:yes", f"act:{aid}:no"]
    assert conn.execute("SELECT message_id, status FROM actions").fetchone()[:] == (42, "pending")
    assert actions.propose(cfg, conn, "block_ip", ATTACKER, "again", NOW + 300, send) is None   # no repeats
    assert len(sent) == 1


def test_propose_never_offers_to_block_your_own_login(tmp_path):
    cfg = _cfg(tmp_path)
    conn = _conn(cfg)
    db.insert_logins(conn, [{"ts": NOW - 3600, "kind": "ssh", "user": "deploy", "ip": MINE}])
    assert actions.propose(cfg, conn, "block_ip", MINE, "x", NOW, lambda *a, **k: 1) is None


def test_only_approvers_decide_and_approval_queues_for_root(tmp_path):
    cfg = _cfg(tmp_path)
    conn = _conn(cfg)
    aid = actions.propose(cfg, conn, "block_ip", ATTACKER, "x", NOW, lambda *a, **k: 7)
    assert actions.decide(cfg, conn, aid, True, "999", "eve", NOW + 60)[0].startswith("You're not")
    text, wake = actions.decide(cfg, conn, aid, True, "111", "ama", NOW + 60)
    assert wake and text.startswith("Approved")
    queue, _ = actions.spool(cfg)
    assert json.loads((queue / f"{aid}.json").read_text()) == {"id": aid, "kind": "block_ip", "target": ATTACKER}
    assert actions.decide(cfg, conn, aid, False, "111", "ama", NOW + 61)[0] == "Already approved."


def test_proposals_expire(tmp_path):
    cfg = _cfg(tmp_path)
    conn = _conn(cfg)
    aid = actions.propose(cfg, conn, "restart_service", "worker", "down", NOW, lambda *a, **k: 7)
    assert actions.decide(cfg, conn, aid, True, "111", "ama", NOW + 3601)[0] == "This proposal expired."
    queue, _ = actions.spool(cfg)
    assert not queue.exists() or not list(queue.glob("*.json"))


def _runner(calls, last_output=""):
    def run(cmd, stdin=None):
        calls.append(cmd)
        if cmd[0] == "who":
            return ""
        if cmd[0] == "last":
            return last_output
        return ""
    return run


def test_root_runs_the_queue_and_bot_records_it(tmp_path):
    cfg = _cfg(tmp_path)
    conn = _conn(cfg)
    aid = actions.propose(cfg, conn, "block_ip", ATTACKER, "x", NOW, lambda *a, **k: 7)
    actions.decide(cfg, conn, aid, True, "111", "ama", NOW + 60)
    calls, notes = [], []
    out = actions.process_queue(cfg, NOW + 61, runner=_runner(calls), notify=notes.append, chown=lambda *a: None)
    assert out[0]["status"] == "done" and out[0]["result"] == "8.8.4.4 blocked for 24h"
    assert ["nft", "add", "element", "inet", "logai", "blocked4", "{ 8.8.4.4 timeout 24h }"] in calls
    assert "✅" in notes[0]
    assert not list(actions.spool(cfg)[0].glob("*.json"))          # queue emptied
    actions.collect_results(cfg, conn)
    assert conn.execute("SELECT status, result FROM actions WHERE id=?", (aid,)).fetchone()[:] == \
        ("done", "8.8.4.4 blocked for 24h")


def test_root_rechecks_against_system_logins_and_drops_junk(tmp_path):
    cfg = _cfg(tmp_path)
    actions.enqueue(cfg, 1, "block_ip", MINE)                       # queued directly, bypassing the bot
    queue, done = actions.spool(cfg)
    (queue / "2.json").write_text("not json")
    last = f"deploy   pts/0        {MINE}     Mon Jan 11 08:00   still logged in\n"
    calls = []
    out = actions.process_queue(cfg, NOW, runner=_runner(calls, last), notify=lambda t: None, chown=lambda *a: None)
    assert out == [{"id": 1, "kind": "block_ip", "target": MINE, "status": "failed", "ts": NOW,
                    "result": f"refused: {MINE} logged in over SSH in the last 30 days: blocking it could lock you out"}]
    assert not any(c[0] == "nft" for c in calls)
    assert not list(queue.glob("*.json"))


def test_restart_command(tmp_path):
    calls = []
    assert actions.execute(_cfg(tmp_path), "restart_service", "worker", _runner(calls)) == \
        "worker.service restarted, now active"
    assert calls == [["systemctl", "restart", "worker.service"]]


def test_disabled_actions_clear_the_queue(tmp_path):
    cfg = _cfg(tmp_path, enabled=False)
    actions.enqueue(cfg, 5, "block_ip", ATTACKER)
    env = tmp_path / ".env"
    env.write_text("")
    toml = tmp_path / "c.toml"
    toml.write_text(f'db_path = "{tmp_path / "m.db"}"\n[actions]\nenabled = false\n')
    assert actions.main(["--config", str(toml), "--env", str(env)]) == 0
    assert not list(actions.spool(cfg)[0].glob("*.json"))


def test_bot_handles_button_presses(tmp_path):
    cfg = _cfg(tmp_path)
    conn = _conn(cfg)
    aid = actions.propose(cfg, conn, "block_ip", ATTACKER, "x", NOW, lambda *a, **k: 7)
    calls = []
    call = lambda method, payload: calls.append((method, payload)) or {}  # noqa: E731
    press = lambda data, chat="-100", uid=111: {"update_id": 1, "callback_query": {  # noqa: E731
        "id": "q", "data": data, "from": {"id": uid, "username": "ama"},
        "message": {"message_id": 7, "chat": {"id": chat}}}}
    assert bot.handle(cfg, conn, press(f"act:{aid}:yes", chat="-999"), NOW, call) == "Not this chat."
    assert bot.handle(cfg, conn, press(f"act:{aid}:yes", uid=5), NOW, call).startswith("You're not")
    assert bot.handle(cfg, conn, press(f"act:{aid}:yes"), NOW, call) == "Approved: running it now."
    assert calls[-1][0] == "editMessageReplyMarkup"
    assert calls[-1][1]["reply_markup"]["inline_keyboard"][0][0]["text"] == "✅ Approved by ama"
    assert bot.handle(cfg, conn, press("act:done"), NOW, call) == "Already decided."


def test_proposals_from_sample(tmp_path):
    cfg = _cfg(tmp_path)
    hits = [{"ip": ATTACKER, "kind": "tool", "label": "Using an attack tool", "count": 5, "samples": ["GET / → 200"],
             "agent": "nikto"},
            {"ip": "8.8.8.8", "kind": "notfound", "label": "Crawling", "count": 50, "samples": [], "agent": ""}]
    out = actions.proposals_from(cfg, hits, {"service:worker": "worker.service is failed (failed)", "disk": "x"})
    assert [(k, t) for k, t, _ in out] == [("block_ip", ATTACKER), ("restart_service", "worker")]
