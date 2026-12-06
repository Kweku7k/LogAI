from logai import redact as redact_mod
from logai.config import Config
from logai.redact import redact, redact_obj


def test_postgres_dsn_and_unit_file_password():
    s = 'postgresql://doadmin:AVNS_s3cr3tPw@db.internal.example.net:25060/defaultdb'
    assert redact(s) == "postgresql://***:***@db.internal.example.net:25060/defaultdb"
    line = '#Environment="DATABASE_URL=postgresql+psycopg2://doadmin:AVNS_s3cr3tPw@host:25060/db"'
    assert "AVNS_s3cr3tPw" not in redact(line)
    assert "hunter2" not in redact("#Environment=DB_PASSWORD=hunter2")
    assert "hunter2" not in redact("PGPASSWORD=hunter2 psql")


def test_tokens():
    assert redact("Authorization: Bearer abc.def-ghi_123456") .count("abc.def") == 0
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcdefghijk"
    assert jwt not in redact(f"login ok {jwt}")
    assert "sk_live_" in redact("key sk_live_ABCDEFGHIJ123") and "ABCDEFGHIJ123" not in redact("sk_live_ABCDEFGHIJ123")
    assert "re_***" in redact("re_ABCDEFGHIJKLMNOPQRSTUV")
    assert "abc123secret" not in redact("GET /v1/x?token=abc123secret&page=2")
    assert "page=2" in redact("GET /v1/x?token=abc123secret&page=2")
    assert "123456" not in redact("otp=123456")
    assert redact("hooks https://hooks.slack.com/services/T0/B0/xyz").endswith("services/***")


def test_pii():
    out = redact("user jane.doe@example.com phone +14155550123")
    assert "jane.doe" not in out and "***@example.com" in out
    assert "14155550123" not in out


def test_extra_patterns_from_config():
    local = "call 0241234567 today"
    assert redact(local) == local
    redact_mod.configure(Config(data={"redaction": {"extra_patterns": [r"\b0[235]\d{8}\b"]}}))
    try:
        assert redact(local) == "call <redacted> today"
    finally:
        redact_mod.configure(Config(data={}))


def test_ips_only_when_asked():
    assert redact("from 198.51.100.10") == "from 198.51.100.10"
    assert redact("from 198.51.100.10", mask_ips=True) == "from 198.51.100.x"


def test_does_not_eat_normal_text():
    s = "GET /v1/accounts/dashboard 200 mapping: ok 2026-11-22 09:01:12"
    assert redact(s) == s


def test_redact_obj_recurses():
    assert redact_obj({"a": ["password=x1"], "b": 3}) == {"a": ["password=***"], "b": 3}
