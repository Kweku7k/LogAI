"""Loads config.toml and logAi's own .env (never the app's .env)."""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG = "/etc/logai/config.toml"
DEFAULT_ENV = "/etc/logai/.env"
HERE = Path(__file__).resolve().parent

SECRET_KEYS = ("OPENROUTER_API_KEY", "RESEND_API_KEY", "HEALTHCHECK_URL", "LOGAI_MCP_TOKEN",
               "TELEGRAM_BOT_TOKEN", "RENDER_API_KEY")


def _deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_env_file(path: str | os.PathLike) -> dict[str, str]:
    """Minimal KEY=VALUE parser (systemd EnvironmentFile compatible subset)."""
    values: dict[str, str] = {}
    p = Path(path)
    if not p.is_file():
        return values
    for raw in p.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        values[key] = val
    return values


@dataclass
class Config:
    data: dict[str, Any]
    env: dict[str, str] = field(default_factory=dict)

    def get(self, dotted: str, default: Any = None) -> Any:
        cur: Any = self.data
        for part in dotted.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur

    def secret(self, key: str) -> str:
        return (self.env.get(key) or os.environ.get(key) or "").strip()

    @property
    def mail_to(self) -> list[str]:
        raw = self.secret("MAIL_TO")
        return [a.strip() for a in raw.split(",") if a.strip()]

    @property
    def mail_from(self) -> str:
        return self.secret("MAIL_FROM")

    @property
    def host_label(self) -> str:
        return self.get("host_label", "server")

    @property
    def environment(self) -> str:
        """PROD / SANDBOX / ...: MONITOR_ENV in the monitor's .env, else
        `environment` in config.toml. UNSET is shown loudly on purpose."""
        raw = self.secret("MONITOR_ENV") or str(self.get("environment", "") or "")
        return raw.strip().upper() or "UNSET"

    @property
    def server_name(self) -> str:
        """What every subject line and report title starts with, e.g. "[PROD] my-server"."""
        return f"[{self.environment}] {self.host_label}"


def load(config_path: str | None = None, env_path: str | None = None) -> Config:
    """Example config supplies defaults; the deployed config.toml overrides them."""
    data = tomllib.loads((HERE / "config.example.toml").read_text())
    path = config_path or os.environ.get("LOGAI_CONFIG") or DEFAULT_CONFIG
    if Path(path).is_file():
        data = _deep_merge(data, tomllib.loads(Path(path).read_text()))
    env_file = env_path or os.environ.get("LOGAI_ENV") or DEFAULT_ENV
    if not Path(env_file).is_file() and (HERE / ".env").is_file():
        env_file = str(HERE / ".env")  # local development
    cfg = Config(data=data, env=load_env_file(env_file))
    from . import redact
    redact.configure(cfg)
    return cfg
