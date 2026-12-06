"""Run context shared by collectors: time window, command runner, redaction, fixtures."""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from . import redact
from .config import Config


@dataclass
class Context:
    cfg: Config
    now: datetime
    hours: float = 24
    fixtures: Path | None = None
    errors: list[dict] = field(default_factory=list)

    @property
    def since(self) -> datetime:
        return self.now - timedelta(hours=self.hours)

    @property
    def tz(self):
        return ZoneInfo(self.cfg.get("timezone", "UTC"))

    def log_path(self, key: str) -> str:
        path = self.cfg.get(f"logs.{key}")
        if self.fixtures:
            return str(self.fixtures / Path(path).name)
        return path

    def run(self, key: str, cmd: list[str], timeout: int = 60) -> str:
        """Run a command, or read fixtures/commands/<key>.txt in fixture mode."""
        if self.fixtures:
            f = self.fixtures / "commands" / f"{key}.txt"
            return f.read_text() if f.is_file() else ""
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        # grep-style "no matches" (exit 1, nothing on stderr) is not an error.
        if res.returncode != 0 and not res.stdout and res.stderr.strip():
            raise RuntimeError(f"{cmd[0]} exited {res.returncode}: {res.stderr.strip()[:300]}")
        return res.stdout

    def fixture_json(self, name: str, default=None):
        if not self.fixtures:
            return default
        f = self.fixtures / name
        return json.loads(f.read_text()) if f.is_file() else default

    def clean(self, text: str) -> str:
        """Inbox-level redaction: secrets and PII always; IPs only if configured."""
        return redact.redact(text, mask_ips=bool(self.cfg.get("redaction.mask_ips_for_inbox", False)))

    def fail(self, collector: str, exc: BaseException) -> None:
        self.errors.append({"collector": collector, "error": self.clean(f"{type(exc).__name__}: {exc}")[:500]})


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)
