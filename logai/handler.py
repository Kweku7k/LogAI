"""A Python logging handler that writes your app's warnings and errors as JSON lines for logAi.

Standard library only, and no imports from the rest of logAi, so you can copy this one file into
your app (or install logAi in its venv). Each line records the time, level, logger, message and,
for exceptions, the type, the full traceback and *where* it happened: the innermost frame in your
own code, like "app/checkout.py:142 in add_item". logAi reads the file every 5 minutes, alerts the
first time an error with a new type and location appears, and puts the rest in the daily report.

    import logging
    from logai_handler import LogAIHandler     # or: from logai.handler import LogAIHandler

    logging.getLogger().addHandler(LogAIHandler("/var/log/myapp/logai.jsonl"))

Then in /etc/logai/config.toml:

    [apps.myapp]
    path = "/var/log/myapp/logai.jsonl"
    format = "json"

The file is reopened when logrotate moves it (WatchedFileHandler). Logging never raises into your
app: a write that fails is reported once on stderr by the logging module and dropped.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import sys
import traceback
from datetime import datetime, timezone

_SKIP_DIRS = ("site-packages", "dist-packages", f"{os.sep}lib{os.sep}python")
# Attributes every LogRecord has; anything else came from `extra=` and is added to the line.
_STANDARD = set(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime", "taskName"}


def _own_code(filename: str, root: str) -> bool:
    path = os.path.abspath(filename)
    return path.startswith(root) and not any(s in path for s in _SKIP_DIRS)


def where(tb, root: str) -> dict | None:
    """The innermost traceback frame in your own code (else the innermost frame at all)."""
    frames = traceback.extract_tb(tb)
    if not frames:
        return None
    own = [f for f in frames if _own_code(f.filename, root)]
    f = (own or frames)[-1]
    rel = os.path.relpath(f.filename, root) if _own_code(f.filename, root) else f.filename
    return {"file": rel, "line": f.lineno, "func": f.name, "code": (f.line or "").strip()[:200]}


class JSONFormatter(logging.Formatter):
    def __init__(self, root: str | None = None, max_traceback: int = 8000):
        super().__init__()
        self.root = os.path.abspath(root or os.getcwd()) + os.sep
        self.max_traceback = max_traceback

    def format(self, record: logging.LogRecord) -> str:
        out = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage()[:4000],
            "file": os.path.relpath(record.pathname, self.root) if _own_code(record.pathname, self.root)
            else record.pathname,
            "line": record.lineno,
            "func": record.funcName,
        }
        if record.exc_info and record.exc_info[0] is not None:
            etype, evalue, tb = record.exc_info
            out["exc_type"] = etype.__name__
            out["exc_msg"] = str(evalue)[:2000]
            out["where"] = where(tb, self.root)
            out["traceback"] = "".join(traceback.format_exception(etype, evalue, tb))[-self.max_traceback:]
        extra = {k: v for k, v in vars(record).items() if k not in _STANDARD and not k.startswith("_")}
        if extra:
            out["extra"] = extra
        return json.dumps(out, default=str, ensure_ascii=False)


class LogAIHandler(logging.handlers.WatchedFileHandler):
    """Write records at `level` and above (WARNING by default) as JSON lines to `path`.

    `root` is your project's directory (default: the working directory); frames under it, outside
    site-packages, count as your code when logAi points at where an error happened.
    """

    def __init__(self, path: str, level: int = logging.WARNING, root: str | None = None):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        super().__init__(path, encoding="utf-8", delay=True)
        self.setLevel(level)
        self.setFormatter(JSONFormatter(root))


class LogAIStreamHandler(logging.StreamHandler):
    """The same JSON lines on stdout: for platforms that collect your app's output (Render,
    Railway, Heroku...), where logAi reads them back through the platform's log API."""

    def __init__(self, level: int = logging.WARNING, root: str | None = None, stream=None):
        super().__init__(stream or sys.stdout)
        self.setLevel(level)
        self.setFormatter(JSONFormatter(root))


def install(path: str | None = None, level: int = logging.WARNING, root: str | None = None,
            catch_uncaught: bool = True) -> logging.Handler:
    """Add a LogAIHandler for `path` (or a LogAIStreamHandler on stdout when `path` is None or "-")
    to the root logger and, optionally, log uncaught exceptions through it."""
    handler = LogAIStreamHandler(level, root) if path in (None, "-") else LogAIHandler(path, level, root)
    logging.getLogger().addHandler(handler)
    if catch_uncaught:
        previous = sys.excepthook

        def hook(etype, evalue, tb):
            if not issubclass(etype, KeyboardInterrupt):
                logging.getLogger("uncaught").critical("Uncaught exception", exc_info=(etype, evalue, tb))
            previous(etype, evalue, tb)
        sys.excepthook = hook
    return handler
