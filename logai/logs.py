"""Read log lines inside a time window, across rotated files (.1, .2.gz, ...).

Lines without a timestamp (tracebacks, continuation lines) inherit the
timestamp of the last line that had one, so multi-line records stay intact.
"""
from __future__ import annotations

import glob
import gzip
import io
import os
import re
from datetime import datetime
from typing import Callable, Iterator, Optional

TsParser = Callable[[str], Optional[datetime]]

_ROT = re.compile(r"\.(\d+)(\.gz)?$")


def rotated_files(path: str) -> list[str]:
    """Oldest first: path.N.gz ... path.2.gz, path.1, path."""
    found = []
    for p in glob.glob(glob.escape(path) + ".*"):
        m = _ROT.search(p[len(path):])
        if m and p[len(path):] == m.group(0):
            found.append((int(m.group(1)), p))
    found.sort(reverse=True)
    out = [p for _, p in found]
    if os.path.exists(path):
        out.append(path)
    return out


def _open(path: str):
    if path.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def _seek_window_start(f, size: int, since: datetime, parse: TsParser) -> None:
    """Binary-search a plain file for roughly the first line at/after `since`,
    so a huge un-rotated log isn't read from the top."""
    lo, hi = 0, size
    while hi - lo > 64 * 1024:
        mid = (lo + hi) // 2
        f.seek(mid)
        f.readline()  # skip partial line
        ts = None
        for _ in range(200):  # find the next timestamped line
            line = f.readline()
            if not line:
                break
            ts = parse(line)
            if ts:
                break
        if ts is None or ts >= since:
            hi = mid
        else:
            lo = mid
    f.seek(lo)
    if lo:
        f.readline()


def window_lines(path: str, since: datetime, until: datetime, parse: TsParser,
                 max_bytes: int = 200_000_000) -> Iterator[tuple[datetime, str]]:
    for p in rotated_files(path):
        try:
            if os.path.getmtime(p) < since.timestamp():
                continue  # whole file is older than the window
        except OSError:
            continue
        with _open(p) as f:
            if not p.endswith(".gz"):
                size = os.path.getsize(p)
                if size > 1_000_000:
                    _seek_window_start(f, size, since, parse)
            read = 0
            current: Optional[datetime] = None
            for line in f:
                read += len(line)
                if read > max_bytes:
                    break
                ts = parse(line)
                if ts:
                    current = ts
                if current is None or current < since:
                    continue
                if current > until:
                    break
                yield current, line.rstrip("\n")


# ---- timestamp parsers -------------------------------------------------------

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(Z|[+-]\d{2}:?\d{2})?")
_SYSLOG = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) ")
_NGINX_ACCESS = re.compile(r"\[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]")
_NGINX_ERROR = re.compile(r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2}) ")
_GUNICORN = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([+-]\d{4})\]")


def iso_parser(tz) -> TsParser:
    """'2026-11-23 07:00:01,123 ...', '2026-11-23T07:00:01.12+00:00 ...',
    and gunicorn's '[2026-11-23 07:00:01 +0000] ...'."""
    def parse(line: str) -> Optional[datetime]:
        m = _GUNICORN.match(line)
        if m:
            return datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S %z")
        m = _ISO.match(line)
        if not m:
            return None
        dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}")
        off = m.group(3)
        if off:
            if off == "Z":
                off = "+00:00"
            elif ":" not in off:
                off = off[:3] + ":" + off[3:]
            return datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{off}")
        return dt.replace(tzinfo=tz)
    return parse


_JSON_TS = re.compile(r'^\{\s*"ts"\s*:\s*"([^"]+)"')


def json_parser(tz) -> TsParser:
    """JSON lines that start with {"ts": "<ISO time>", ... (logai.handler writes them that way)."""
    iso = iso_parser(tz)

    def parse(line: str) -> Optional[datetime]:
        m = _JSON_TS.match(line)
        return iso(m.group(1)) if m else None
    return parse


def syslog_parser(tz, year: int) -> TsParser:
    """Both RFC3339 (Ubuntu 24.04 rsyslog) and legacy 'Nov 23 07:00:01'."""
    iso = iso_parser(tz)

    def parse(line: str) -> Optional[datetime]:
        dt = iso(line)
        if dt:
            return dt
        m = _SYSLOG.match(line)
        if not m or m.group(1) not in _MONTHS:
            return None
        return datetime(year, _MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)),
                        int(m.group(4)), int(m.group(5)), tzinfo=tz)
    return parse


def nginx_access_ts(line: str) -> Optional[datetime]:
    m = _NGINX_ACCESS.search(line)
    if not m or m.group(2) not in _MONTHS:
        return None
    d, mon, y, H, M, S, off = m.groups()
    return datetime.strptime(f"{y}-{_MONTHS[mon]:02d}-{d} {H}:{M}:{S} {off}", "%Y-%m-%d %H:%M:%S %z")


def nginx_error_parser(tz) -> TsParser:
    def parse(line: str) -> Optional[datetime]:
        m = _NGINX_ERROR.match(line)
        if not m:
            return None
        return datetime(*map(int, m.groups()), tzinfo=tz)
    return parse


# uwsgi stamps request lines and its own banners with a ctime in brackets:
#   '[pid: 12|app: 0|req: 5/9] 1.2.3.4 () {40 vars in 700 bytes} [Wed Dec  3 05:11:44 2026] GET / => ...'
#   '*** Starting uWSGI 2.0.28 (64bit) on [Wed Dec  3 05:24:20 2026] ***'
_UWSGI = re.compile(r"\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})\]")
# uwsgi's own messages: 'Mon Nov 23 02:11:45 2026 - *** HARAKIRI ON WORKER 3 ... ***'
_UWSGI_MSG = re.compile(r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4}) - ")
# Celery --logfile: '[2026-12-03 05:11:44,952: INFO/MainProcess] ...'
_CELERY = re.compile(r"^\[(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}),\d+: ")


def uwsgi_parser(tz) -> TsParser:
    """uwsgi ctime stamps (server local time), falling back to ISO for lines the app logs itself."""
    iso = iso_parser(tz)

    def parse(line: str) -> Optional[datetime]:
        m = _UWSGI_MSG.match(line) or _UWSGI.search(line)
        if m and m.group(1) in _MONTHS:
            mon, d, H, M, S, y = m.groups()
            return datetime(int(y), _MONTHS[mon], int(d), int(H), int(M), int(S), tzinfo=tz)
        return iso(line)
    return parse


def celery_parser(tz) -> TsParser:
    def parse(line: str) -> Optional[datetime]:
        m = _CELERY.match(line)
        if not m:
            return None
        return datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}").replace(tzinfo=tz)
    return parse


def read_new(path: str, state: dict | None, max_bytes: int = 20_000_000) -> tuple[list[str], dict]:
    """Lines appended to `path` since the last call. `state` = {inode, offset}. The first call
    starts at the end (no history). After rotation, finishes the old file (path.1) first."""
    import os
    out: list[str] = []

    def scan(p: str, start: int) -> int:
        with open(p, "rb") as f:
            f.seek(start)
            data = f.read(max_bytes)
        cut = data.rfind(b"\n") + 1   # keep a trailing partial line for next time
        out.extend(raw.decode("utf-8", "replace") for raw in data[:cut].splitlines())
        return start + cut

    try:
        st = os.stat(path)
    except FileNotFoundError:
        return [], state or {}
    if not state:
        return [], {"inode": st.st_ino, "offset": st.st_size}
    if state.get("inode") != st.st_ino:
        try:
            if os.stat(path + ".1").st_ino == state.get("inode"):
                scan(path + ".1", state.get("offset", 0))
        except FileNotFoundError:
            pass
        offset = 0
    else:
        offset = state.get("offset", 0)
        if st.st_size < offset:
            offset = 0
    return out, {"inode": st.st_ino, "offset": scan(path, offset)}
