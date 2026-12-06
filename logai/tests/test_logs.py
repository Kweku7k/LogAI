import gzip
import os
import time
from datetime import datetime, timedelta, timezone

from logai import logs

UTC = timezone.utc


def _line(dt, msg):
    return f"{dt:%Y-%m-%d %H:%M:%S},000 app INFO [rid=-] {msg}\n"


def test_window_spans_rotated_and_gz(tmp_path):
    now = datetime(2026, 11, 23, 7, tzinfo=UTC)
    p = tmp_path / "app.log"
    with gzip.open(str(p) + ".2.gz", "wt") as f:
        f.write(_line(now - timedelta(hours=30), "too old"))
        f.write(_line(now - timedelta(hours=23), "from gz"))
    (tmp_path / "app.log.1").write_text(_line(now - timedelta(hours=10), "from .1"))
    p.write_text(_line(now - timedelta(hours=1), "current") + "  continuation line\n"
                 + _line(now + timedelta(minutes=5), "future"))
    got = [l for _, l in logs.window_lines(str(p), now - timedelta(hours=24), now, logs.iso_parser(UTC))]
    assert [g.split("] ")[-1] for g in got] == ["from gz", "from .1", "current", "  continuation line"]


def test_old_rotated_file_skipped_by_mtime(tmp_path):
    now = datetime.now(UTC)
    p = tmp_path / "a.log"
    old = tmp_path / "a.log.1"
    old.write_text(_line(now - timedelta(hours=1), "would match"))
    t = time.time() - 3 * 86400
    os.utime(old, (t, t))
    p.write_text("")
    assert list(logs.window_lines(str(p), now - timedelta(hours=24), now, logs.iso_parser(UTC))) == []


def test_bisect_seek_on_large_file(tmp_path):
    start = datetime(2026, 11, 1, tzinfo=UTC)
    p = tmp_path / "big.log"
    with open(p, "w") as f:
        for i in range(60000):  # ~3.5 MB, one line per 30 s
            f.write(_line(start + timedelta(seconds=30 * i), f"n{i}"))
    now = start + timedelta(seconds=30 * 59999)
    got = list(logs.window_lines(str(p), now - timedelta(hours=1), now, logs.iso_parser(UTC)))
    assert len(got) == 121 and got[-1][1].endswith("n59999")


def test_timestamp_parsers():
    tz = UTC
    assert logs.iso_parser(tz)("[2026-11-22 16:20:31 +0000] [812] [CRITICAL] x") == datetime(2026, 11, 22, 16, 20, 31, tzinfo=UTC)
    assert logs.syslog_parser(tz, 2026)("Nov 22 07:10:01 host sshd[1]: x") == datetime(2026, 11, 22, 7, 10, 1, tzinfo=UTC)
    assert logs.syslog_parser(tz, 2026)("2026-11-22T07:10:01.123+01:00 host x").utcoffset() == timedelta(hours=1)
    assert logs.nginx_access_ts('1.2.3.4 - - [22/Nov/2026:09:01:12 +0000] "GET / HTTP/1.1" 200 1') == datetime(2026, 11, 22, 9, 1, 12, tzinfo=UTC)
    assert logs.nginx_error_parser(tz)("2026/11/22 10:02:41 [error] 1#1: x") == datetime(2026, 11, 22, 10, 2, 41, tzinfo=UTC)
