"""Group noisy log messages into signatures with counts, first/last seen, one sample."""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime

_NORMALIZERS = [
    (re.compile(r"\[rid=[^\]]*\]"), "[rid]"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:\.x)?(?::\d+)?\b"), "<ip>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<addr>"),
    (re.compile(r"\b[0-9a-f]{12,}\b", re.I), "<hex>"),
    (re.compile(r"'[^']{0,200}'"), "'…'"),
    (re.compile(r'"[^"]{0,200}"'), '"…"'),
    (re.compile(r"\d+(?:\.\d+)?"), "N"),
    (re.compile(r"\s+"), " "),
]


def signature(message: str) -> str:
    s = message
    for pat, repl in _NORMALIZERS:
        s = pat.sub(repl, s)
    return s.strip()[:240]


def group(items: list[tuple[datetime, str]], top: int = 15, sample_len: int = 600) -> list[dict]:
    """items: (timestamp, already-redacted message)."""
    buckets: dict[str, dict] = {}
    for ts, msg in items:
        sig = signature(msg)
        b = buckets.get(sig)
        if b is None:
            buckets[sig] = {"signature": sig, "count": 1, "first_seen": ts, "last_seen": ts,
                            "sample": msg[:sample_len]}
        else:
            b["count"] += 1
            b["first_seen"] = min(b["first_seen"], ts)
            b["last_seen"] = max(b["last_seen"], ts)
    ranked = sorted(buckets.values(), key=lambda b: (-b["count"], b["signature"]))[:top]
    for b in ranked:
        b["first_seen"] = b["first_seen"].isoformat()
        b["last_seen"] = b["last_seen"].isoformat()
    return ranked


def top(counter: Counter, n: int = 10) -> list[dict]:
    return [{"key": k, "count": c} for k, c in counter.most_common(n)]
