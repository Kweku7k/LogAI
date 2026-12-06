"""Mask secrets and PII before anything leaves the box (email or OpenRouter)."""
from __future__ import annotations

import re

_RULES: list[tuple[re.Pattern, str]] = [
    # Connection strings / any URI with credentials: postgres://user:pass@host -> postgres://***:***@host
    (re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.\-]*://)[^\s:/@'\"]+:[^\s@'\"]+@"), r"\1***:***@"),
    # Authorization headers
    (re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=\-]{8,}"), r"\1 ***"),
    # JWTs
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}"), "<jwt>"),
    # Well-known key formats
    (re.compile(r"\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{8,}"), r"\1_\2_***"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}"), "sk-***"),
    (re.compile(r"\bre_[A-Za-z0-9_]{16,}"), "re_***"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), "xox*-***"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA***"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "gh*_***"),
    (re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"), "https://hooks.slack.com/services/***"),
    # key=value / key: value secrets (query strings, env lines, JSON-ish)
    (re.compile(
        r"(?i)([\"']?\b[\w\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|"
        r"private[_\-]?key|signature|authorization|cookie)[\w\-]*[\"']?\s*[=:]\s*)"
        r"(\"[^\"]*\"|'[^']*'|[^\s&,;\"'}]+)"),
     r"\1***"),
    # Short numeric secrets: otp=123456, pin: 1234, code=...
    (re.compile(r"(?i)\b(otp|pin|code|passcode)([\"']?\s*[=:]\s*[\"']?)\d{4,8}\b"), r"\1\2***"),
    # Emails
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b"), r"***@\1"),
    # Phone numbers in international format (local formats: [redaction] extra_patterns)
    (re.compile(r"(?<![\w.])\+\d{10,14}\b"), "<phone>"),
    # Long opaque tokens (hex/base64-ish, 32+ chars)
    (re.compile(r"\b[A-Fa-f0-9]{32,}\b"), "<hex>"),
    (re.compile(r"\b(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{40,}\b"), "<token>"),
]

_IPV4 = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6 = re.compile(r"\b((?:[0-9a-fA-F]{1,4}:){3})(?:[0-9a-fA-F]{0,4}:){1,4}[0-9a-fA-F]{1,4}\b")


_EXTRA: list[re.Pattern] = []


def configure(cfg) -> None:
    """Load [redaction] extra_patterns from the config. Each match becomes <redacted>."""
    _EXTRA.clear()
    for raw in cfg.get("redaction.extra_patterns", []) or []:
        _EXTRA.append(re.compile(raw))


def redact(text: str, mask_ips: bool = False) -> str:
    if not text:
        return text
    for pattern, repl in _RULES:
        text = pattern.sub(repl, text)
    for pattern in _EXTRA:
        text = pattern.sub("<redacted>", text)
    if mask_ips:
        text = _IPV4.sub(r"\1.x", text)
        text = _IPV6.sub(r"\1x", text)
    return text


def redact_obj(obj, mask_ips: bool = False):
    """Recursively redact every string in a JSON-like structure (keys included)."""
    if isinstance(obj, str):
        return redact(obj, mask_ips)
    if isinstance(obj, list):
        return [redact_obj(v, mask_ips) for v in obj]
    if isinstance(obj, dict):
        return {redact(str(k), mask_ips): redact_obj(v, mask_ips) for k, v in obj.items()}
    return obj
