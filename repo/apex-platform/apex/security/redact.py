"""Central secret redaction for logs, findings, reports, API output and plugin errors."""
from __future__ import annotations

import re

MASK = "[REDACTED]"
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
                     "x-auth-token", "x-csrf-token", "x-amz-security-token"}
SENSITIVE_KEYS = re.compile(r"(pass(word|wd)?|secret|token|api[_-]?key|authorization|cookie|session|"
                            r"private[_-]?key|credential|bearer|client[_-]?secret)", re.I)
_PATTERNS = [
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + MASK),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), MASK),   # JWT
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), MASK),                                  # AWS key id
    (re.compile(r"\bapx_[A-Za-z0-9_-]{20,}"), MASK),                                      # APEX tokens
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), MASK),                                  # GitHub tokens
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), MASK),
    (re.compile(r"(?i)\b((?:pass(?:word|wd)?|secret|token|api[_-]?key|client[_-]?secret)\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s&,;\"']+)"),
     r"\1" + MASK),
]


def redact_text(s: str) -> str:
    if not isinstance(s, str):
        return s
    for rx, rep in _PATTERNS:
        s = rx.sub(rep, s)
    return s


def redact_headers(h: dict) -> dict:
    return {k: (MASK if str(k).lower() in SENSITIVE_HEADERS else redact_text(str(v))) for k, v in (h or {}).items()}


def redact(obj, _depth: int = 0):
    """Deep-redact dict/list/str structures. Keys that look sensitive have their values masked."""
    if _depth > 20:
        return MASK
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and (k.lower() in SENSITIVE_HEADERS or SENSITIVE_KEYS.search(k)) and not isinstance(v, (dict, list)):
                out[k] = MASK
            else:
                out[k] = redact(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact(v, _depth + 1) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj
