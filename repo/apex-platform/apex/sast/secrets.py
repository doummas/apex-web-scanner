"""High-signal secret detection. Values are never stored, printed or used."""
from __future__ import annotations
import re
from pathlib import Path

PATTERNS = [
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"), "high"),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "high"),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    ("Stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "high"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "medium"),
]
SKIP_SUFFIX = {".png", ".jpg", ".gif", ".zip", ".gz", ".pdf", ".ico", ".woff", ".woff2", ".pyc", ".db", ".sqlite"}


def scan_text(path: str, text: str) -> list[dict]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        for name, rx, sev in PATTERNS:
            if rx.search(line):
                out.append({"file": path, "line": i, "kind": name, "severity": sev})
    return out


def scan_dir(root: str | Path) -> list[dict]:
    root = Path(root)
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts and p.suffix.lower() not in SKIP_SUFFIX and p.stat().st_size < 1_000_000]
    out: list[dict] = []
    for f in files:
        try:
            out += scan_text(str(f), f.read_text(errors="ignore"))
        except OSError:
            pass
    return out
