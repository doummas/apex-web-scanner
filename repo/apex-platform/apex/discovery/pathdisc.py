"""Controlled path discovery: validation, planning, outcome classification.

No network I/O here. `plan()` builds a bounded, deduplicated candidate list and
explains everything skipped (also used for dry-run, which generates no traffic).
A caller executes the plan through the central scope/budget-enforced client and
feeds responses to `classify_response()`.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import unquote, urlsplit

from .inventory import is_sensitive

OUTCOMES = ("ACCESSIBLE", "INACCESSIBLE", "REDIRECT", "NOT_FOUND", "AMBIGUOUS",
            "BLOCKED_BY_AUTHORIZATION", "NOT_TESTED", "INFERRED")
MAX_DICT_BYTES = 256 * 1024
MAX_DICT_ENTRIES = 5000
MAX_SEGMENT = 128
MAX_PATH = 512
_OK = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/-]+$")


@dataclass
class Dictionary:
    entries: list[str]
    rejected: list[dict] = field(default_factory=list)
    duplicates: int = 0
    truncated: bool = False


def validate_dictionary(raw: bytes | str, max_entries: int = MAX_DICT_ENTRIES) -> Dictionary:
    """Treat an uploaded path list as hostile. Never raises on content; reports rejections."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    if len(raw) > MAX_DICT_BYTES:
        raise ValueError(f"dictionary exceeds {MAX_DICT_BYTES} bytes")
    if b"\x00" in raw:
        raise ValueError("dictionary contains NUL bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("dictionary must be UTF-8")
    out, seen, rej, dups = [], set(), [], 0
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        p = normalise_candidate(line)
        if isinstance(p, tuple):
            rej.append({"line": n, "value": line[:80], "reason": p[1]})
            continue
        if p in seen:
            dups += 1
            continue
        if len(out) >= max_entries:
            return Dictionary(out, rej, dups, truncated=True)
        seen.add(p)
        out.append(p)
    return Dictionary(out, rej, dups)


def normalise_candidate(value: str) -> str | tuple[str, str]:
    """Return a normalised absolute path, or ('reject', reason)."""
    if "://" in value or value.startswith("//"):
        return ("reject", "absolute URLs are not accepted; paths only")
    if "?" in value or "#" in value:
        return ("reject", "query/fragment not allowed in path candidates")
    if len(value) > MAX_PATH:
        return ("reject", "path too long")
    if not _OK.match(value):
        return ("reject", "illegal characters")
    dec = unquote(value)
    if "\\" in dec or "\x00" in dec or re.search(r"[\x00-\x1f]", dec):
        return ("reject", "control or backslash characters")
    segs = [s for s in dec.split("/") if s]
    if any(s in (".", "..") for s in segs):
        return ("reject", "dot segments / traversal not allowed")
    if any(len(s) > MAX_SEGMENT for s in segs):
        return ("reject", "segment too long")
    path = "/" + "/".join(segs)
    return path + "/" if value.endswith("/") and path != "/" else path


@dataclass
class Plan:
    candidates: list[dict]
    skipped: list[dict]
    est_requests: int
    budget: int
    notes: list[str]

    def explain(self) -> dict:
        reasons: dict[str, int] = {}
        for s in self.skipped:
            reasons[s["reason"]] = reasons.get(s["reason"], 0) + 1
        return {"planned": len(self.candidates), "estimated_requests": self.est_requests,
                "request_budget": self.budget, "skipped": len(self.skipped),
                "skipped_by_reason": reasons, "notes": self.notes, "network_traffic": False}


def plan(origin: str, sources: dict[str, list[str]], *, max_candidates: int, request_budget: int,
         depth_limit: int = 6, scope_check: Callable[[str], bool] | None = None,
         known: set[str] | None = None, lab_mode: bool = False,
         excluded_prefixes: tuple[str, ...] = ()) -> Plan:
    """sources maps provenance label -> raw paths (observed_reference, sitemap, approved_list...).

    Each candidate costs 1 request (HEAD/metadata) + 1 baseline request per origin. The plan never
    exceeds min(max_candidates, request_budget - baseline).
    """
    known = known or set()
    cap = max(0, min(max_candidates, request_budget - 1))
    cands, skipped, seen = [], [], set()
    notes = ["Metadata-only requests (HEAD or bounded GET) are used; bodies of sensitive names are never read."]
    for label, paths in sources.items():
        for raw in paths:
            p = normalise_candidate(raw)
            if isinstance(p, tuple):
                skipped.append({"path": raw[:80], "source": label, "reason": p[1]})
                continue
            if p in seen:
                skipped.append({"path": p, "source": label, "reason": "duplicate"})
                continue
            seen.add(p)
            if p in known:
                skipped.append({"path": p, "source": label, "reason": "already observed"})
                continue
            if any(p.startswith(x) for x in excluded_prefixes):
                skipped.append({"path": p, "source": label, "reason": "excluded by configuration"})
                continue
            if len([s for s in p.split("/") if s]) > depth_limit:
                skipped.append({"path": p, "source": label, "reason": "exceeds maximum directory depth"})
                continue
            if scope_check is not None and not scope_check(origin.rstrip("/") + p):
                skipped.append({"path": p, "source": label, "reason": "out of scope"})
                continue
            if label == "lab_dictionary" and not lab_mode:
                skipped.append({"path": p, "source": label, "reason": "broad dictionaries are laboratory-only"})
                continue
            if len(cands) >= cap:
                skipped.append({"path": p, "source": label, "reason": "request budget / candidate cap reached"})
                continue
            cands.append({"path": p, "source": label, "metadata_only": is_sensitive(p)})
    if any(s["reason"].startswith("request budget") for s in skipped):
        notes.append("Remaining candidates were NOT tested; inventory beyond the cap is unknown.")
    return Plan(cands, skipped, len(cands) + (1 if cands else 0), request_budget, notes)


@dataclass
class Baseline:
    """Response to a deliberately non-existent path; used to detect soft-404s."""
    status: int
    length: int | None
    content_type: str | None


def classify_response(status: int | None, *, redirect_target_in_scope: bool | None = None,
                      length: int | None = None, content_type: str | None = None,
                      baseline: Baseline | None = None, auth_blocked: bool = False,
                      error: bool = False) -> dict:
    """Map one observation to an outcome. Never a vulnerability verdict."""
    if error or status is None:
        return {"outcome": "NOT_TESTED", "reason": "no response obtained"}
    if status in (301, 302, 303, 307, 308):
        if redirect_target_in_scope is False:
            return {"outcome": "BLOCKED_BY_AUTHORIZATION", "reason": "redirect target out of scope; not followed"}
        return {"outcome": "REDIRECT", "reason": f"HTTP {status}"}
    if status in (401, 403):
        return {"outcome": "BLOCKED_BY_AUTHORIZATION" if auth_blocked else "INACCESSIBLE",
                "reason": f"HTTP {status}: access refused; existence is not established"}
    if status in (404, 410):
        return {"outcome": "NOT_FOUND", "reason": f"HTTP {status}"}
    if status == 200:
        if baseline and baseline.status == 200 and (
                baseline.length == length or (baseline.content_type == content_type and length is None)):
            return {"outcome": "AMBIGUOUS", "reason": "response matches the not-found baseline (soft-404 pattern)"}
        return {"outcome": "ACCESSIBLE", "reason": "HTTP 200 differing from baseline"}
    if status >= 500 or status == 429:
        return {"outcome": "AMBIGUOUS", "reason": f"HTTP {status}: server error/rate limit; retry later"}
    return {"outcome": "AMBIGUOUS", "reason": f"HTTP {status}"}
