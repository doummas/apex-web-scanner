"""Bounded response baselines and differential helpers.

A security conclusion drawn from a difference is only as reliable as the
baseline it is compared with.  These helpers normalise common volatile tokens,
sample a response more than once, and expose stability/intermediary signals so
detectors can state uncertainty instead of treating one exchange as ground truth.
They do not decide whether a vulnerability exists.
"""
from __future__ import annotations
import asyncio
import difflib
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from .client import Resp
from .scope import OutOfScope, ScopeViolation, EmergencyStop

_MAX_NORMALISE = 120_000

_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I)
_HEX = re.compile(r"\b[0-9a-f]{16,}\b", re.I)
_TS = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_LONGNUM = re.compile(r"\b\d{10,}\b")
_NONCE_ATTR = re.compile(r"(?i)\b(csrf(?:_token)?|nonce|token|request[_-]?id|trace[_-]?id)([\"']?\s*[:=]\s*)([\"']?)([^\s\"'<>,;]{6,})\3")
_WS = re.compile(r"\s+")


def normalize_dynamic(text: str) -> str:
    """Replace volatile tokens commonly used in comparisons.

    This is used only to decide whether two responses are materially the same.
    It never rewrites retained evidence.
    """
    s = (text or "")[:_MAX_NORMALISE]
    s = _UUID.sub("<UUID>", s)
    s = _TS.sub("<TIMESTAMP>", s)
    s = _NONCE_ATTR.sub(lambda m: f"{m.group(1)}{m.group(2)}<TOKEN>", s)
    s = _HEX.sub("<HEX>", s)
    s = _LONGNUM.sub("<NUMBER>", s)
    return _WS.sub(" ", s).strip()


def similarity(a: str, b: str) -> float:
    na, nb = normalize_dynamic(a), normalize_dynamic(b)
    if na == nb:
        return 1.0
    if not na or not nb:
        return 0.0
    return difflib.SequenceMatcher(None, na[:60_000], nb[:60_000], autojunk=False).ratio()


def content_family(content_type: str) -> str:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if not ct:
        return "unknown"
    if ct.endswith("+json") or "json" in ct:
        return "json"
    if ct.endswith("+xml") or "xml" in ct:
        return "xml"
    if "html" in ct:
        return "html"
    if ct.startswith("text/"):
        return "text"
    return ct


def interference_label(resp: Resp) -> str:
    """Return a non-accusatory label when an intermediary is visible."""
    h = resp.headers
    server = h.get("server", "").lower()
    if "cf-ray" in h or "cloudflare" in server:
        return "cloudflare/CDN"
    if "x-sucuri" in h or "sucuri" in server:
        return "sucuri/WAF"
    if any(k.startswith("x-akamai") for k in h) or "akamai" in server:
        return "akamai/CDN"
    if "x-iinfo" in h:
        return "imperva/WAF"
    if h.get("via") or h.get("x-cache"):
        return "caching proxy"
    return ""


@dataclass
class Baseline:
    url: str
    status: int = 0
    content_type: str = ""
    stable: bool = False
    samples: int = 0
    similarity: float = 0.0
    reason: str = ""
    text: str = ""
    resp: Resp | None = None
    interference: str = ""
    fingerprints: list[tuple[int, str, int]] = field(default_factory=list)

    def context(self) -> dict:
        out: dict = {"baseline_stable": self.stable}
        if self.interference:
            out["interference"] = self.interference
        if self.reason:
            out["baseline_note"] = self.reason
        return out


async def capture(ctx, url: str, samples: int = 2, method: str = "GET", headers: dict | None = None,
                  content: bytes | str | None = None) -> Baseline | None:
    """Fetch a bounded baseline sample set. Returns None on network failure.

    Scope, emergency-stop and cancellation exceptions are never swallowed.
    """
    got: list[Resp] = []
    for _ in range(max(1, min(samples, 3))):
        try:
            r = await ctx.client.request(method, url, headers=headers, content=content)
        except (OutOfScope, ScopeViolation, EmergencyStop, asyncio.CancelledError):
            raise
        except Exception:
            return None
        got.append(r)
    if not got:
        return None
    first = got[0]
    sims = [similarity(first.text, r.text) for r in got[1:]]
    same_status = all(r.status == first.status for r in got)
    same_family = all(content_family(r.content_type) == content_family(first.content_type) for r in got)
    min_sim = min(sims) if sims else 1.0
    stable = same_status and same_family and min_sim >= 0.97
    reasons = []
    if not same_status:
        reasons.append("status varied between baseline samples")
    if not same_family:
        reasons.append("content type varied between baseline samples")
    if sims and min_sim < 0.97:
        reasons.append(f"body similarity {min_sim:.2f} below 0.97")
    b = Baseline(url=url, status=first.status, content_type=first.content_type, stable=stable,
                 samples=len(got), similarity=min_sim, reason="; ".join(reasons), text=first.text,
                 resp=first, interference=interference_label(first),
                 fingerprints=[(r.status, content_family(r.content_type), len(normalize_dynamic(r.text))) for r in got])
    return b


def differs_from(baseline: Baseline, resp: Resp, *, require_status: bool = False,
                 min_similarity: float = 0.97) -> bool:
    """Whether a response materially differs from a captured baseline."""
    if require_status and resp.status != baseline.status:
        return True
    if content_family(resp.content_type) != content_family(baseline.content_type):
        return True
    return similarity(baseline.text, resp.text) < min_similarity


def is_auth_redirect(resp: Resp, baseline: Baseline | None = None) -> bool:
    """Heuristic: redirect to a login-looking location, especially from a baseline that was not redirected."""
    if resp.status not in (301, 302, 303, 307, 308):
        return False
    loc = resp.headers.get("location", "").lower()
    if not re.search(r"(login|signin|sign-in|auth|sso|session)", loc):
        return False
    return not baseline or baseline.status not in (301, 302, 303, 307, 308)


def same_path_shape(url_a: str, url_b: str) -> bool:
    return urlsplit(url_a).path.rstrip("/") == urlsplit(url_b).path.rstrip("/")
