"""URL identity helpers shared by crawling, inventory and application mapping.

Canonicalisation is used only to decide whether two references identify the same
crawl target.  The originally observed URL is always retained.  Meaningful
query parameters are never discarded: only a small, documented set of campaign
tracking parameters is removed, and those are still visible in the stored
original reference.
"""
from __future__ import annotations

from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

# Campaign/session tracking parameters.  Parameters such as ``id``, ``page``,
# ``q``, ``lang`` and ``ref`` are deliberately absent because they frequently
# select content and must remain part of the canonical identity.
TRACKING_PARAMS = {
    "gclid", "dclid", "fbclid", "msclkid", "yclid", "igshid", "mc_cid", "mc_eid",
    "_ga", "_gl", "mkt_tok", "vero_id", "oly_anon_id", "oly_enc_id",
}
TRACKING_PREFIXES = ("utm_",)
DEFAULT_DOCUMENTS = {"/index.html", "/index.htm", "/index.php", "/default.html", "/default.htm"}
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def is_tracking(name: str) -> bool:
    low = (name or "").lower()
    return low in TRACKING_PARAMS or any(low.startswith(p) for p in TRACKING_PREFIXES)


def _normalise_path(path: str) -> str:
    """Normalise escapes that do not change path semantics.

    Unreserved characters are decoded, other escapes use upper-case hex and
    duplicate slashes are collapsed.  Dot segments are left to the origin
    server; resolving them client-side could change access-control semantics.
    """
    path = path or "/"
    out = []
    i = 0
    while i < len(path):
        ch = path[i]
        if ch == "%" and i + 2 < len(path):
            hx = path[i + 1:i + 3]
            try:
                val = int(hx, 16)
            except ValueError:
                out.append(ch)
                i += 1
                continue
            c = chr(val)
            out.append(c if c in _UNRESERVED else "%" + hx.upper())
            i += 3
            continue
        out.append(ch)
        i += 1
    normal = "".join(out)
    while "//" in normal:
        normal = normal.replace("//", "/")
    if normal in DEFAULT_DOCUMENTS:
        return "/"
    for doc in DEFAULT_DOCUMENTS:
        if normal.endswith(doc):
            normal = normal[: -len(doc)] or "/"
            break
    if len(normal) > 1 and normal.endswith("/"):
        normal = normal.rstrip("/") or "/"
    return normal or "/"


def canonicalize(url: str, *, drop_tracking: bool = True) -> str:
    """Return a stable crawl identity, preserving the meaning of the request."""
    try:
        s = urlsplit(url)
    except ValueError:
        return url or ""
    if s.scheme.lower() not in ("http", "https") or not s.netloc:
        return url.split("#", 1)[0]
    scheme = s.scheme.lower()
    host = (s.hostname or "").lower()
    if not host:
        return url.split("#", 1)[0]
    try:
        port = s.port
    except ValueError:
        port = None
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    userinfo = ""
    if s.username:
        userinfo = quote(s.username, safe="") + (":" + quote(s.password or "", safe="") if s.password else "") + "@"
    netloc = userinfo + netloc
    pairs = parse_qsl(s.query, keep_blank_values=True)
    if drop_tracking:
        pairs = [(k, v) for k, v in pairs if not is_tracking(k)]
    # Sorting by key and value makes duplicate parameters deterministic while
    # retaining every non-tracking occurrence.
    pairs.sort(key=lambda kv: (kv[0], kv[1]))
    query = urlencode(pairs, doseq=True)
    return urlunsplit((scheme, netloc, _normalise_path(s.path or "/"), query, ""))


def path_parent(url: str) -> str | None:
    """Return the nearest URL-path ancestor, or None for a root page.

    This is a URL hierarchy hint only.  It is never presented as the observed
    navigation hierarchy.
    """
    try:
        p = urlsplit(url).path or "/"
    except ValueError:
        return None
    if p in ("", "/"):
        return None
    parent = p.rsplit("/", 1)[0] or "/"
    if parent == p:
        return None
    # Rebuild with the same origin.  Fragment and query are intentionally
    # dropped because this is a structural hint, not an observed request.
    s = urlsplit(url)
    return urlunsplit((s.scheme, s.netloc, parent, "", ""))
