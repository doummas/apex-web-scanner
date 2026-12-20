"""Resource inventory: classification, dedupe, completeness states, snapshot diff.

Records only what was observed. Discovery state is tracked separately from
assessment state. Nothing here performs I/O.
"""
from __future__ import annotations

import hashlib
import posixpath
import time
from dataclasses import dataclass, field, asdict
from urllib.parse import urlsplit, unquote

from ..web.urlutil import canonicalize

STATES = ("DISCOVERED", "OBSERVED", "ASSESSED", "PARTIALLY_ASSESSED", "BLOCKED",
          "NOT_TESTED", "OUT_OF_SCOPE", "REMOVED", "UNKNOWN")

_EXT = {
    "html": "html", "htm": "html", "xhtml": "html", "js": "javascript", "mjs": "javascript",
    "cjs": "javascript", "ts": "typescript", "tsx": "typescript", "css": "css", "json": "json",
    "xml": "xml", "pdf": "pdf", "png": "image", "jpg": "image", "jpeg": "image", "gif": "image",
    "svg": "image", "webp": "image", "ico": "image", "avif": "image", "woff": "font",
    "woff2": "font", "ttf": "font", "otf": "font", "eot": "font", "webmanifest": "manifest",
    "wasm": "webassembly", "txt": "text", "map": "source_map", "yaml": "api_spec_candidate",
    "yml": "api_spec_candidate", "doc": "document", "docx": "document", "xls": "document",
    "xlsx": "document", "ppt": "document", "pptx": "document", "csv": "document",
}
_MIME = {
    "text/html": "html", "application/xhtml+xml": "html", "text/javascript": "javascript",
    "application/javascript": "javascript", "text/css": "css", "application/json": "json",
    "application/xml": "xml", "text/xml": "xml", "application/pdf": "pdf",
    "application/manifest+json": "manifest", "application/wasm": "webassembly",
    "text/plain": "text",
}
SENSITIVE_NAMES = {".env", ".htpasswd", ".htaccess", "wp-config.php", "id_rsa", "id_dsa",
                   "credentials", "secrets.json", "config.php.bak", ".npmrc", ".pypirc"}
SENSITIVE_EXT = {"sql", "bak", "old", "orig", "swp", "pem", "key", "p12", "pfx", "kdbx",
                 "dump", "backup", "tar", "gz", "zip", "7z", "rar", "log", "db", "sqlite"}
SENSITIVE_DIRS = {".git", ".svn", ".hg", ".ssh", ".aws"}


def split_url(url: str) -> dict:
    s = urlsplit(url)
    path = unquote(s.path) or "/"
    name = posixpath.basename(path.rstrip("/")) if not path.endswith("/") else ""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name.lstrip(".") else ""
    parent = posixpath.dirname(path.rstrip("/")) or "/"
    return {"host": (s.hostname or "").lower(), "path": path, "name": name, "ext": ext,
            "parent": parent, "has_query": bool(s.query)}


def classify(url: str, mime: str | None = None) -> str:
    """Classify by URL extension and declared MIME only; never reads a body."""
    p = split_url(url)
    if mime:
        base = mime.split(";")[0].strip().lower()
        if base in _MIME:
            return _MIME[base]
        if base.startswith("image/"): return "image"
        if base.startswith("font/") or "font" in base: return "font"
        if base.endswith("+json"): return "json"
        if base.endswith("+xml"): return "xml"
    if p["path"].endswith("/") or not p["ext"]:
        return "page_or_route" if not p["ext"] else "other"
    return _EXT.get(p["ext"], "other")


def is_sensitive(url: str) -> bool:
    """Names that commonly hold secrets/backups. Such resources are metadata-only."""
    p = split_url(url)
    segs = {s.lower() for s in p["path"].split("/") if s}
    return (p["name"].lower() in SENSITIVE_NAMES or p["ext"] in SENSITIVE_EXT
            or bool(segs & SENSITIVE_DIRS))


def body_read_allowed(url: str, size: int | None, max_bytes: int) -> tuple[bool, str]:
    if is_sensitive(url):
        return False, "sensitive resource: metadata-only"
    if size is not None and size > max_bytes:
        return False, f"size {size} exceeds content limit {max_bytes}"
    return True, "bounded read permitted"


@dataclass
class Resource:
    id: str
    url: str
    host: str
    parent_dir: str
    file_name: str
    extension: str
    kind: str
    mime: str | None = None
    size: int | None = None
    status: int | None = None
    last_modified: str | None = None
    etag: str | None = None
    sources: list[str] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    scope: str = "IN_SCOPE"            # IN_SCOPE | OUT_OF_SCOPE | UNKNOWN
    state: str = "DISCOVERED"
    sensitive: bool = False
    related_pages: list[str] = field(default_factory=list)
    related_findings: list[str] = field(default_factory=list)
    content_sha256: str | None = None


def rid(url: str) -> str:
    return "res_" + hashlib.sha256(canonicalize(url).encode()).hexdigest()[:16]


class Inventory:
    """Deduplicating store. One record per canonical URL; sources accumulate."""

    def __init__(self, max_resources: int = 50_000):
        self.max_resources = max_resources
        self._by_id: dict[str, Resource] = {}
        self.dropped = 0           # records refused because of the cap (reported, never silent)
        self.failed_requests = 0
        self.ambiguous = 0

    def observe(self, url: str, *, source: str, now: float | None = None, mime=None, size=None,
                status=None, last_modified=None, etag=None, scope="IN_SCOPE", page: str | None = None,
                observed: bool = False) -> Resource | None:
        now = time.time() if now is None else now
        key = rid(url)
        r = self._by_id.get(key)
        if r is None:
            if len(self._by_id) >= self.max_resources:
                self.dropped += 1
                return None
            p = split_url(canonicalize(url))
            r = Resource(id=key, url=canonicalize(url), host=p["host"], parent_dir=p["parent"],
                         file_name=p["name"], extension=p["ext"], kind=classify(url, mime),
                         first_seen=now, sensitive=is_sensitive(url))
            self._by_id[key] = r
        r.last_seen = now
        if source not in r.sources:
            r.sources.append(source)
        if page and page not in r.related_pages:
            r.related_pages.append(page)
        for attr, val in (("mime", mime), ("size", size), ("status", status),
                          ("last_modified", last_modified), ("etag", etag)):
            if val is not None:
                setattr(r, attr, val)
        if mime:
            r.kind = classify(url, mime)
        r.scope = scope
        if scope == "OUT_OF_SCOPE":
            r.state = "OUT_OF_SCOPE"
        elif observed or status is not None:
            if r.state in ("DISCOVERED", "UNKNOWN"):
                r.state = "OBSERVED"
        return r

    def set_state(self, rid_: str, state: str) -> None:
        if state not in STATES:
            raise ValueError(f"unknown state {state!r}")
        self._by_id[rid_].state = state

    def all(self) -> list[Resource]:
        return sorted(self._by_id.values(), key=lambda r: r.url)

    def get(self, url: str) -> Resource | None:
        return self._by_id.get(rid(url))

    def coverage(self) -> dict:
        rs = self.all()
        by_state = {s: 0 for s in STATES}
        by_kind: dict[str, int] = {}
        for r in rs:
            by_state[r.state] += 1
            by_kind[r.kind] = by_kind.get(r.kind, 0) + 1
        assessed = by_state["ASSESSED"] + by_state["PARTIALLY_ASSESSED"]
        return {
            "total": len(rs), "by_state": by_state, "by_kind": by_kind,
            "assessed": assessed, "unassessed": len(rs) - assessed - by_state["OUT_OF_SCOPE"],
            "excluded": by_state["OUT_OF_SCOPE"], "failed_requests": self.failed_requests,
            "ambiguous_responses": self.ambiguous, "dropped_by_cap": self.dropped,
            "complete": False,  # never claimed: remote filesystems are not enumerable
            "completeness_note": ("Inventory contains observed application resources only; "
                                  "inaccessible server-side files cannot be enumerated."
                                  + (f" {self.dropped} item(s) were dropped by the resource cap." if self.dropped else "")),
        }

    def snapshot(self) -> dict:
        return {r.url: {"status": r.status, "size": r.size, "etag": r.etag, "mime": r.mime,
                        "last_modified": r.last_modified, "content_sha256": r.content_sha256,
                        "kind": r.kind} for r in self.all() if r.scope != "OUT_OF_SCOPE"}

    def export(self) -> dict:
        return {"resources": [asdict(r) for r in self.all()], "coverage": self.coverage()}


def diff_snapshots(old: dict, new: dict) -> dict:
    """Compare two Inventory.snapshot() dicts. A hash change only counts when both sides have a hash."""
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed, status_changed = [], []
    for u in sorted(set(old) & set(new)):
        a, b = old[u], new[u]
        if a.get("status") != b.get("status"):
            status_changed.append({"url": u, "from": a.get("status"), "to": b.get("status")})
        diffs = [k for k in ("size", "etag", "mime", "last_modified") if a.get(k) != b.get(k)
                 and not (a.get(k) is None or b.get(k) is None)]
        if a.get("content_sha256") and b.get("content_sha256") and a["content_sha256"] != b["content_sha256"]:
            diffs.append("content_sha256")
        if diffs:
            changed.append({"url": u, "fields": diffs})
    return {"added": added, "removed": removed, "changed": changed, "status_changed": status_changed}
