"""WordPress detection, core version evidence, plugin and theme discovery (no dictionary probing)."""
from __future__ import annotations
import json, re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from urllib.parse import urlsplit, urljoin
from ..core.client import Resp

PLUGIN_RE = re.compile(r"/wp-content/plugins/([A-Za-z0-9_\-]+)/([^\"'\s)>?#]*)(?:\?[^\"'\s>]*?ver=([0-9][\w.\-]*))?")
THEME_RE = re.compile(r"/wp-content/themes/([A-Za-z0-9_\-]+)/([^\"'\s)>?#]*)(?:\?[^\"'\s>]*?ver=([0-9][\w.\-]*))?")
CORE_ASSET_RE = re.compile(r"/wp-(?:includes|admin)/[^\"'\s)>?#]+\?[^\"'\s>]*?ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)")
CORE_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")


@dataclass
class Signal:
    kind: str
    detail: str
    strength: str = "medium"   # weak | medium | strong


@dataclass
class Detection:
    detected: bool = False
    confidence: str = "low"
    signals: list[Signal] = field(default_factory=list)


@dataclass
class VersionEvidence:
    kind: str
    version: str
    source: str


@dataclass
class VersionResult:
    version: str | None
    status: str                 # exact | inferred | uncertain | unknown
    evidence: list[VersionEvidence] = field(default_factory=list)


def detect_wordpress(root: Resp, rest_index: dict | None, login: Resp | None) -> Detection:
    d = Detection()
    t = root.text
    if re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress', t, re.I):
        d.signals.append(Signal("generator-meta", "meta generator names WordPress", "medium"))
    if re.search(r"/wp-(?:content|includes)/", t):
        d.signals.append(Signal("asset-paths", "wp-content/wp-includes asset paths", "medium"))
    if re.search(r'rel=["\']https://api\.w\.org/', t) or "api.w.org" in root.headers.get("link", ""):
        d.signals.append(Signal("rest-discovery-link", "api.w.org link relation", "medium"))
    if rest_index and isinstance(rest_index, dict) and any(n.startswith("wp/") for n in rest_index.get("namespaces", [])):
        d.signals.append(Signal("rest-index", "REST index lists wp/v2 namespace", "strong"))
    if login is not None and login.status == 200 and re.search(r'name=["\']log["\']|id=["\']user_login["\']', login.text):
        d.signals.append(Signal("login-form", "wp-login.php serves the WordPress login form", "strong"))
    kinds = {s.kind for s in d.signals}
    d.detected = len(kinds) >= 2   # never on a single signal
    d.confidence = "high" if len(kinds) >= 3 else "medium" if len(kinds) == 2 else "low"
    return d


def core_version_evidence(root: Resp, feed: Resp | None, readme: Resp | None) -> VersionResult:
    ev: list[VersionEvidence] = []
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+([0-9][\w.\-]*)', root.text, re.I)
    if m:
        ev.append(VersionEvidence("generator-meta", m.group(1), root.url))
    vers = [v for v in CORE_ASSET_RE.findall(root.text) if CORE_VERSION_RE.match(v)]
    if vers:
        v, cnt = Counter(vers).most_common(1)[0]
        if cnt >= 2:     # a single ?ver= is too weak: plugins can reuse the query string
            ev.append(VersionEvidence("core-asset-ver", v, f"{cnt} wp-includes/wp-admin assets"))
    if feed is not None and feed.status == 200:
        fm = re.search(r"<generator>https?://wordpress\.org/\?v=([0-9][\w.\-]*)</generator>", feed.text)
        if fm:
            ev.append(VersionEvidence("rss-generator", fm.group(1), feed.url))
    if readme is not None and readme.status == 200:
        rm = re.search(r"Version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", readme.text)
        if rm and "WordPress" in readme.text:
            ev.append(VersionEvidence("readme-html", rm.group(1), readme.url))
    by_kind = {e.kind: e.version for e in ev}
    vs = set(by_kind.values())
    if not vs:
        return VersionResult(None, "unknown", ev)
    if len(vs) > 1:
        return VersionResult(None, "uncertain", ev)
    return VersionResult(next(iter(vs)), "exact" if len(by_kind) >= 2 else "inferred", ev)


@dataclass
class Component:
    kind: str                         # plugin | theme
    slug: str
    refs: set[str] = field(default_factory=set)
    ver_hints: list[str] = field(default_factory=list)
    name: str | None = None
    version: str | None = None
    version_status: str = "unknown"
    version_evidence: list[VersionEvidence] = field(default_factory=list)
    confidence: str = "low"
    discovery: list[str] = field(default_factory=list)
    installed: str = "referenced"     # referenced | present (readme/style.css reachable)
    active: bool | None = None
    latest_version: str | None = None
    parent: str | None = None
    advisories: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["refs"] = sorted(self.refs)
        d["version_evidence"] = [asdict(e) for e in self.version_evidence]
        return d


def extract_components(texts: dict[str, str]) -> dict[tuple[str, str], Component]:
    """texts: url -> body of HTML/JS/CSS already fetched. Only slugs that appear in the target's own resources."""
    comps: dict[tuple[str, str], Component] = {}
    for src, body in texts.items():
        for kind, rx in (("plugin", PLUGIN_RE), ("theme", THEME_RE)):
            for m in rx.finditer(body):
                slug, rest, ver = m.group(1), m.group(2), m.group(3)
                c = comps.setdefault((kind, slug.lower()), Component(kind, slug.lower()))
                c.refs.add(f"{rest}")
                if ver:
                    c.ver_hints.append(ver)
                if src not in c.discovery:
                    c.discovery.append(src)
    return comps


def finalize_from_hints(c: Component) -> None:
    """Provisional identification from references alone."""
    n = len(c.refs)
    c.confidence = "medium" if n >= 2 else "low"
    if c.ver_hints:
        v, cnt = Counter(c.ver_hints).most_common(1)[0]
        c.version_evidence.append(VersionEvidence("asset-ver", v, f"?ver= on {cnt} asset reference(s)"))


def apply_readme(c: Component, resp: Resp | None) -> None:
    if resp is None or resp.status != 200 or "text/html" in resp.content_type.lower():
        return
    txt = resp.text
    nm = re.match(r"\s*===\s*(.+?)\s*===", txt)
    st = re.search(r"^\s*Stable tag:\s*([0-9][\w.\-]*)", txt, re.I | re.M)
    if nm or st:
        c.installed = "present"
        c.name = nm.group(1) if nm else c.name
        c.confidence = "high"
        c.discovery.append("readme.txt")
        if st:
            c.version_evidence.append(VersionEvidence("readme-stable-tag", st.group(1), resp.url))


def apply_style_css(c: Component, resp: Resp | None) -> None:
    if resp is None or resp.status != 200 or "html" in resp.content_type.lower():
        return
    txt = resp.text[:4000]
    nm = re.search(r"^\s*Theme Name:\s*(.+)$", txt, re.M)
    if not nm:
        return
    c.installed = "present"
    c.confidence = "high"
    c.name = nm.group(1).strip()
    c.discovery.append("style.css")
    vm = re.search(r"^\s*Version:\s*([0-9][\w.\-]*)", txt, re.M)
    if vm:
        c.version_evidence.append(VersionEvidence("style-css-header", vm.group(1), resp.url))
    tm = re.search(r"^\s*Template:\s*([\w\-]+)", txt, re.M)
    if tm:
        c.parent = tm.group(1)


def resolve_version(c: Component) -> None:
    by_kind = {e.kind: e.version for e in c.version_evidence}
    vs = set(by_kind.values())
    if not vs:
        c.version, c.version_status = None, "unknown"
    elif len(vs) > 1:
        c.version, c.version_status = None, "uncertain"
    else:
        c.version = next(iter(vs))
        c.version_status = "exact" if len(by_kind) >= 2 else "inferred"
