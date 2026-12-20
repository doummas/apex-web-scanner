"""Technology fingerprinting from multiple independent indicator classes.

Version claims need evidence: a version string from a single header is recorded as
'inferred' with low confidence, never 'exact'. 'exact' requires two agreeing sources
of different kinds (e.g. header + asset path/meta).
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from ..core.client import Resp


@dataclass
class TechHit:
    product: str
    category: str                 # server, language, cms, js-framework, cdn, proxy, framework
    version: str | None = None
    version_status: str = "unknown"   # exact | inferred | uncertain | unknown
    confidence: str = "low"
    indicators: list[tuple[str, str]] = field(default_factory=list)   # (kind, detail)
    versions_seen: dict[str, str] = field(default_factory=dict)       # kind -> version

    def add(self, kind: str, detail: str, version: str | None = None) -> None:
        if (kind, detail) not in self.indicators:
            self.indicators.append((kind, detail))
        if version:
            self.versions_seen.setdefault(kind, version)

    def finalize(self) -> "TechHit":
        kinds = {k for k, _ in self.indicators}
        self.confidence = "high" if len(kinds) >= 3 else "medium" if len(kinds) == 2 else "low"
        vs = set(self.versions_seen.values())
        if not vs:
            self.version, self.version_status = None, "unknown"
        elif len(vs) > 1:
            self.version, self.version_status = None, "uncertain"
        else:
            self.version = next(iter(vs))
            self.version_status = "exact" if len(self.versions_seen) >= 2 else "inferred"
        return self


_SERVER = re.compile(r"^(?P<n>[A-Za-z][A-Za-z0-9\-_ ]*?)(?:/(?P<v>[0-9][\w.\-]*))?(?:\s|\(|$)")


def fingerprint(resp: Resp) -> list[TechHit]:
    hits: dict[str, TechHit] = {}

    def hit(product: str, category: str) -> TechHit:
        return hits.setdefault(product, TechHit(product, category))

    h = resp.headers
    body = resp.text or ""
    srv = h.get("server", "")
    if srv:
        m = _SERVER.match(srv)
        if m:
            name = m.group("n").strip()
            low = name.lower()
            prod = {"apache": "Apache HTTP Server", "nginx": "nginx", "microsoft-iis": "Microsoft IIS", "litespeed": "LiteSpeed",
                    "cloudflare": "Cloudflare", "gunicorn": "gunicorn", "uvicorn": "uvicorn", "caddy": "Caddy", "openresty": "OpenResty"}.get(low, name)
            cat = "cdn" if prod == "Cloudflare" else "server"
            hit(prod, cat).add("header:server", srv, m.group("v"))
        mp = re.search(r"PHP/([0-9][\w.\-]*)", srv)
        if mp:
            hit("PHP", "language").add("header:server", srv, mp.group(1))
    xp = h.get("x-powered-by", "")
    if xp:
        mp = re.match(r"PHP/?([0-9][\w.\-]*)?", xp)
        if mp:
            hit("PHP", "language").add("header:x-powered-by", xp, mp.group(1))
        elif xp.lower().startswith("express"):
            hit("Express", "framework").add("header:x-powered-by", xp)
        elif "asp.net" in xp.lower():
            hit("ASP.NET", "framework").add("header:x-powered-by", xp)
        else:
            hit(xp.split("/")[0], "framework").add("header:x-powered-by", xp)
    if "cf-ray" in h:
        hit("Cloudflare", "cdn").add("header:cf-ray", h["cf-ray"])
    if "x-envoy-upstream-service-time" in h:
        hit("Envoy", "proxy").add("header:envoy", "x-envoy-upstream-service-time")
    if h.get("via"):
        hit("Reverse proxy (Via)", "proxy").add("header:via", h["via"])
    for c in resp.set_cookies:
        n = c.split("=", 1)[0].strip().lower()
        if n == "phpsessid":
            hit("PHP", "language").add("cookie", "PHPSESSID")
        elif n.startswith("laravel_session"):
            hit("Laravel", "framework").add("cookie", n)
        elif n == "csrftoken" or n == "django_language":
            hit("Django", "framework").add("cookie", n)
        elif n in ("connect.sid",):
            hit("Express", "framework").add("cookie", n)
        elif n.startswith("asp.net_sessionid"):
            hit("ASP.NET", "framework").add("cookie", n)
    # HTML indicators
    mg = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body, re.I)
    if mg:
        g = mg.group(1)
        mm = re.match(r"([A-Za-z][A-Za-z0-9 .\-]*?)\s+([0-9][\w.\-]*)", g)
        name, ver = (mm.group(1), mm.group(2)) if mm else (g, None)
        cat = "cms" if name.lower() in ("wordpress", "drupal", "joomla!", "joomla", "ghost", "hugo") else "generator"
        hit(name, cat).add("meta:generator", g, ver)
    if re.search(r"/wp-content/|/wp-includes/", body):
        hit("WordPress", "cms").add("html:wp-paths", "wp-content/wp-includes references")
    if re.search(r'rel=["\']https://api\.w\.org/', body):
        hit("WordPress", "cms").add("html:api.w.org", "REST discovery link")
    if re.search(r"/sites/default/files|Drupal\.settings", body):
        hit("Drupal", "cms").add("html:drupal", "drupal markers")
    for pat, name in [(r"react(?:\.production|-dom)", "React"), (r"vue(?:\.runtime)?(?:\.min)?\.js|__vue__", "Vue.js"),
                      (r"angular(?:\.min)?\.js|ng-version=", "Angular"), (r"jquery[-.]?([0-9][\w.]*)?(?:\.min)?\.js", "jQuery"),
                      (r"/_next/static", "Next.js"), (r"bootstrap(?:\.min)?\.(?:css|js)", "Bootstrap")]:
        m = re.search(pat, body, re.I)
        if m:
            t = hit(name, "js-framework")
            ver = None
            if name == "jQuery":
                mv = re.search(r"jquery[-.]([0-9]+\.[0-9]+\.[0-9]+)", body, re.I)
                ver = mv.group(1) if mv else None
            t.add("html:script", m.group(0)[:80], ver)
    mv = re.search(r"ng-version=\"([0-9.]+)\"", body)
    if mv and "Angular" in hits:
        hits["Angular"].add("html:ng-version", mv.group(1), mv.group(1))
    return [t.finalize() for t in hits.values()]
