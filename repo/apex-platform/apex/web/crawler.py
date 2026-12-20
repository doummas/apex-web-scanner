"""Bounded, scope-aware, robots-respecting crawler.

The crawler records what it actually observed.  It does not invent pages,
links, forms or security controls.  Discovered-but-unvisited URLs remain
explicitly marked so the application map can distinguish absence of evidence
from evidence of absence.

Discovery combines HTTP responses, HTML attributes, robots-declared sitemaps,
recursive sitemap indexes and observed alternate sitemap references.  Browser
execution is deliberately a separate module; this crawler never claims that
client-side behaviour was observed.
"""
from __future__ import annotations
import asyncio
import hashlib
import re
import time
from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from ..core.context import ScanContext
from ..core.scope import ScopeViolation, OutOfScope
from .urlutil import canonicalize, path_parent

RESOURCE_RELS = {"stylesheet": "stylesheet", "icon": "image", "manifest": "manifest",
                 "preload": "preload", "modulepreload": "module", "apple-touch-icon": "image"}
SECURITY_HEADERS = {
    "content-security-policy": "content_security_policy",
    "strict-transport-security": "strict_transport_security",
    "x-frame-options": "x_frame_options",
    "x-content-type-options": "x_content_type_options",
    "referrer-policy": "referrer_policy",
    "permissions-policy": "permissions_policy",
    "cross-origin-opener-policy": "cross_origin_opener_policy",
    "cross-origin-resource-policy": "cross_origin_resource_policy",
}
PAGINATION_RELS = {"next", "prev", "previous", "first", "last"}


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: set[str] = set()
        self.pagination: dict[str, str] = {}
        self.scripts: set[str] = set()
        self.resources: list[dict] = []
        self.forms: list[dict] = []
        self.sitemaps: set[str] = set()
        self.alternates: list[dict] = []
        self.title_parts: list[str] = []
        self.canonical: str | None = None
        self.base: str | None = None
        self.generator: str | None = None
        self.refresh: str | None = None
        self._form: dict | None = None
        self._in_title = False
        self._in_style = False

    def _resource(self, url: str, kind: str, **attrs) -> None:
        if url:
            self.resources.append({"url": url, "kind": kind, **{k: v for k, v in attrs.items() if v}})

    def _srcset(self, value: str, kind: str = "image") -> None:
        for part in (value or "").split(","):
            candidate = part.strip().split(" ", 1)[0]
            if candidate:
                self._resource(candidate, kind, from_attr="srcset")

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "base" and a.get("href") and self.base is None:
            self.base = a["href"]
        if tag == "a" and a.get("href"):
            self.links.add(a["href"])
            rels = {x.lower() for x in (a.get("rel") or "").split()}
            for rel in rels & PAGINATION_RELS:
                self.pagination.setdefault(rel, a["href"])
        elif tag == "area" and a.get("href"):
            self.links.add(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.add(a["src"])
            self._resource(a["src"], "script", integrity=a.get("integrity"), crossorigin=a.get("crossorigin"))
        elif tag == "link" and a.get("href"):
            rels = {x.lower() for x in (a.get("rel") or "").split()}
            if "canonical" in rels:
                self.canonical = a["href"]
            if "sitemap" in rels:
                self.sitemaps.add(a["href"])
            for rel in rels & PAGINATION_RELS:
                self.pagination.setdefault(rel, a["href"])
            for rel in rels:
                if rel in RESOURCE_RELS:
                    kind = a.get("as") if rel in ("preload", "modulepreload") and a.get("as") else RESOURCE_RELS[rel]
                    self._resource(a["href"], kind, rel=rel, integrity=a.get("integrity"),
                                   crossorigin=a.get("crossorigin"))
                    if rel == "stylesheet":
                        self.links.add(a["href"])
                    break
            if "alternate" in rels:
                self.alternates.append({"href": a["href"], "type": a.get("type"),
                                        "hreflang": a.get("hreflang"), "title": a.get("title")})
        elif tag in ("img", "source") and a.get("src"):
            self._resource(a["src"], "image", alt=a.get("alt"))
        if tag in ("img", "source") and a.get("srcset"):
            self._srcset(a["srcset"])
        if tag in ("img", "source", "iframe", "script") and a.get("data-src"):
            self._resource(a["data-src"], "image" if tag in ("img", "source") else "frame" if tag == "iframe" else "script",
                           lazy=True)
        if tag in ("img", "source") and a.get("data-srcset"):
            self._srcset(a["data-srcset"])
        if tag == "video" and a.get("poster"):
            self._resource(a["poster"], "image")
        if tag in ("audio", "video") and a.get("src"):
            self._resource(a["src"], "media")
        elif tag == "track" and a.get("src"):
            self._resource(a["src"], "text_track")
        elif tag in ("iframe", "frame") and a.get("src"):
            self._resource(a["src"], "frame")
        elif tag == "embed" and a.get("src"):
            self._resource(a["src"], "embedded")
        elif tag == "object" and a.get("data"):
            self._resource(a["data"], "embedded")
        elif tag == "input" and (a.get("type") or "").lower() == "image" and a.get("src"):
            self._resource(a["src"], "image")
        elif tag == "meta":
            name = (a.get("name") or a.get("property") or "").lower()
            if name == "generator" and a.get("content"):
                self.generator = a["content"][:200]
            if (a.get("http-equiv") or "").lower() == "refresh" and a.get("content"):
                m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", a["content"], re.I)
                if m:
                    self.refresh = m.group(1).strip()
        elif tag == "style":
            self._in_style = True
        elif tag == "title":
            self._in_title = True
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(),
                          "name": a.get("name"), "id": a.get("id"),
                          "enctype": (a.get("enctype") or "application/x-www-form-urlencoded").lower(),
                          "target": a.get("target"), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select", "button") and self._form is not None:
            itype = (a.get("type") or ("text" if tag in ("input", "textarea") else tag)).lower()
            if a.get("name") or tag in ("input", "textarea", "select"):
                self._form["inputs"].append({"name": a.get("name"), "type": itype,
                                             "required": "required" in a,
                                             "autocomplete": a.get("autocomplete"),
                                             "multiple": "multiple" in a})

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "title":
            self._in_title = False
        elif tag == "style":
            self._in_style = False

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)


def parse_robots_full(txt: str) -> tuple[list[str], list[str]]:
    """Return (disallow rules, sitemap declarations) for the wildcard agent."""
    dis: list[str] = []
    maps: list[str] = []
    applies = False
    for line in txt.splitlines():
        line = line.split("#")[0].strip()
        if not line or ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        kl = k.lower()
        if kl == "user-agent":
            applies = v == "*"
        elif kl == "disallow" and applies and v:
            dis.append(v)
        elif kl == "sitemap" and v:
            maps.append(v)
    return dis, maps


def parse_robots(txt: str) -> list[str]:
    return parse_robots_full(txt)[0]


def _robots_blocked(path: str, rules: list[str]) -> bool:
    for rule in rules:
        if not rule:
            continue
        anchored = rule.endswith("$")
        pat = rule[:-1] if anchored else rule
        regex = "^" + re.escape(pat).replace(r"\*", ".*")
        if anchored:
            regex += "$"
        try:
            if re.match(regex, path):
                return True
        except re.error:
            if path.startswith(pat):
                return True
    return False


def _security_facts(headers: dict[str, str]) -> dict:
    """Record presence/values of security-relevant response headers only."""
    out: dict = {"observed": True}
    for h, key in SECURITY_HEADERS.items():
        if h in headers:
            out[key] = headers[h][:600]
    csp = headers.get("content-security-policy", "")
    out["csp_frame_ancestors"] = "frame-ancestors" in csp.lower() if csp else False
    if "server" in headers:
        out["server"] = headers["server"][:200]
    if "x-powered-by" in headers:
        out["x_powered_by"] = headers["x-powered-by"][:200]
    return out


def _cookie_facts(set_cookies: list[str]) -> list[dict]:
    """Cookie attributes only; cookie values are deliberately discarded."""
    out = []
    for raw in set_cookies:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0][:80]
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
        out.append({"name": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs,
                    "samesite": str(attrs.get("samesite", "")).lower() or None,
                    "path": attrs.get("path") if isinstance(attrs.get("path"), str) else None})
    return out


def _resource_kind(url: str, fallback: str) -> str:
    p = urlsplit(url).path.lower()
    ext = p.rsplit(".", 1)[-1] if "." in p.rsplit("/", 1)[-1] else ""
    return {"js": "script", "mjs": "script", "css": "stylesheet", "png": "image", "jpg": "image",
            "jpeg": "image", "gif": "image", "svg": "image", "webp": "image", "ico": "image",
            "woff": "font", "woff2": "font", "ttf": "font", "otf": "font", "pdf": "document",
            "doc": "document", "docx": "document", "xls": "document", "xlsx": "document",
            "map": "source_map", "json": "data", "xml": "data", "txt": "text", "wasm": "wasm"}.get(ext, fallback)


def _sitemap_entries(txt: str) -> tuple[list[str], bool]:
    locs = [x.strip() for x in re.findall(r"<loc>\s*([^<]+?)\s*</loc>", txt, re.I)]
    return locs, bool(re.search(r"<sitemapindex\b", txt, re.I))


def _canon(u: str) -> str:
    return canonicalize(u)


def _is_http(u: str) -> bool:
    try:
        return urlsplit(u).scheme in ("http", "https")
    except ValueError:
        return False


def _endpoint(url: str, method: str, kind: str, params: list[str], source: str,
              at: float, page: str | None = None, status: int | None = None,
              content_type: str | None = None, extra: dict | None = None) -> dict:
    rec = {"url": url, "method": (method or "GET").upper(), "params": params,
           "parameters": [{"name": p, "location": "query" if kind == "page" else "form"} for p in params],
           "kind": kind, "status": status, "discovery_source": source,
           "provenance": "observed", "parent_page": page, "component": kind,
           "auth_required": None, "assessment_state": "not_assessed",
           "observed_at": at, "content_type": content_type}
    if extra:
        rec.update(extra)
    return rec


async def _sitemap_discovery(ctx: ScanContext, start: str, host: str, paths: list[str],
                             declared: list[str], max_pages: int, max_sitemaps: int,
                             get) -> tuple[list[str], list[str], list[dict], list[dict], int]:
    """Read sitemap documents recursively and return page references.

    Each request is still made through the scoped client and counts against the
    crawl request budget.  Sitemap indexes are followed to a configured limit;
    their child documents are recorded so coverage can show what was and was
    not read.
    """
    queue: deque[str] = deque()
    for u in declared + [urljoin(start, p) for p in paths]:
        c = _canon(u)
        if _is_http(c) and urlsplit(c).netloc == host:
            queue.append(c)
    seen: set[str] = set()
    pages: list[str] = []
    refs: list[str] = []
    docs: list[dict] = []
    failures: list[dict] = []
    omitted = 0
    page_reference_cap = max_pages * 4
    while queue and len(seen) < max_sitemaps:
        sm_url = queue.popleft()
        if sm_url in seen:
            continue
        seen.add(sm_url)
        try:
            r = await get(sm_url)
        except (ScopeViolation, OutOfScope):
            raise
        except Exception as e:
            failures.append({"url": sm_url, "error": type(e).__name__, "observed_at": time.time()})
            continue
        if r.status != 200 or not ("xml" in r.content_type.lower() or "text" in r.content_type.lower()):
            docs.append({"url": sm_url, "status": r.status, "kind": "not_a_sitemap",
                         "observed_at": time.time()})
            continue
        locs, is_index = _sitemap_entries(r.text)
        docs.append({"url": sm_url, "status": r.status, "kind": "sitemapindex" if is_index else "urlset",
                     "entries": len(locs), "observed_at": time.time()})
        for loc in locs:
            nu = _canon(urljoin(sm_url, loc))
            if not _is_http(nu) or urlsplit(nu).netloc != host:
                continue
            if is_index:
                refs.append(nu)
                if nu not in seen:
                    queue.append(nu)
            elif nu not in pages and nu not in refs:
                refs.append(nu)
                if len(pages) < page_reference_cap:
                    pages.append(nu)
                else:
                    omitted += 1
    return pages, refs, docs, failures, omitted


async def crawl(ctx: ScanContext, start: str, max_pages: int = 40, max_depth: int = 3, *,
                max_endpoints: int = 2000, max_forms: int = 500, max_scripts: int = 500,
                max_resources: int = 1000, max_requests: int = 1200,
                crawl_budget_seconds: float = 600.0, crawl_concurrency: int = 4,
                request_timeout: float = 20.0, sitemap_paths: list[str] | None = None,
                max_sitemaps: int = 25) -> dict:
    start_url = start
    start = _canon(start)
    host = urlsplit(start).netloc
    started = time.monotonic()
    deadline = started + max(1.0, float(crawl_budget_seconds))
    req_count = {"n": 0}

    async def get(url: str):
        if req_count["n"] >= max_requests:
            raise RuntimeError("crawl request budget exhausted")
        if time.monotonic() > deadline:
            raise TimeoutError("crawl time budget exhausted")
        req_count["n"] += 1
        return await ctx.client.get(url, follow=True, max_redirects=5)

    disallowed: list[str] = []
    declared_sitemaps: list[str] = []
    try:
        r = await get(urljoin(start, "/robots.txt"))
        if r.status == 200 and "text" in r.content_type:
            disallowed, declared_sitemaps = parse_robots_full(r.text)
            ctx.shared["robots_disallow"] = disallowed
            ctx.shared["robots_sitemaps"] = declared_sitemaps
    except (ScopeViolation, OutOfScope):
        raise
    except Exception:
        pass
    discovered: dict[str, dict] = {start: {"source": "target", "from": None, "at": time.time(),
                                           "depth": 0, "url": start_url}}
    sitemap_pages, sitemap_refs, sitemap_docs, sitemap_failures, sitemap_omitted = await _sitemap_discovery(
        ctx, start, host, sitemap_paths or ["/sitemap.xml"], declared_sitemaps,
        max_pages, max_sitemaps, get)
    for nu in sitemap_pages:
        sitemap_doc = next((d["url"] for d in sitemap_docs if d.get("kind") == "urlset"),
                           urljoin(start, "/sitemap.xml"))
        meta = discovered.setdefault(nu, {"source": "sitemap", "from": sitemap_doc,
                                          "at": time.time(), "depth": 1})
        meta.setdefault("sitemap_urls", [])
        if sitemap_doc not in meta["sitemap_urls"]:
            meta["sitemap_urls"].append(sitemap_doc)
    ctx.shared["sitemap_refs"] = sitemap_refs
    ctx.shared["sitemaps"] = sitemap_docs
    ctx.shared["sitemap_failures"] = sitemap_failures
    ctx.shared["sitemap_page_reference_cap"] = max_pages * 4
    ctx.shared["sitemap_pages_omitted"] = sitemap_omitted

    pages: dict[str, dict] = {}
    endpoints: list[dict] = []
    endpoint_keys: set[tuple[str, str]] = set()
    scripts: set[str] = set()
    fetch_failures: list[dict] = []
    fingerprints: dict[str, str] = {}
    seen: set[str] = set()
    q: deque[tuple[str, int, str, str | None]] = deque([(start, 0, "target", None)])
    for su in sitemap_pages:
        q.append((su, 1, "sitemap", None))
    limit_reason = None

    def add_endpoint(rec: dict) -> None:
        nonlocal limit_reason
        key = (rec["method"], rec["url"])
        if key in endpoint_keys:
            return
        if len(endpoints) >= max_endpoints:
            limit_reason = limit_reason or "max_endpoints"
            return
        endpoint_keys.add(key)
        endpoints.append(rec)

    def observed_count() -> int:
        return sum(1 for p in pages.values() if p.get("state") == "observed")

    while q:
        if time.monotonic() > deadline:
            limit_reason = "crawl_budget_seconds"
            break
        if req_count["n"] >= max_requests:
            limit_reason = "max_requests"
            break
        if observed_count() >= max_pages:
            limit_reason = "max_pages"
            break
        batch: list[tuple[str, int, str, str | None]] = []
        remaining_pages = max_pages - observed_count()
        while q and remaining_pages > 0 and len(batch) < max(1, min(8, crawl_concurrency, remaining_pages)):
            url, depth, source, from_url = q.popleft()
            url = _canon(url)
            if url in seen:
                continue
            seen.add(url)
            path = urlsplit(url).path or "/"
            if _robots_blocked(path, disallowed):
                discovered.setdefault(url, {"source": source, "from": from_url, "at": time.time(), "depth": depth})
                discovered[url]["state"] = "blocked_by_robots"
                continue
            batch.append((url, depth, source, from_url))
        if not batch:
            continue
        results = await asyncio.gather(*(get(u) for u, _, _, _ in batch), return_exceptions=True)
        for (url, depth, source, from_url), r in sorted(zip(batch, results), key=lambda x: x[0][0]):
            if isinstance(r, (ScopeViolation, OutOfScope)):
                discovered.setdefault(url, {"source": source, "from": from_url, "at": time.time(), "depth": depth})
                discovered[url]["state"] = "out_of_scope"
                continue
            if isinstance(r, BaseException):
                fetch_failures.append({"url": url, "error": type(r).__name__, "observed_at": time.time()})
                pages[url] = {"url": url, "path": urlsplit(url).path or "/", "status": None,
                              "type": None, "state": "failed", "error": type(r).__name__,
                              "discovery_source": source, "discovered_from": from_url,
                              "observed_at": time.time(), "depth": depth,
                              "navigation_parent": from_url if source == "link" else None,
                              "url_parent": path_parent(url),
                              "final_url": url, "redirect_chain": []}
                continue
            final_url = r.url if _is_http(r.url) else url
            final_path = urlsplit(final_url).path or "/"
            content_type = r.content_type or ""
            fingerprint = hashlib.sha256(r.text[:200_000].encode("utf-8", "replace")).hexdigest() if r.text else None
            duplicate_of = fingerprints.get(fingerprint) if fingerprint and r.status == 200 else None
            if fingerprint and r.status == 200 and not duplicate_of:
                fingerprints[fingerprint] = url
            if "html" not in content_type.lower():
                pages[url] = {"url": url, "final_url": final_url, "path": final_path,
                              "status": r.status, "type": content_type, "state": "observed",
                              "discovery_source": source, "discovered_from": from_url,
                              "observed_at": time.time(), "depth": depth,
                              "navigation_parent": from_url if source == "link" else None,
                              "url_parent": path_parent(url),
                              "redirect_chain": list(r.history), "content_fingerprint": fingerprint,
                              "duplicate_of": duplicate_of,
                              "headers": _security_facts(r.headers), "cookies": _cookie_facts(r.set_cookies)}
                qp = [k for k, _ in parse_qsl(urlsplit(url).query)]
                add_endpoint(_endpoint(url, "GET", "page", qp, "crawler", time.time(),
                                       status=r.status, content_type=content_type,
                                       extra={"final_url": final_url}))
                continue
            pg = _Page()
            try:
                pg.feed(r.text)
            except Exception:
                pass
            base = urljoin(final_url, pg.base) if pg.base else final_url
            if not _is_http(base):
                base = final_url

            def resolve(ref: str | None) -> str | None:
                if not ref:
                    return None
                try:
                    u = urljoin(base, ref.strip())
                except ValueError:
                    return None
                return u if _is_http(u) else None

            abs_forms = []
            for f in pg.forms[:max_forms]:
                act = resolve(f["action"]) or final_url
                same_host = urlsplit(act).netloc == host
                abs_forms.append({"action": act, "method": f["method"], "name": f["name"], "id": f["id"],
                                  "enctype": f["enctype"], "target": f["target"],
                                  "inputs": f["inputs"], "observed_at": time.time(),
                                  "action_external": not same_host})
                if same_host:
                    add_endpoint(_endpoint(act, f["method"], "form",
                                           [i["name"] for i in f["inputs"] if i.get("name")],
                                           "form-markup", time.time(), page=url,
                                           content_type=f["enctype"],
                                           extra={"method_discovered": "markup"}))
            resources = []
            res_seen: set[tuple[str, str]] = set()
            for res in pg.resources:
                ru = resolve(res["url"])
                if not ru:
                    continue
                kind = _resource_kind(ru, res["kind"])
                key = (ru, kind)
                if key in res_seen or len(resources) >= max_resources:
                    continue
                res_seen.add(key)
                resources.append({"url": ru, "kind": kind,
                                  "third_party": urlsplit(ru).netloc != host,
                                  "rel": res.get("rel"), "integrity": res.get("integrity"),
                                  "crossorigin": res.get("crossorigin"), "lazy": bool(res.get("lazy")),
                                  "discovery_source": "html"})
            abs_links, external_links = [], []
            for l in sorted(pg.links):
                nu = resolve(l)
                if not nu:
                    continue
                if urlsplit(nu).netloc == host:
                    abs_links.append(nu)
                else:
                    external_links.append(nu)
            pagination = {}
            for rel, ref in pg.pagination.items():
                nu = resolve(ref)
                if nu:
                    pagination[rel] = nu
                    if urlsplit(nu).netloc == host and rel in ("next", "prev", "previous") and nu not in abs_links:
                        abs_links.append(nu)
            refresh = resolve(pg.refresh) if pg.refresh else None
            for sm in sorted(pg.sitemaps):
                su = resolve(sm)
                if su and urlsplit(su).netloc == host and su not in ctx.shared.get("html_sitemap_refs", []):
                    ctx.shared.setdefault("html_sitemap_refs", []).append(su)
            title = " ".join("".join(pg.title_parts).split())[:300]
            pages[url] = {"url": url, "final_url": final_url, "path": final_path,
                          "status": r.status, "type": content_type, "state": "observed",
                          "title": title,
                          "canonical": resolve(pg.canonical) if pg.canonical else None,
                          "generator": pg.generator, "forms": len(pg.forms), "form_details": abs_forms,
                          "links": sorted(set(abs_links)), "external_links": sorted(set(external_links)),
                          "resources": resources, "pagination": pagination, "meta_refresh": refresh,
                          "alternates": [{**alt, "href": resolve(alt.get("href"))} for alt in pg.alternates],
                          "headers": _security_facts(r.headers), "cookies": _cookie_facts(r.set_cookies),
                          "discovery_source": source, "discovered_from": from_url,
                          "navigation_parent": from_url if source == "link" else None,
                          "sitemap_parent": next(iter(discovered.get(url, {}).get("sitemap_urls", [])), None),
                          "url_parent": path_parent(url),
                          "observed_at": time.time(), "depth": depth,
                          "redirect_chain": list(r.history), "content_fingerprint": fingerprint,
                          "duplicate_of": duplicate_of,
                          "parameter_names": [k for k, _ in parse_qsl(urlsplit(url).query)]}
            add_endpoint(_endpoint(url, "GET", "page", pages[url]["parameter_names"], "crawler",
                                   time.time(), status=r.status, content_type=content_type,
                                   extra={"final_url": final_url}))
            for res in resources:
                if res["kind"] != "script":
                    continue
                if len(scripts) >= max_scripts:
                    limit_reason = limit_reason or "max_scripts"
                    break
                if not res["third_party"]:
                    scripts.add(res["url"])
                else:
                    ctx.graph.upsert("script", res["url"], source="crawler",
                                     in_scope=ctx.scope.host_in_scope(urlsplit(res["url"]).hostname or ""),
                                     third_party=True)
            if depth < max_depth:
                for nu in sorted(set(abs_links)):
                    if urlsplit(nu).netloc != host:
                        continue
                    cu = _canon(nu)
                    meta = discovered.setdefault(cu, {"source": "link", "from": url, "at": time.time(),
                                                      "depth": depth + 1, "url": nu})
                    meta.setdefault("also_discovered_from", [])
                    if url not in meta["also_discovered_from"] and url != cu:
                        meta["also_discovered_from"].append(url)
                    q.append((nu, depth + 1, "link", url))
                if refresh and urlsplit(refresh).netloc == host:
                    cu = _canon(refresh)
                    discovered.setdefault(cu, {"source": "meta_refresh", "from": url, "at": time.time(),
                                               "depth": depth + 1, "url": refresh})
                    q.append((refresh, depth + 1, "meta_refresh", url))

    for u, meta in discovered.items():
        if u not in pages and "state" not in meta:
            meta["state"] = "not_visited"
            if limit_reason:
                meta["limit_reason"] = limit_reason
    states: dict[str, int] = {}
    for p in pages.values():
        states[p.get("state", "unknown")] = states.get(p.get("state", "unknown"), 0) + 1
    for meta in discovered.values():
        if meta.get("state") not in (None, "observed"):
            states[meta["state"]] = states.get(meta["state"], 0) + 1
    ctx.shared["pages"] = pages
    ctx.shared["discovered_pages"] = discovered
    ctx.shared["endpoints"] = endpoints
    ctx.shared["scripts"] = sorted(scripts)
    ctx.shared["crawl_failures"] = fetch_failures
    ctx.shared["crawl"] = {
        "start": start, "max_pages": max_pages, "max_depth": max_depth,
        "max_requests": max_requests, "max_endpoints": max_endpoints, "max_forms": max_forms,
        "max_scripts": max_scripts, "max_resources": max_resources,
        "crawl_budget_seconds": crawl_budget_seconds, "crawl_concurrency": crawl_concurrency,
        "request_timeout": request_timeout,
        "visited": observed_count(), "discovered": len(discovered),
        "failed": len(fetch_failures),
        "requests_used": req_count["n"],
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "limit_reached": limit_reason is not None,
        "limit_reason": limit_reason,
        "sitemaps_read": len(sitemap_docs), "sitemap_references": len(sitemap_refs),
        "sitemap_page_reference_cap": max_pages * 4, "sitemap_pages_omitted": sitemap_omitted,
        "sitemap_omission_note": (f"Sitemap page references beyond {max_pages * 4} were recorded as references "
                                  "but not queued; the omission count is explicit."
                                  if sitemap_omitted else None),
        "pages_by_state": states,
        "observation_note": "Counts describe requests made and responses observed; they are not an estimate of total application size.",
    }
    wa = ctx.graph.upsert("webapp", start, source="crawler")
    for e in endpoints:
        ctx.graph.upsert("endpoint", f"{e['method']} {e['url']}", source="crawler",
                         parent=wa.id, params=e["params"], kind=e["kind"])
    for s in scripts:
        ctx.graph.upsert("script", s, source="crawler", parent=wa.id)
    return {"pages": observed_count(), "endpoints": len(endpoints), "scripts": len(scripts),
            "discovered": len(discovered), "failed": len(fetch_failures),
            "requests": req_count["n"], "limit_reason": limit_reason}
