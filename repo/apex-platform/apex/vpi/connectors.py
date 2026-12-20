"""Configurable public-intelligence source connectors.

Only official APIs and public feeds are used. No connector bypasses
authentication, reads private reports, or scrapes pages that forbid it. A source
that needs credentials reports itself unavailable until the operator supplies
them. Rate limits are respected, responses are size-capped and attribution is
stored with every source record.
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import httpx

from .normalize import extract_external_id


class ConnectorError(RuntimeError):
    pass


class ConnectorUnavailable(ConnectorError):
    pass


@dataclass
class ConnectorContext:
    client: httpx.Client | None = None
    sleep: Callable[[float], None] = time.sleep
    offline: bool = False
    timeout: float = 20.0
    max_bytes: int = 8_000_000
    now: Callable[[], float] = time.time


def _text(value: Any, limit: int = 4000) -> str:
    return re.sub(r"\s+", " ", str(value if value is not None else "")).strip()[:limit]


def _cpe_product(criteria: str) -> str:
    parts = str(criteria or "").split(":")
    if len(parts) > 4:
        return f"{parts[3]}:{parts[4]}".strip(":").replace("\\", "")
    return ""


class SourceConnector:
    source_id = ""
    kind = ""
    official = True
    evidence_level = "research_hypothesis"

    def __init__(self, base_url: str, config: dict | None = None, ctx: ConnectorContext | None = None):
        self.base_url = base_url.rstrip("/")
        self.config = dict(config or {})
        self.ctx = ctx or ConnectorContext()
        self.sleep = self.ctx.sleep
        self._last_request = 0.0
        self.enabled = True

    def _require_enabled(self) -> None:
        if not getattr(self, "enabled", True):
            raise ConnectorUnavailable(f"source {self.source_id!r} is disabled in the VPI source catalogue")

    def _throttle(self) -> None:
        interval = float(self.config.get("rate_limit_seconds") or 0)
        if interval <= 0:
            return
        wait = interval - (self.ctx.now() - self._last_request)
        if wait > 0 and self._last_request:
            self.sleep(min(wait, interval))
        self._last_request = self.ctx.now()

    def _request(self, method: str, url: str, *, params: dict | None = None, headers: dict | None = None, json_body: dict | None = None) -> httpx.Response:
        if not self.enabled:
            raise ConnectorUnavailable(f"source {self.source_id!r} is disabled in the VPI source catalogue")
        if self.ctx.offline:
            raise ConnectorUnavailable("network access is disabled (offline mode)")
        if self.ctx.client is not None:
            client = self.ctx.client
            own = False
        else:
            client = httpx.Client(timeout=self.ctx.timeout, follow_redirects=False, headers={"User-Agent": "APEX-VPI/1.0 (authorized security research aggregation)"})
            own = True
        try:
            self._throttle()
            resp = client.request(method, url, params=params, headers=headers or {}, json=json_body)
            if resp.status_code in (401, 403):
                raise ConnectorUnavailable(f"source refused access (HTTP {resp.status_code}); configure credentials and accept the source terms")
            if resp.status_code == 429:
                raise ConnectorError("source rate limit reached (HTTP 429); retry later")
            if resp.status_code >= 400:
                raise ConnectorError(f"source returned HTTP {resp.status_code}")
            if len(resp.content) > self.ctx.max_bytes:
                raise ConnectorError("source response exceeds the configured size limit")
            return resp
        except httpx.HTTPError as exc:
            raise ConnectorError(f"source request failed: {type(exc).__name__}") from exc
        finally:
            if own:
                client.close()

    def _json(self, method: str, url: str, **kw) -> Any:
        resp = self._request(method, url, **kw)
        try:
            return resp.json()
        except ValueError as exc:
            raise ConnectorError("source returned invalid JSON") from exc

    def _record(self, **kw) -> dict:
        kw.setdefault("source_id", self.source_id)
        kw.setdefault("official", self.official)
        kw.setdefault("evidence_level", self.evidence_level)
        kw.setdefault("cwe", [])
        kw.setdefault("products", [])
        kw.setdefault("references", [])
        kw.setdefault("external_id", extract_external_id(kw))
        return kw

    def fetch(self, limit: int = 100, since: str | None = None) -> list[dict]:
        raise NotImplementedError

    def health(self) -> dict:
        return {"source_id": self.source_id, "kind": self.kind, "configured": True, "offline": self.ctx.offline,
                "credentials_present": True, "base_url": self.base_url}


class NvdConnector(SourceConnector):
    source_id, kind = "nvd", "cve"
    evidence_level = "confirmed_vulnerability"

    def fetch(self, limit: int = 100, since: str | None = None) -> list[dict]:
        limit = max(1, min(int(limit or 100), int(self.config.get("max_results") or 200), 200))
        params: dict[str, Any] = {"resultsPerPage": limit}
        if since:
            # NVD expects ISO-8601 with offset and a range of at most 120 days.
            params["lastModStartDate"] = since if "T" in since else f"{since}T00:00:00.000+00:00"
            params["lastModEndDate"] = time.strftime("%Y-%m-%dT%H:%M:%S.000+00:00", time.gmtime())
        headers = {"Accept": "application/json"}
        key = os.environ.get("APEX_NVD_API_KEY") or self.config.get("api_key")
        if key:
            headers["apiKey"] = key
            self.config.setdefault("rate_limit_seconds", 0.7)
        doc = self._json("GET", self.base_url, params=params, headers=headers)
        out: list[dict] = []
        for item in (doc.get("vulnerabilities") or [])[:limit]:
            cve = item.get("cve") or {}
            cid = _text(cve.get("id"), 40)
            if not cid:
                continue
            desc = next((_text(d.get("value"), 6000) for d in (cve.get("descriptions") or []) if d.get("lang") == "en"), "")
            metrics = cve.get("metrics") or {}
            score, sev, vector = None, "", ""
            for key_name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
                rows = metrics.get(key_name) or []
                if rows:
                    data = rows[0].get("cvssData") or {}
                    score = data.get("baseScore")
                    sev = data.get("baseSeverity") or rows[0].get("baseSeverity") or ""
                    vector = data.get("vectorString") or ""
                    break
            cwes: list[str] = []
            for w in cve.get("weaknesses") or []:
                for d in w.get("description") or []:
                    if str(d.get("value") or "").upper().startswith("CWE-"):
                        cwes.append(d["value"])
            products: list[str] = []
            for conf in cve.get("configurations") or []:
                for node in conf.get("nodes") or []:
                    for match in node.get("cpeMatch") or []:
                        prod = _cpe_product(match.get("criteria", ""))
                        if prod and prod not in products:
                            products.append(prod)
            refs = [r.get("url") for r in (cve.get("references") or []) if r.get("url")]
            out.append(self._record(external_id=cid, cve_id=cid, title=f"{cid}: {desc[:140]}" if desc else cid, summary=desc,
                                    disclosure_date=str(cve.get("published") or "")[:30], modified_date=str(cve.get("lastModified") or "")[:30],
                                    cwe=list(dict.fromkeys(cwes)), products=products[:30], references=refs[:40],
                                    severity=str(sev).lower() or "unknown", cvss=score, cvss_vector=vector,
                                    source_url=f"https://nvd.nist.gov/vuln/detail/{quote(cid)}", attribution="NVD / NIST",
                                    raw={"id": cid, "vulnStatus": cve.get("vulnStatus")}))
        return out


class CisaKevConnector(SourceConnector):
    source_id, kind = "cisa-kev", "kev"
    evidence_level = "confirmed_vulnerability"

    def fetch(self, limit: int = 200, since: str | None = None) -> list[dict]:
        doc = self._json("GET", self.base_url, headers={"Accept": "application/json"})
        out: list[dict] = []
        for item in (doc.get("vulnerabilities") or []):
            cid = _text(item.get("cveID"), 40)
            date = str(item.get("dateAdded") or "")
            if not cid or (since and date and date < since[:10]):
                continue
            if len(out) >= limit:
                break
            title = _text(item.get("vulnerabilityName") or cid, 300)
            summary = _text(item.get("shortDescription"), 4000)
            vendor, product = _text(item.get("vendorProject"), 120), _text(item.get("product"), 120)
            refs = [f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]
            if item.get("notes"):
                refs.append(_text(item["notes"], 500))
            out.append(self._record(external_id=cid, cve_id=cid, title=title, summary=summary, disclosure_date=date,
                                    cwe=[x for x in (item.get("cwes") or []) if str(x).startswith("CWE-")],
                                    products=[f"{vendor}:{product}".strip(":")], references=refs,
                                    root_cause="", remediation=_text(item.get("requiredAction"), 1000), kev=True,
                                    known_ransomware=_text(item.get("knownRansomwareCampaignUse"), 30).lower() == "known",
                                    severity="high", source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                                    attribution="CISA", raw={"vendorProject": vendor, "product": product, "notes": item.get("notes", "")}))
        return out


class OsvConnector(SourceConnector):
    source_id, kind = "osv", "osv"
    evidence_level = "confirmed_vulnerability"

    def fetch(self, limit: int = 100, since: str | None = None) -> list[dict]:
        packages = self.config.get("packages") or []
        if not packages:
            raise ConnectorUnavailable("OSV needs an explicit package list (ecosystem + name) in the source configuration")
        out: list[dict] = []
        seen: set[str] = set()
        for pkg in packages[:20]:
            self._last_request = 0.0  # per-package rate limiting
            body = {"package": {"ecosystem": pkg.get("ecosystem", ""), "name": pkg.get("name", "")}}
            if pkg.get("version"):
                body["version"] = pkg["version"]
            doc = self._json("POST", self.base_url, json_body=body, headers={"Accept": "application/json"})
            for hit in (doc.get("vulns") or []):
                vid = _text(hit.get("id"), 80)
                if not vid or vid in seen:
                    continue
                seen.add(vid)
                sp = urlsplit(self.base_url)
                osv_root = f"{sp.scheme}://{sp.netloc}"
                detail = self._json("GET", f"{osv_root}/v1/vulns/{quote(vid, safe='')}", headers={"Accept": "application/json"})
                if since and str(detail.get("published") or "")[:10] < since[:10]:
                    continue
                aliases = [a for a in (detail.get("aliases") or []) if str(a).startswith("CVE-")]
                cve = next((a for a in aliases if str(a).startswith("CVE-")), None)
                affected = detail.get("affected") or []
                products: list[str] = []
                for a in affected:
                    p = a.get("package") or {}
                    name = ":".join(x for x in (p.get("ecosystem"), p.get("name")) if x)
                    if name and name not in products:
                        products.append(name)
                refs = [r.get("url") for r in (detail.get("references") or []) if r.get("url")]
                sev = detail.get("severity") or []
                score = None
                if sev and isinstance(sev[0], dict) and "CVSS" in str(sev[0].get("type", "")):
                    m = re.search(r"/CVSS:[\d.]+/[^/]+/[^/]+/([^/]+)", str(sev[0].get("score", "")))
                    score = m.group(1) if m else sev[0].get("score")
                db = detail.get("database_specific") or {}
                cwes = [c for c in (db.get("cwe_ids") or []) if str(c).startswith("CWE-")]
                summary = _text(detail.get("summary") or vid, 500)
                out.append(self._record(external_id=vid, cve_id=cve, title=summary, summary=summary, technical_description=_text(detail.get("details"), 6000),
                                        disclosure_date=str(detail.get("published") or "")[:30], cwe=cwes, products=products[:30], references=refs[:40],
                                        severity=str(db.get("severity") or "unknown").lower(), cvss=score,
                                        source_url=f"https://osv.dev/vulnerability/{quote(vid, safe='')}", attribution="OSV.dev",
                                        raw={"id": vid, "aliases": detail.get("aliases") or [], "ecosystem": pkg.get("ecosystem", "")}))
                if len(out) >= limit:
                    return out
        return out


class GitHubAdvisoryConnector(SourceConnector):
    source_id, kind = "github-advisories", "github_advisory"
    evidence_level = "confirmed_vulnerability"

    def fetch(self, limit: int = 100, since: str | None = None) -> list[dict]:
        limit = max(1, min(int(limit or 100), 100, int(self.config.get("max_results") or 100)))
        params: dict[str, Any] = {"per_page": limit, "sort": "published", "direction": "desc"}
        if since:
            params["published"] = f"{since[:10]}..{time.strftime('%Y-%m-%d', time.gmtime())}"
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = os.environ.get("APEX_GITHUB_TOKEN") or self.config.get("token")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        doc = self._json("GET", self.base_url, params=params, headers=headers)
        out: list[dict] = []
        for item in (doc if isinstance(doc, list) else [])[:limit]:
            ghsa = _text(item.get("ghsa_id"), 40)
            if not ghsa:
                continue
            cve = _text(item.get("cve_id"), 40) or None
            cwes = [w.get("cwe_id") for w in (item.get("cwes") or []) if str(w.get("cwe_id") or "").startswith("CWE-")]
            products: list[str] = []
            for v in item.get("vulnerabilities") or []:
                p = v.get("package") or {}
                name = ":".join(x for x in (p.get("ecosystem"), p.get("name")) if x)
                if name:
                    products.append(name + (f" ({v.get('vulnerable_version_range')})" if v.get("vulnerable_version_range") else ""))
            refs = [r.get("url") for r in (item.get("references") or []) if r.get("url")]
            cvss = (item.get("cvss") or {}).get("score") if isinstance(item.get("cvss"), dict) else None
            summary = _text(item.get("summary") or ghsa, 500)
            out.append(self._record(external_id=ghsa, cve_id=cve, title=summary, summary=summary, technical_description=_text(item.get("description"), 6000),
                                    disclosure_date=str(item.get("published_at") or "")[:30], cwe=cwes, products=products[:30], references=refs[:40],
                                    severity=str(item.get("severity") or "unknown").lower(), cvss=cvss,
                                    source_url=str(item.get("html_url") or f"https://github.com/advisories/{quote(ghsa)}"), attribution="GitHub Advisory Database",
                                    raw={"ghsa_id": ghsa, "identifiers": item.get("identifiers") or []}))
        return out


class HackerOneConnector(SourceConnector):
    """Official HackerOne API only. Public disclosed reports only; no private access."""
    source_id, kind = "hackerone", "hackerone"
    official = True
    evidence_level = "research_hypothesis"

    def _auth(self) -> str:
        user = os.environ.get("HACKERONE_API_USERNAME") or self.config.get("username")
        token = os.environ.get("HACKERONE_API_TOKEN") or self.config.get("token")
        if not user or not token:
            raise ConnectorUnavailable("HackerOne official API requires HACKERONE_API_USERNAME and HACKERONE_API_TOKEN; private reports are never accessed")
        return "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()

    def fetch(self, limit: int = 50, since: str | None = None) -> list[dict]:
        headers = {"Accept": "application/json", "Authorization": self._auth()}
        params = {"page[size]": max(1, min(limit, 50))}
        doc = self._json("GET", self.base_url, params=params, headers=headers)
        out: list[dict] = []
        for item in (doc.get("data") or [])[:limit]:
            a = item.get("attributes") or {}
            disclosed_at = str(a.get("disclosed_at") or "")
            substate = str(a.get("substate") or "").lower()
            # Only public disclosed reports. Anything else is skipped without reading further.
            if not disclosed_at or (substate and substate != "disclosed"):
                continue
            rid = _text(str(a.get("url") or a.get("id") or item.get("id") or ""), 300)
            if since and disclosed_at[:10] < since[:10]:
                continue
            title = _text(a.get("title") or "HackerOne disclosed report", 400)
            summary = _text(a.get("summary") or a.get("vulnerability_information") or title, 6000)
            weak = a.get("weakness") or {}
            cwe = []
            if str(weak.get("external_id") or "").upper().startswith("CWE-"):
                cwe.append(weak["external_id"])
            cve_ids = [c for c in (a.get("cve_ids") or []) if str(c).startswith("CVE-")]
            scope = a.get("structured_scope") or {}
            product = _text(scope.get("asset_identifier") or "", 160)
            refs = [rid] if rid.startswith("http") else []
            url = rid if rid.startswith("http") else f"https://hackerone.com/reports/{_text(item.get('id'), 40)}"
            out.append(self._record(external_id=rid or str(item.get("id")), cve_id=cve_ids[0] if cve_ids else None, title=title, summary=summary,
                                    disclosure_date=disclosed_at[:30], cwe=list(dict.fromkeys(cwe)), products=[product] if product else [],
                                    references=refs, severity=str(a.get("severity_rating") or "unknown").lower(),
                                    source_url=url, attribution="HackerOne reporter and program (public disclosure)",
                                    raw={"substate": substate, "bounty": a.get("bounty_amount") if False else None, "asset_type": scope.get("asset_type", "")}))
        return out


def _strip_xml(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    if len(text) > 2_000_000 or "<!ENTITY" in text.upper() or "<!DOCTYPE" in text.upper():
        raise ConnectorError("feed rejected: XML entity declarations or oversized content are not accepted")
    return text


class FeedConnector(SourceConnector):
    """Atom/RSS connector for CERT, vendor and research feeds."""
    source_id, kind = "research-rss", "research_rss"
    official = False
    evidence_level = "research_hypothesis"

    def fetch(self, limit: int = 50, since: str | None = None) -> list[dict]:
        feeds = [f for f in (self.config.get("feeds") or []) if isinstance(f, str) and f.startswith(("https://", "http://"))]
        if self.base_url and not feeds:
            feeds = [self.base_url]
        if not feeds:
            raise ConnectorUnavailable("no feed URLs are configured for this source; feeds must be operator-approved HTTPS URLs")
        out: list[dict] = []
        for feed_url in feeds[:10]:
            self._last_request = 0.0
            resp = self._request("GET", feed_url, headers={"Accept": "application/atom+xml, application/rss+xml, application/xml, text/xml"})
            try:
                root = ET.fromstring(_strip_xml(resp.content))
            except ET.ParseError as exc:
                raise ConnectorError("feed is not valid Atom/RSS XML") from exc
            entries: list[dict] = []
            ns = ""
            for entry in root.iter():
                tag = entry.tag.split("}")[-1]
                if tag == "entry":
                    ns = entry.tag[1:].split("}")[0] if entry.tag.startswith("{") else ""
                    def get(name: str) -> str:
                        el = entry.find(f"{{{ns}}}{name}" if ns else name)
                        return _text(el.text if el is not None and el.text else "", 4000)
                    link = entry.find(f"{{{ns}}}link" if ns else "link")
                    href = link.get("href") if link is not None and link.get("href") else (link.text if link is not None else "")
                    d = {"id": get("id"), "title": get("title"), "summary": get("summary") or get("content"), "date": get("published") or get("updated"),
                         "link": href, "cwe": []}
                    entries.append(d)
                elif tag == "item":
                    def geti(name: str) -> str:
                        el = entry.find(name)
                        return _text(el.text if el is not None and el.text else "", 4000)
                    desc = geti("description")
                    cwe = sorted(set(re.findall(r"CWE-\d+", geti("title") + " " + desc, re.I)))
                    d = {"id": geti("guid") or geti("link"), "title": geti("title"), "summary": desc, "date": geti("pubDate") or geti("date"),
                         "link": geti("link"), "cwe": [c.upper() for c in cwe]}
                    entries.append(d)
            for e in entries:
                date = e.get("date") or ""
                if since and date[:10] and date[:10] < since[:10]:
                    continue
                if not e.get("title"):
                    continue
                link = e.get("link") or ""
                cve = next(iter(re.findall(r"CVE-\d{4}-\d{4,}", e["title"] + " " + e.get("summary", ""), re.I)), None)
                out.append(self._record(external_id=e.get("id") or link or e["title"], cve_id=cve.upper() if cve else None, title=e["title"],
                                        summary=e.get("summary", ""), disclosure_date=date[:40], cwe=e.get("cwe") or [],
                                        references=[link] if link else [], source_url=link, attribution=feed_url,
                                        evidence_level=self.evidence_level, official=self.official,
                                        raw={"feed": feed_url}))
                if len(out) >= limit:
                    return out
        return out[:limit]


class CertConnector(FeedConnector):
    source_id, kind = "cert-cc", "cert_rss"
    official = True
    evidence_level = "confirmed_vulnerability"


class ResearchRssConnector(FeedConnector):
    source_id, kind = "research-rss", "research_rss"
    official = False
    evidence_level = "research_hypothesis"


class VendorRssConnector(FeedConnector):
    source_id, kind = "vendor-rss", "vendor_rss"
    official = False
    evidence_level = "research_hypothesis"


class SampleConnector(SourceConnector):
    source_id, kind = "sample", "sample"
    official = True
    evidence_level = "research_hypothesis"

    def fetch(self, limit: int = 100, since: str | None = None) -> list[dict]:
        rel = self.config.get("file") or "apex/lab/fixtures/vpi/intel_sample.json"
        candidates = [Path(__file__).resolve().parents[1] / rel.replace("apex/", "", 1), Path(rel), Path(__file__).resolve().parents[2] / rel]
        path = next((p for p in candidates if p.exists()), None)
        if path is None:
            raise ConnectorUnavailable("synthetic sample fixture is missing")
        doc = json.loads(path.read_text())
        out: list[dict] = []
        for row in (doc.get("records") or [])[:limit]:
            rec = self._record(**{k: v for k, v in row.items() if k not in ("raw",)})
            rec["synthetic"] = True
            rec["raw"] = row.get("raw") or {"synthetic": True}
            out.append(rec)
        return out


class GenericJsonConnector(SourceConnector):
    """Operator-configured HTTPS JSON endpoint. The URL is fixed in source config, never supplied per request."""
    source_id, kind = "generic-json", "generic_json"
    official = False

    def fetch(self, limit: int = 50, since: str | None = None) -> list[dict]:
        if not self.base_url.startswith("https://"):
            raise ConnectorUnavailable("a generic JSON source needs an https:// base URL configured by the operator")
        doc = self._json("GET", self.base_url, headers={"Accept": "application/json"})
        rows = doc if isinstance(doc, list) else (doc.get("records") or doc.get("items") or doc.get("vulnerabilities") or [])
        out = []
        for row in rows[:limit]:
            if isinstance(row, dict):
                out.append(self._record(**row))
        return out


CONNECTORS: dict[str, type[SourceConnector]] = {
    "nvd": NvdConnector, "cve": NvdConnector,
    "cisa-kev": CisaKevConnector, "kev": CisaKevConnector,
    "osv": OsvConnector,
    "github-advisories": GitHubAdvisoryConnector, "github_advisory": GitHubAdvisoryConnector,
    "hackerone": HackerOneConnector,
    "cert-cc": CertConnector, "cert_rss": CertConnector,
    "research-rss": ResearchRssConnector, "research_rss": ResearchRssConnector,
    "vendor-rss": VendorRssConnector, "vendor_rss": VendorRssConnector,
    "sample": SampleConnector, "generic-json": GenericJsonConnector, "generic_json": GenericJsonConnector,
}


def get_connector(source_row: dict, ctx: ConnectorContext | None = None) -> SourceConnector:
    """Build a connector for a persisted source row or a built-in source id."""
    sid = str(source_row.get("id") or source_row.get("source_id") or "")
    kind = str(source_row.get("kind") or sid)
    cls = CONNECTORS.get(sid) or CONNECTORS.get(kind)
    if cls is None:
        raise ConnectorUnavailable(f"no connector is implemented for source kind {kind!r}")
    disabled = not int(source_row.get("enabled", 1))
    config = source_row.get("config")
    if config is None:
        try:
            config = json.loads(source_row.get("config_json") or "{}")
        except ValueError:
            config = {}
    defaults = {"nvd": {"rate_limit_seconds": 6, "max_results": 200}, "cisa-kev": {"rate_limit_seconds": 6, "max_results": 500},
                "osv": {"rate_limit_seconds": 2, "max_results": 100, "packages": []},
                "github-advisories": {"rate_limit_seconds": 2, "max_results": 100},
                "hackerone": {"rate_limit_seconds": 10, "max_results": 50},
                "cert-cc": {"rate_limit_seconds": 10, "max_results": 50},
                "research-rss": {"rate_limit_seconds": 10, "max_results": 50, "feeds": []},
                "vendor-rss": {"rate_limit_seconds": 10, "max_results": 50, "feeds": []},
                "sample": {"rate_limit_seconds": 0, "max_results": 100}}
    merged = {**defaults.get(sid, {}), **defaults.get(kind, {}), **config}
    conn = cls(str(source_row.get("base_url") or ""), merged, ctx)
    conn.enabled = not disabled
    return conn
