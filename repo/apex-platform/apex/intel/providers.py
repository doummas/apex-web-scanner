"""Vulnerability intelligence providers. Every lookup returns an IntelResult whose status
distinguishes 'no data' from 'lookup unavailable' - an unavailable lookup is never
reported as 'secure'."""
from __future__ import annotations
import json, time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import httpx
from .versions import Range

UA = "APEX-Assessment/0.3"


@dataclass
class Advisory:
    id: str
    source: str
    component_type: str          # core | plugin | theme | package
    component: str
    title: str
    ranges: list[Range] = field(default_factory=list)
    fixed_in: str | None = None
    cves: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    cvss: float | None = None
    cvss_vector: str | None = None
    severity: str | None = None
    published: str | None = None
    updated: str | None = None
    verified: bool | None = None
    references: list[str] = field(default_factory=list)
    no_persist: bool = False     # licensed data: must not be stored or cached

    def redacted(self) -> dict:
        """Persistable form: licensed providers keep only the id, a link and our own verdict."""
        if not self.no_persist:
            d = self.__dict__.copy()
            d["ranges"] = [r.__dict__ for r in self.ranges]
            return d
        return {"id": self.id, "source": self.source, "component": self.component, "component_type": self.component_type,
                "references": [r for r in self.references if "wpscan.com" in r][:1], "note": "licensed data not stored; re-query provider"}


@dataclass
class IntelResult:
    status: str                  # ok | not_found | unavailable | unauthorized | rate_limited | disabled
    advisories: list[Advisory] = field(default_factory=list)
    note: str = ""
    raw: Any = None
    meta: dict = field(default_factory=dict)

    @property
    def usable(self) -> bool:
        return self.status in ("ok", "not_found")


def _http(transport=None) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=15, headers={"User-Agent": UA}, transport=transport)


def _classify(status: int) -> str | None:
    if status == 401 or status == 403:
        return "unauthorized"
    if status == 429:
        return "rate_limited"
    if status == 404:
        return "not_found"
    if status >= 500:
        return "unavailable"
    return None


# ------------------------------------------------------------------ local advisory file
class LocalAdvisoryProvider:
    """Operator-supplied advisory JSON (see docs/ for schema). Used for the lab and for private feeds."""
    name = "local"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._items: list[Advisory] | None = None

    def _load(self) -> list[Advisory]:
        if self._items is None:
            raw = json.loads(self.path.read_text())
            items = []
            for a in raw.get("advisories", []):
                items.append(Advisory(id=a["id"], source=a.get("source", "local"), component_type=a["component_type"], component=a["component"], title=a["title"],
                                      ranges=[Range(**r) for r in a.get("ranges", [])], fixed_in=a.get("fixed_in"), cves=a.get("cves", []), cwe=a.get("cwe", []),
                                      cvss=a.get("cvss"), severity=a.get("severity"), published=a.get("published"), updated=a.get("updated"),
                                      verified=a.get("verified"), references=a.get("references", [])))
            self._items = items
        return self._items

    async def lookup(self, component_type: str, component: str) -> IntelResult:
        try:
            items = [a for a in self._load() if a.component_type == component_type and a.component == component]
        except (OSError, ValueError, KeyError) as e:
            return IntelResult("unavailable", note=f"local advisory file unreadable: {e}")
        return IntelResult("ok" if items else "not_found", items)


# ------------------------------------------------------------------ WPScan
class WPScanProvider:
    """WPScan WordPress Vulnerability Database API v3.
    Terms (wpscan.com/api): caching and permanent storage of vulnerability data are NOT permitted,
    and companies integrating the data into services need an Enterprise account. APEX therefore keeps
    results in memory only (no cache layer, `no_persist=True`) and persists only identifiers.
    """
    name = "wpscan"
    BASE = "https://wpscan.com/api/v3"

    def __init__(self, token: str | None, transport=None) -> None:
        self.token, self.transport = token, transport

    async def lookup(self, component_type: str, component: str) -> IntelResult:
        if not self.token:
            return IntelResult("disabled", note="WPSCAN api token not configured (APEX_WPSCAN_API_TOKEN)")
        path = {"core": f"wordpresses/{component.replace('.', '')}", "plugin": f"plugins/{component}", "theme": f"themes/{component}"}[component_type]
        try:
            async with _http(self.transport) as c:
                r = await c.get(f"{self.BASE}/{path}", headers={"Authorization": f"Token token={self.token}"})
        except httpx.HTTPError as e:
            return IntelResult("unavailable", note=f"network error: {type(e).__name__}")
        cl = _classify(r.status_code)
        if cl:
            return IntelResult(cl, note=f"HTTP {r.status_code}")
        try:
            data = r.json()
        except ValueError:
            return IntelResult("unavailable", note="non-JSON response")
        advs: list[Advisory] = []
        key = next(iter(data), None)
        block = data.get(key, {}) if key else {}
        for v in block.get("vulnerabilities", []) or []:
            refs = v.get("references", {}) or {}
            fixed = v.get("fixed_in")
            cv = v.get("cvss") or {}
            advs.append(Advisory(
                id=f"WPSCAN-{v.get('id')}", source="wpscan", component_type=component_type, component=component, title=v.get("title", ""),
                ranges=[Range(introduced="0", fixed=fixed)] if fixed else [Range(introduced="0")], fixed_in=fixed,
                cves=[f"CVE-{c}" if not str(c).startswith("CVE-") else c for c in refs.get("cve", [])], cwe=[v["cwe"]] if v.get("cwe") else [],
                cvss=cv.get("score") and float(cv["score"]), severity=cv.get("severity"), published=v.get("published_date") or v.get("created_at"),
                updated=v.get("updated_at"), verified=v.get("verified"), references=[f"https://wpscan.com/vulnerability/{v.get('id')}"] + refs.get("url", [])[:3], no_persist=True))
        return IntelResult("ok" if advs else "not_found", advs, meta={"latest_version": block.get("latest_version")})


# ------------------------------------------------------------------ NVD
class NVDProvider:
    name = "nvd"
    BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, api_key: str | None = None, transport=None) -> None:
        self.key, self.transport = api_key, transport

    async def cve(self, cve_id: str) -> IntelResult:
        h = {"apiKey": self.key} if self.key else {}
        try:
            async with _http(self.transport) as c:
                r = await c.get(self.BASE, params={"cveId": cve_id}, headers=h)
        except httpx.HTTPError as e:
            return IntelResult("unavailable", note=f"network error: {type(e).__name__}")
        cl = _classify(r.status_code)
        if cl:
            return IntelResult(cl, note=f"HTTP {r.status_code}")
        try:
            vulns = r.json().get("vulnerabilities", [])
        except ValueError:
            return IntelResult("unavailable", note="non-JSON response")
        if not vulns:
            return IntelResult("not_found")
        c = vulns[0]["cve"]
        score = vec = sev = None
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if c.get("metrics", {}).get(k):
                d = c["metrics"][k][0]["cvssData"]
                score, vec, sev = d.get("baseScore"), d.get("vectorString"), d.get("baseSeverity") or c["metrics"][k][0].get("baseSeverity")
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        cwes = [w["value"] for p in c.get("weaknesses", []) for w in p.get("description", []) if w["value"].startswith("CWE-")]
        a = Advisory(id=c["id"], source="nvd", component_type="package", component="", title=desc[:300], cves=[c["id"]], cwe=cwes, cvss=score, cvss_vector=vec,
                     severity=(sev or "").lower() or None, published=c.get("published"), updated=c.get("lastModified"),
                     references=[x["url"] for x in c.get("references", [])][:5])
        return IntelResult("ok", [a], raw=None)


# ------------------------------------------------------------------ OSV
class OSVProvider:
    name = "osv"
    URL = "https://api.osv.dev/v1/query"

    def __init__(self, transport=None) -> None:
        self.transport = transport

    async def package(self, ecosystem: str, name: str, version: str) -> IntelResult:
        try:
            async with _http(self.transport) as c:
                r = await c.post(self.URL, json={"package": {"name": name, "ecosystem": ecosystem}, "version": version})
        except httpx.HTTPError as e:
            return IntelResult("unavailable", note=f"network error: {type(e).__name__}")
        cl = _classify(r.status_code)
        if cl:
            return IntelResult(cl, note=f"HTTP {r.status_code}")
        try:
            vulns = r.json().get("vulns", [])
        except ValueError:
            return IntelResult("unavailable", note="non-JSON response")
        advs = []
        for v in vulns:
            fixed = None
            rngs = []
            for aff in v.get("affected", []):
                for rg in aff.get("ranges", []):
                    if rg.get("type") in ("ECOSYSTEM", "SEMVER"):
                        cur = Range()
                        for ev in rg.get("events", []):
                            if "introduced" in ev:
                                cur = Range(introduced=ev["introduced"])
                            if "fixed" in ev:
                                cur.fixed = ev["fixed"]; fixed = fixed or ev["fixed"]
                                rngs.append(cur)
                        if cur.fixed is None and cur not in rngs:
                            rngs.append(cur)
            advs.append(Advisory(id=v["id"], source="osv", component_type="package", component=name, title=v.get("summary", v["id"]), ranges=rngs, fixed_in=fixed,
                                 cves=[a for a in v.get("aliases", []) if a.startswith("CVE-")], published=v.get("published"), updated=v.get("modified"),
                                 references=[x["url"] for x in v.get("references", [])][:4]))
        return IntelResult("ok" if advs else "not_found", advs)


# ------------------------------------------------------------------ CISA KEV and EPSS
class KEVProvider:
    name = "cisa-kev"
    URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self, transport=None) -> None:
        self.transport = transport
        self._ids: dict[str, dict] | None = None

    async def load(self) -> IntelResult:
        try:
            async with _http(self.transport) as c:
                r = await c.get(self.URL)
            cl = _classify(r.status_code)
            if cl:
                return IntelResult(cl, note=f"HTTP {r.status_code}")
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            return IntelResult("unavailable", note=type(e).__name__)
        self._ids = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
        return IntelResult("ok", meta={"count": len(self._ids), "catalog_version": data.get("catalogVersion")})

    async def is_known_exploited(self, cve: str) -> tuple[str, bool | None]:
        """Returns (status, flag). flag None when lookup unavailable."""
        if self._ids is None:
            res = await self.load()
            if res.status != "ok":
                return res.status, None
        return "ok", cve in (self._ids or {})


class EPSSProvider:
    name = "first-epss"
    URL = "https://api.first.org/data/v1/epss"

    def __init__(self, transport=None) -> None:
        self.transport = transport

    async def score(self, cves: list[str]) -> IntelResult:
        if not cves:
            return IntelResult("not_found")
        try:
            async with _http(self.transport) as c:
                r = await c.get(self.URL, params={"cve": ",".join(cves)})
            cl = _classify(r.status_code)
            if cl:
                return IntelResult(cl, note=f"HTTP {r.status_code}")
            rows = r.json().get("data", [])
        except (httpx.HTTPError, ValueError) as e:
            return IntelResult("unavailable", note=type(e).__name__)
        return IntelResult("ok" if rows else "not_found", meta={x["cve"]: {"epss": float(x["epss"]), "percentile": float(x["percentile"])} for x in rows})
