"""DNS intelligence: records, email authentication, dangling CNAME indicators, DNSSEC."""
from __future__ import annotations
import asyncio, re
from typing import Protocol
import dns.resolver, dns.exception, dns.rdatatype
from ..core.findings import Finding, Evidence, Severity, State, Confidence
from ..core.context import ScanContext

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]

# Provider unclaimed-resource signatures: used only as corroboration for NXDOMAIN-based indicators.
PROVIDER_HINTS = {
    "s3.amazonaws.com": "AWS S3", "github.io": "GitHub Pages", "herokuapp.com": "Heroku",
    "azurewebsites.net": "Azure App Service", "cloudapp.azure.com": "Azure", "trafficmanager.net": "Azure Traffic Manager",
    "readthedocs.io": "Read the Docs", "netlify.app": "Netlify", "fastly.net": "Fastly",
}


class Resolver(Protocol):
    def query(self, name: str, rtype: str) -> list[str]: ...
    def exists(self, name: str) -> bool: ...


class DnsPythonResolver:
    def __init__(self, timeout: float = 4.0, nameserver: str | None = None) -> None:
        self.r = dns.resolver.Resolver()
        self.r.lifetime = timeout
        if nameserver:
            self.r.nameservers = [nameserver]

    def query(self, name: str, rtype: str) -> list[str]:
        try:
            ans = self.r.resolve(name, rtype)
            return [a.to_text() for a in ans]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []

    def exists(self, name: str) -> bool:
        try:
            self.r.resolve(name, "A")
            return True
        except dns.resolver.NoAnswer:
            return True
        except dns.resolver.NXDOMAIN:
            return False
        except Exception:
            return True   # unknown -> do not claim non-existence


def analyze_spf(txts: list[str]) -> tuple[str | None, str | None]:
    spf = [t.strip('"') for t in txts if t.strip('"').lower().startswith("v=spf1")]
    if not spf:
        return None, "missing"
    if len(spf) > 1:
        return spf[0], "multiple-records"
    s = spf[0].lower()
    if re.search(r"\s\+all\b|\sall\b(?!.)", s) and not re.search(r"[-~?]all", s):
        return spf[0], "permissive"
    if s.endswith("?all"):
        return spf[0], "neutral"
    return spf[0], None


def analyze_dmarc(txts: list[str]) -> tuple[str | None, str | None]:
    d = [t.strip('"') for t in txts if t.strip('"').lower().startswith("v=dmarc1")]
    if not d:
        return None, "missing"
    m = re.search(r"\bp=(\w+)", d[0], re.I)
    pol = m.group(1).lower() if m else None
    if pol == "none":
        return d[0], "monitoring-only"
    return d[0], None


async def run(ctx: ScanContext, host: str, resolver: Resolver | None = None) -> dict:
    resolver = resolver or DnsPythonResolver()
    loop = asyncio.get_running_loop()
    ctx.scope.check_host(host)
    recs: dict[str, list[str]] = {}
    for rt in RECORD_TYPES:
        recs[rt] = await loop.run_in_executor(None, resolver.query, host, rt)
    ctx.shared["dns"] = recs
    dom = ctx.graph.upsert("domain", host, source="dns")
    for rt, vals in recs.items():
        for v in vals:
            rec = ctx.graph.upsert("dns_record", f"{host} {rt} {v}", source="dns", parent=dom.id, type=rt, value=v)
            if rt in ("A", "AAAA"):
                ip = ctx.graph.upsert("ip", v, source="dns", in_scope=ctx.scope.host_in_scope(v))
                ctx.graph.relate(dom.id, ip.id, "resolves_to", "dns")
    # DNS-001
    if ctx.test_allowed("DNS-001"):
        n = 0
        has_mail = bool(recs["MX"]) or any("v=spf1" in t.lower() for t in recs["TXT"])
        if has_mail:
            spf, spf_issue = analyze_spf(recs["TXT"])
            dm_txt = await loop.run_in_executor(None, resolver.query, f"_dmarc.{host}", "TXT")
            dmarc, dmarc_issue = analyze_dmarc(dm_txt)
            for comp, issue, rec in (("SPF", spf_issue, spf), ("DMARC", dmarc_issue, dmarc)):
                if issue:
                    sev = Severity.MEDIUM if issue in ("missing", "permissive") else Severity.LOW
                    ctx.report(Finding(rule_id="DNS-001", title=f"{comp} {issue.replace('-', ' ')}", asset=host, component=comp,
                                       category="email-auth", observation=f"{comp} record state: {issue}",
                                       evidence=[Evidence(kind="dns", summary=f"{comp} analysis: {issue}", detail=rec or "(no record)", source=f"dns:{host}")],
                                       state=State.CONFIRMED, confidence=Confidence.HIGH, severity=sev))
                    n += 1
            ctx.mark("DNS-001", "executed", "", n)
        else:
            ctx.mark("DNS-001", "not_applicable", "domain has no MX or SPF; mail posture not assessed")
    # DNS-002 dangling CNAME
    if ctx.test_allowed("DNS-002"):
        n = 0
        for target in recs["CNAME"]:
            t = target.rstrip(".")
            provider = next((p for h, p in PROVIDER_HINTS.items() if t.endswith(h)), None)
            alive = await loop.run_in_executor(None, resolver.exists, t)
            if not alive:
                ev = [Evidence(kind="dns", summary=f"CNAME target {t} does not resolve (NXDOMAIN)", detail=f"{host} CNAME {t}", source=f"dns:{host}")]
                conf = Confidence.MEDIUM if provider else Confidence.LOW
                ctx.report(Finding(rule_id="DNS-002", title="Dangling CNAME (possible takeover)", asset=host, component=t, category="takeover",
                                   observation=f"{host} points to {t} which does not resolve" + (f" (provider: {provider})" if provider else ""),
                                   evidence=ev, state=State.POTENTIAL, confidence=conf, severity=Severity.MEDIUM if provider else Severity.LOW))
                n += 1
            # external provider alone is intentionally NOT reported
        ctx.mark("DNS-002", "executed", "", n)
    if ctx.test_allowed("DNS-003"):
        ds = await loop.run_in_executor(None, resolver.query, host, "DS")
        key = await loop.run_in_executor(None, resolver.query, host, "DNSKEY")
        ctx.shared["dnssec"] = bool(ds or key)
        n = 0
        if not (ds or key) and recs["SOA"]:
            ctx.report(Finding(rule_id="DNS-003", title="DNSSEC not observed", asset=host, category="dns-config",
                               observation="No DS/DNSKEY records found for this name",
                               evidence=[Evidence(kind="dns", summary="No DS or DNSKEY response", source=f"dns:{host}")],
                               state=State.INFORMATIONAL, confidence=Confidence.MEDIUM, severity=Severity.INFO))
            n = 1
        ctx.mark("DNS-003", "executed", "", n)
    return recs
