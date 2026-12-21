"""JavaScript intelligence: endpoints, sinks, secrets, source maps. Static patterns are hypotheses."""
from __future__ import annotations
import re
from urllib.parse import urljoin, urlsplit
from ..core.context import ScanContext
from ..core.client import TargetThrottled
from ..core.findings import Finding, Evidence, Severity, State, Confidence

ENDPOINT_RE = re.compile(r"""["'`](/(?:api|v\d|graphql|rest|rpc|auth|oauth)[A-Za-z0-9_\-./{}:?=&]*)["'`]""")
FULL_URL_RE = re.compile(r"""["'](https?://[A-Za-z0-9.\-]+(?::\d+)?/[A-Za-z0-9_\-./?=&%]*)["']""")
SINK_RE = re.compile(r"(?P<sink>\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|\beval\s*\(|insertAdjacentHTML\s*\()(?P<rest>[^;\n]{0,160})")
SOURCE_RE = re.compile(r"location\.(?:hash|search|href)|document\.(?:URL|referrer|cookie)|window\.name|URLSearchParams")
SECRET_RES = [
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("hardcoded bearer/api secret", re.compile(r"""(?i)(?:api[_-]?key|secret|client_secret)["']?\s*[:=]\s*["']([A-Za-z0-9_\-]{20,})["']""")),
]
POSTMSG_RE = re.compile(r"addEventListener\(\s*[\"']message[\"']\s*,\s*(?:function\s*\w*\s*\(\s*(\w+)\s*\)|\(?\s*(\w+)\s*\)?\s*=>)", re.I)


def analyze_js(url: str, src: str) -> dict:
    out = {"endpoints": sorted(set(ENDPOINT_RE.findall(src)))[:50], "urls": sorted(set(FULL_URL_RE.findall(src)))[:30], "sinks": [], "secrets": [], "sourcemap": None, "postmessage_no_origin": False}
    for m in SINK_RE.finditer(src):
        window = src[max(0, m.start() - 200): m.end() + 200]
        if SOURCE_RE.search(m.group("rest")) or SOURCE_RE.search(window):
            line = src.count("\n", 0, m.start()) + 1
            out["sinks"].append({"sink": m.group("sink").strip(), "line": line, "snippet": m.group(0)[:120]})
    for label, rx in SECRET_RES:
        for m in rx.finditer(src):
            out["secrets"].append({"kind": label, "line": src.count("\n", 0, m.start()) + 1})
    sm = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", src)
    if sm:
        out["sourcemap"] = sm.group(1)
    pm = POSTMSG_RE.search(src)
    if pm:
        after = src[pm.end(): pm.end() + 400]
        if "origin" not in after:
            out["postmessage_no_origin"] = True
    return out


async def run(ctx: ScanContext, scripts: list[str], limit: int = 15) -> dict:
    summary = {"scripts": 0, "endpoints": set()}
    ran = {k: [0, 0] for k in ("WEB-JS-001", "WEB-JS-002", "WEB-JS-003")}
    allowed = {k: ctx.test_allowed(k) for k in ran}
    for su in scripts[:limit]:
        try:
            r = await ctx.client.get(su)
        except TargetThrottled as e:
            # The remaining script analysis is incomplete, never clean.
            ctx.note_throttle(str(e))
            break
        if r.status != 200:
            continue
        summary["scripts"] += 1
        a = analyze_js(su, r.text)
        asset = urlsplit(su).scheme + "://" + urlsplit(su).netloc
        for ep in a["endpoints"]:
            summary["endpoints"].add(ep)
            ctx.graph.upsert("endpoint", f"JS {ep}", source="js-analysis", confidence="low", via=su)
        if allowed["WEB-JS-001"]:
            for s in a["sinks"]:
                ctx.report(Finding(rule_id="WEB-JS-001", title=f"DOM sink {s['sink']} near URL-derived source", asset=asset, component=f"{urlsplit(su).path}:{s['line']}", category="client-side",
                                   observation="A dangerous sink appears near a browser-controlled source. Hypothesis only: data flow not proven.",
                                   evidence=[Evidence(kind="source_snippet", summary=s["snippet"], source=f"{su}:{s['line']}")], state=State.POTENTIAL, confidence=Confidence.LOW, severity=Severity.MEDIUM))
                ran["WEB-JS-001"][1] += 1
            if a["postmessage_no_origin"]:
                ctx.report(Finding(rule_id="WEB-JS-001", title="postMessage handler without visible origin check", asset=asset, component=f"{urlsplit(su).path}:postMessage", category="client-side",
                                   observation="A 'message' listener was found with no 'origin' reference nearby",
                                   evidence=[Evidence(kind="source_snippet", summary="message event listener without origin check", source=su)], state=State.POTENTIAL, confidence=Confidence.LOW, severity=Severity.LOW))
                ran["WEB-JS-001"][1] += 1
        if allowed["WEB-JS-002"]:
            for s in a["secrets"]:
                ctx.report(Finding(rule_id="WEB-JS-002", title=f"Possible {s['kind']} in client script", asset=asset, component=f"{urlsplit(su).path}:{s['line']}", category="secrets",
                                   observation="Secret-like pattern matched. Value redacted and not used or validated.",
                                   evidence=[Evidence(kind="source_snippet", summary=f"{s['kind']} pattern at line {s['line']}", detail="[value redacted]", source=f"{su}:{s['line']}")],
                                   state=State.POTENTIAL, confidence=Confidence.MEDIUM, severity=Severity.HIGH if "private" in s["kind"] or "AWS" in s["kind"] else Severity.MEDIUM))
                ran["WEB-JS-002"][1] += 1
        if allowed["WEB-JS-003"] and a["sourcemap"] and not a["sourcemap"].startswith("data:"):
            mu = urljoin(su, a["sourcemap"])
            try:
                mr = await ctx.client.head(mu)
            except Exception:
                mr = None
            if mr is not None and mr.status == 200:
                ctx.report(Finding(rule_id="WEB-JS-003", title="Source map publicly accessible", asset=asset, component=urlsplit(mu).path, category="info-disclosure",
                                   observation="sourceMappingURL resolves with HTTP 200", evidence=[Evidence(kind="http_exchange", summary=f"HEAD {mu} -> 200", source=mu)],
                                   state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.LOW))
                ran["WEB-JS-003"][1] += 1
    for k, ok in allowed.items():
        if ok:
            ctx.mark(k, "executed" if summary["scripts"] else "not_applicable", "" if summary["scripts"] else "no same-origin scripts", ran[k][1])
    summary["endpoints"] = sorted(summary["endpoints"])
    ctx.shared["js_endpoints"] = summary["endpoints"]
    return summary
