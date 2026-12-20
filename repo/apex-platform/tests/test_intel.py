import asyncio, httpx, json, pytest
from pathlib import Path
from apex.intel.versions import parse_version, cmp, Range, match, Verdict
from apex.intel.providers import WPScanProvider, OSVProvider, NVDProvider, KEVProvider, EPSSProvider, LocalAdvisoryProvider, IntelResult, Advisory
from apex.intel.correlate import correlate

ADV = Path(__file__).resolve().parent.parent / "apex/lab/fixtures/advisories.json"


def run(c):
    return asyncio.run(c)


def test_version_ordering():
    assert cmp("6.0.1", "6.0.3") < 0 and cmp("6.10", "6.9") > 0 and cmp("1.0", "1.0.0") == 0
    assert cmp("1.0-beta2", "1.0") < 0 and cmp("1.0-rc1", "1.0-beta2") > 0 and cmp("2.0.0.1", "2.0.0") > 0
    with pytest.raises(ValueError):
        parse_version("not-a-version")


def test_range_semantics():
    r = Range(introduced="6.0", fixed="6.0.3")
    assert r.contains("6.0") and r.contains("6.0.2") and not r.contains("6.0.3") and not r.contains("5.9")
    assert Range(last_affected="2.0").contains("2.0") and not Range(last_affected="2.0").contains("2.0.1")
    assert Range(introduced="0").open_ended()


def test_match_verdicts():
    rs = [Range(introduced="0", fixed="1.4.0")]
    assert match("1.2.0", "exact", rs)[0] == Verdict.AFFECTED
    assert match("1.2.0", "inferred", rs)[0] == Verdict.POTENTIAL
    assert match("1.4.0", "exact", rs)[0] == Verdict.NOT_AFFECTED
    assert match(None, "unknown", rs)[0] == Verdict.UNKNOWN
    assert match("1.2.0", "uncertain", rs)[0] == Verdict.UNKNOWN
    assert match("1.2.0", "exact", [])[0] == Verdict.UNKNOWN
    assert match("1.2.0", "exact", [Range(introduced="0")])[0] == Verdict.POTENTIAL   # open-ended range never confirms
    assert match("weird", "exact", rs)[0] == Verdict.UNKNOWN


def test_local_provider_and_correlation_lab():
    rep = run(correlate("plugin", "apex-demo-gallery", "1.2.0", "exact", [LocalAdvisoryProvider(ADV)]))
    ids = {m.advisory.id: m.verdict for m in rep.matches}
    assert ids["APEXLAB-PLG-0001"] == Verdict.AFFECTED
    rep2 = run(correlate("plugin", "apex-demo-gallery", "2.0.0", "exact", [LocalAdvisoryProvider(ADV)]))
    assert all(m.verdict != Verdict.AFFECTED for m in rep2.matches)
    rep3 = run(correlate("plugin", "apex-demo-gallery", None, "unknown", [LocalAdvisoryProvider(ADV)]))
    assert all(m.verdict == Verdict.UNKNOWN for m in rep3.matches)


def test_unavailable_provider_marks_incomplete():
    def h(req): return httpx.Response(503)
    p = WPScanProvider("tok", transport=httpx.MockTransport(h))
    rep = run(correlate("plugin", "x", "1.0", "exact", [p]))
    assert rep.complete is False and not rep.matches


def test_wpscan_no_token_disabled_and_no_persist():
    assert run(WPScanProvider(None).lookup("plugin", "x")).status == "disabled"
    body = {"x": {"latest_version": "2.0", "vulnerabilities": [{"id": "abc", "title": "Bad thing", "fixed_in": "1.5", "references": {"cve": ["2024-1"]}, "cvss": {"score": "7.5", "severity": "high"}}]}}
    seen = {}

    def h(req):
        seen["auth"] = req.headers.get("authorization")
        return httpx.Response(200, json=body)
    r = run(WPScanProvider("sekret", transport=httpx.MockTransport(h)).lookup("plugin", "x"))
    assert r.status == "ok" and seen["auth"] == "Token token=sekret"
    a = r.advisories[0]
    assert a.no_persist and a.cves == ["CVE-2024-1"]
    red = a.redacted()
    assert "title" not in red and "cvss" not in red and "fixed_in" not in red and red["id"] == "WPSCAN-abc"


@pytest.mark.parametrize("code,status", [(401, "unauthorized"), (429, "rate_limited"), (404, "not_found"), (500, "unavailable")])
def test_provider_error_classification(code, status):
    p = OSVProvider(transport=httpx.MockTransport(lambda r: httpx.Response(code)))
    assert run(p.package("PyPI", "x", "1.0")).status == status


def test_osv_parsing():
    body = {"vulns": [{"id": "GHSA-1", "summary": "s", "aliases": ["CVE-2023-1"], "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]}]}
    r = run(OSVProvider(transport=httpx.MockTransport(lambda q: httpx.Response(200, json=body))).package("PyPI", "x", "1.0"))
    assert r.advisories[0].cves == ["CVE-2023-1"] and r.advisories[0].fixed_in == "2.0"
    assert match("1.0", "exact", r.advisories[0].ranges)[0] == Verdict.AFFECTED


def test_network_error_is_unavailable_not_clean():
    def h(req): raise httpx.ConnectError("down")
    r = run(OSVProvider(transport=httpx.MockTransport(h)).package("PyPI", "x", "1.0"))
    assert r.status == "unavailable" and not r.usable


def test_kev_unknown_when_unavailable():
    k = KEVProvider(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    status, val = run(k.is_known_exploited("CVE-2020-1"))
    assert val is None
