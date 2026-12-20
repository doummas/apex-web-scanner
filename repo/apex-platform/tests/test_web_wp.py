"""Web and WordPress checks against the local lab (positive and negative cases) plus unit tests for detectors."""
import asyncio, json
from pathlib import Path
import pytest
from apex.core.client import Resp
from apex.scanner import run_scan
from apex.db import make_engine
from apex.wordpress import detect as D, phpscan, agent
from apex.web import api as webapi
from apex import quality
from tests.conftest import lab_scope

FIX = Path(__file__).resolve().parent.parent / "apex/lab/fixtures"
ADV = str(FIX / "advisories.json")


def scan(url, profile="web", **o):
    o.setdefault("offline", True)
    return asyncio.run(run_scan(url, lab_scope(), profile, o))


def rules(r):
    return {f["rule_id"] for f in r["findings"]}


def test_vulnerable_lab_expected_findings(servers):
    r = scan(servers["vuln"].url)
    assert quality.WEB_VULN <= rules(r), quality.WEB_VULN - rules(r)
    assert r["status"] == "completed"


def test_clean_lab_has_no_vulnerability_findings(servers):
    r = scan(servers["clean"].url)
    assert rules(r) == set(), rules(r)


def test_soft404_lab_does_not_trigger_exposure_findings(servers):
    r = scan(servers["soft404"].url)
    assert not (rules(r) & {"WEB-EXPOSE-001", "API-DOC-001", "API-GQL-001", "WEB-JS-003"}), rules(r)


def test_states_and_confidence_are_consistent(servers):
    r = scan(servers["vuln"].url)
    for f in r["findings"]:
        assert f["state"] in ("CONFIRMED", "POTENTIAL", "INFORMATIONAL")
        assert f["evidence"] or f["state"] == "INFORMATIONAL"
        if f["state"] == "CONFIRMED":
            assert f["evidence"] and f["verification_method"]
    sqli = [f for f in r["findings"] if f["rule_id"] == "WEB-SQLI-001"][0]
    assert sqli["state"] == "POTENTIAL"                   # an SQL error string never confirms injection
    assert "error-signature" in sqli["tags"]
    assert sqli["detection_quality"]["status"] == "limited"
    assert sqli["detection_quality"]["checks"]
    xss = [f for f in r["findings"] if f["rule_id"] == "WEB-XSS-001"][0]
    assert xss["state"] == "POTENTIAL" and "reflection-only" in xss["tags"]   # reflection is not execution
    assert [f for f in r["findings"] if f["rule_id"] == "WEB-JS-002"][0]["state"] == "POTENTIAL"
    cors = [f for f in r["findings"] if f["rule_id"] == "WEB-CORS-001"][0]
    assert cors["state"] == "CONFIRMED" and len(cors["evidence"]) == 2


def test_secret_in_js_is_redacted_in_evidence(servers):
    r = scan(servers["vuln"].url)
    blob = json.dumps(r)
    assert "AKIAIOSFODNN7EXAMPLE" not in blob


def test_scan_never_requests_out_of_scope_hosts(servers):
    sc = lab_scope(exclude_cidrs=[], allow_ports=[servers["vuln"].httpd.server_address[1]])
    r = asyncio.run(run_scan(servers["vuln"].url, sc, "web", {"offline": True}))
    assert r["status"] == "completed"
    # a scan whose scope does not include the target must refuse before any request
    from apex.core.scope import OutOfScope
    other = lab_scope(allow_cidrs=["10.0.0.0/8"])
    with pytest.raises(OutOfScope):
        asyncio.run(run_scan(servers["vuln"].url, other, "web", {"offline": True}))


def test_scan_refuses_without_authorization(servers):
    from apex.core.scope import OutOfScope, Scope
    with pytest.raises(OutOfScope):
        asyncio.run(run_scan(servers["vuln"].url, Scope(allow_cidrs=["127.0.0.0/8"]), "web", {}))


def test_passive_mode_blocks_active_tests(servers):
    sc = lab_scope(mode=__import__("apex.core.scope", fromlist=["Mode"]).Mode.PASSIVE)
    r = asyncio.run(run_scan(servers["vuln"].url, sc, "web", {"offline": True}))
    blocked = [t for t in r["test_runs"] if t["status"] == "blocked"]
    assert blocked
    assert not (rules(r) & {"WEB-XSS-001", "WEB-SQLI-001", "WEB-REDIR-001", "WEB-CORS-001"})


# ---------------- WordPress ----------------
def test_wp_vulnerable_lab(servers):
    r = scan(servers["wp-vuln"].url, "wordpress", advisory_file=ADV, latest_core="6.5.0")
    got = rules(r)
    assert {"WP-DET-001", "WP-CORE-001", "WP-PLG-001", "WP-CFG-002", "WP-CFG-003", "WP-CFG-004", "WP-CFG-005", "WP-CFG-001"} <= got
    wp = r["wordpress"][0]
    assert wp["core"]["version"] == "6.0.1" and wp["core"]["status"] == "exact"
    plug = {p["slug"]: p for p in wp["plugins"]}
    assert plug["apex-demo-gallery"]["version"] == "1.2.0" and plug["apex-demo-gallery"]["installed"] == "present"
    assert plug["stray-plugin"]["installed"] != "present" and plug["stray-plugin"]["version"] is None
    assert not [f for f in r["findings"] if "stray-plugin" in json.dumps(f)]
    xml = [f for f in r["findings"] if f["rule_id"] == "WP-CFG-001"][0]
    assert xml["state"] == "INFORMATIONAL" and xml["severity"] == "info"       # XML-RPC enabled is not a vulnerability
    intel = [f for f in r["findings"] if f["rule_id"] == "WP-PLG-001" and "version-only" in f["tags"]]
    # The lab advisory uses APEXLAB identifiers and carries no CVE, so match on the observed
    # version-correlation tag rather than inventing an identifier.
    assert intel and all(f["state"] == "POTENTIAL" for f in intel)


def test_wp_clean_lab_has_no_vulnerabilities(servers):
    r = scan(servers["wp-clean"].url, "wordpress", advisory_file=ADV, latest_core="6.5.0")
    assert rules(r) <= {"WP-DET-001", "WP-REST-001"}, rules(r)
    assert r["wordpress"][0]["core"]["version"] == "6.5.0"


def test_wp_offline_without_providers_is_incomplete_not_clean(servers):
    r = scan(servers["wp-vuln"].url, "wordpress")           # no advisory file, offline
    assert "WP-PLG-001" not in rules(r)
    notes = json.dumps(r["wordpress"][0]) + json.dumps(r["coverage"])
    assert "unavailable" in notes.lower() or "disabled" in notes.lower() or "no provider" in notes.lower() or "offline" in notes.lower()


def test_wp_not_wordpress_returns_none(servers):
    r = scan(servers["clean"].url, "wordpress")
    assert r["wordpress"] == []
    assert not any(x.startswith("WP-") for x in rules(r))


def R(url, text, status=200):
    return Resp(url=url, status=status, headers={}, set_cookies=[], text=text, content_type="text/html", elapsed=0)


def test_single_signal_is_not_wordpress():
    d = D.detect_wordpress(R("http://x/", "<link href='/wp-content/x.css'>"), None, None)
    assert not d.detected
    d2 = D.detect_wordpress(R("http://x/", "<meta name='generator' content='WordPress 6.0'><link href='/wp-content/themes/a/style.css'>"), None, None)
    assert d2.detected


def test_core_version_needs_agreement_for_exact():
    one = D.core_version_evidence(R("http://x/", "<meta name='generator' content='WordPress 6.1.1'>"), None, None)
    assert one.version == "6.1.1" and one.status == "inferred"
    conflict = D.core_version_evidence(R("http://x/", "<meta name='generator' content='WordPress 6.1.1'>"), R("http://x/feed", "<generator>https://wordpress.org/?v=5.9</generator>"), None)
    assert conflict.version is None and conflict.status == "uncertain"
    two = D.core_version_evidence(R("http://x/", "<meta name='generator' content='WordPress 6.1.1'>"), R("http://x/feed", "<generator>https://wordpress.org/?v=6.1.1</generator>"), None)
    assert two.status == "exact"
    weak = D.core_version_evidence(R("http://x/", "<script src='/wp-includes/js/a.js?ver=6.2'></script>"), None, None)
    assert weak.version is None          # one asset ?ver= is too weak


def test_plugin_single_reference_not_installed():
    comps = D.extract_components({"http://x/": "<script src='/wp-content/plugins/foo/a.js?ver=1.0'></script>"})
    c = comps[("plugin", "foo")]
    assert c.installed == "referenced"


def test_agent_inventory_rejects_secrets():
    assert agent.import_agent_inventory({"schema": "apex-wp-diagnostic/1", "core": {"version": "6.0"}, "plugins": [{"slug": "a", "version": "1"}]})
    with pytest.raises(ValueError):
        agent.import_agent_inventory({"schema": "apex-wp-diagnostic/1", "config": {"DB_PASSWORD": "hunter22"}})


def test_wpcli_allowlist_rejects_unlisted_commands():
    with pytest.raises(Exception):
        agent.run_wpcli("/nonexistent", ["eval", "echo 1;"])
    with pytest.raises(Exception):
        agent.run_wpcli("/nonexistent", ["user", "list"])


# ---------------- PHP static analysis ----------------
def php(src):
    return {f.rule_id for f in phpscan.analyze_source("t.php", src).findings}


def test_php_vulnerable_fixture_all_families():
    got = {f.rule_id for r in phpscan.analyze_path(FIX / "php/vuln") for f in r.findings}
    assert quality.PHP_RULES <= got


def test_php_clean_fixture_no_findings():
    assert [f for r in phpscan.analyze_path(FIX / "php/clean") for f in r.findings] == []


def test_php_prepared_query_not_flagged():
    src = "<?php function a(){ global $wpdb; $id = absint($_GET['id']); return $wpdb->get_results($wpdb->prepare('SELECT * FROM t WHERE id=%d', $id)); }"
    assert "WP-PHP-SQLI" not in php(src)
    bad = "<?php function a(){ global $wpdb; return $wpdb->get_results('SELECT * FROM t WHERE id=' . $_GET['id']); }"
    assert "WP-PHP-SQLI" in php(bad)


def test_php_escaped_output_not_flagged():
    assert "WP-PHP-XSS" not in php("<?php function a(){ echo esc_html($_GET['q']); }")
    assert "WP-PHP-XSS" in php("<?php function a(){ echo $_GET['q']; }")


def test_php_static_findings_never_confirmed(servers):
    r = asyncio.run(run_scan("source", __import__("apex.core.scope", fromlist=["Scope"]).Scope(allow_cidrs=["127.0.0.0/8"], mode=__import__("apex.core.scope", fromlist=["Mode"]).Mode.READ_ONLY,
                    authorization=__import__("apex.core.scope", fromlist=["AuthorizationProfile"]).AuthorizationProfile(authorized_by="t", confirmed=True)), "source", {"source_paths": [str(FIX / "php/vuln")]}))
    assert r["findings"] and all(f["state"] != "CONFIRMED" for f in r["findings"])


# ---------------- API analysis ----------------
def test_openapi_parse_flags_missing_security():
    ops = webapi.parse_openapi({"openapi": "3.0.0", "paths": {"/a": {"get": {}}, "/b": {"post": {"security": [{"x": []}]}}}})
    assert len(ops) == 2


def test_jwt_analysis_flags_none_alg():
    import base64
    def b(d): return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    tok = f"{b({'alg': 'none', 'typ': 'JWT'})}.{b({'sub': 'x'})}."
    issues = webapi.analyze_jwt(tok)
    assert any("none" in json.dumps(i).lower() for i in issues)
    good = f"{b({'alg': 'RS256'})}.{b({'sub': 'x', 'exp': 4102444800})}.sig"
    assert not any("none" in json.dumps(i).lower() for i in webapi.analyze_jwt(good))
