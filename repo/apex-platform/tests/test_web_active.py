import asyncio, pytest
from apex import scanner
from apex.db import make_engine, migrate
from conftest import lab_scope

ACTIVE_RULES = ["WEB-NOSQL-001", "WEB-LDAP-001", "WEB-XPATH-001", "WEB-SSTI-001", "WEB-CRLF-001", "WEB-HOST-001", "WEB-TRAV-001", "WEB-XXE-001", "WEB-CMDI-001",
                "WEB-DESER-001", "WEB-SSRF-001", "WEB-UPLOAD-001", "WEB-DOMXSS-001", "WEB-PMSG-001", "WEB-PROTO-001", "WEB-SMUG-001", "WEB-SXSS-001"]


def scan(srv, profile="active", **opts):
    return asyncio.run(scanner.run_scan(srv.url, lab_scope(), profile, opts, engine=make_engine("sqlite://")))


def runs(r):
    return {t["test_id"]: t for t in r["test_runs"]}


@pytest.fixture(scope="module")
def vuln_scan(servers):
    return scan(servers["vuln"])


@pytest.fixture(scope="module")
def clean_scan(servers):
    return scan(servers["clean"])


@pytest.mark.parametrize("rid", ACTIVE_RULES)
def test_vuln_lab_triggers(vuln_scan, rid):
    got = {f["rule_id"] for f in vuln_scan["findings"]}
    assert rid in got, (rid, runs(vuln_scan).get(rid))


def test_active_states_match_observed_evidence(vuln_scan):
    fs = {f["rule_id"]: f for f in vuln_scan["findings"]}
    assert fs["WEB-HOST-001"]["state"] == "INFORMATIONAL"      # body reflection only
    assert "header-reflection" in fs["WEB-HOST-001"]["tags"]
    assert fs["WEB-XXE-001"]["state"] == "POTENTIAL"           # internal entities only
    assert "internal-entity-only" in fs["WEB-XXE-001"]["tags"]
    assert fs["WEB-SXSS-001"]["state"] == "POTENTIAL"          # stored HTML, no browser execution
    assert "stored-html-only" in fs["WEB-SXSS-001"]["tags"]
    assert fs["WEB-SSTI-001"]["state"] == "CONFIRMED"          # arithmetic evaluation is stronger evidence


# WEB-SSRF-001 is a parameter-name heuristic: any 'url=' parameter is a candidate on the clean lab as well.
@pytest.mark.parametrize("rid", [r for r in ACTIVE_RULES if r != "WEB-SSRF-001"])
def test_clean_lab_quiet(clean_scan, rid):
    bad = [f["title"] for f in clean_scan["findings"] if f["rule_id"] == rid]
    assert not bad, bad
    assert runs(clean_scan)[rid]["status"] in ("executed", "not_applicable"), runs(clean_scan)[rid]

