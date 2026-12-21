import asyncio
import pytest

from apex import scanner
from apex.db import make_engine
from conftest import lab_scope


def scan(srv, **opts):
    return asyncio.run(scanner.run_scan(srv.url, lab_scope(), "active", opts,
                                        engine=make_engine("sqlite://")))


def runs(r):
    return {t["test_id"]: t for t in r["test_runs"]}


@pytest.fixture(scope="module")
def vuln_oast(servers):
    return scan(servers["vuln"], oast={"mode": "local"}, oast_wait_seconds=1.5,
                offline=True)


@pytest.fixture(scope="module")
def clean_oast(servers):
    return scan(servers["clean"], oast={"mode": "local"}, oast_wait_seconds=0.4,
                offline=True)


def test_ssrf_confirmed_by_correlated_callback_on_vulnerable_lab(vuln_oast):
    fs = [f for f in vuln_oast["findings"] if f["rule_id"] == "WEB-SSRF-002"]
    assert len(fs) == 1, runs(vuln_oast).get("WEB-SSRF-002")
    f = fs[0]
    assert f["state"] == "CONFIRMED"
    assert "oast-callback" in f["tags"]
    kinds = {e["kind"] for e in f["evidence"]}
    assert {"http_exchange", "oast"} <= kinds
    run = runs(vuln_oast)["WEB-SSRF-002"]
    assert run["status"] == "executed" and run["findings"] >= 1
    assert run["outcome"] == "POTENTIAL"        # a finding was recorded


def test_clean_lab_has_no_oast_finding_and_is_not_reported_negative(clean_oast):
    fs = [f for f in clean_oast["findings"] if f["rule_id"] == "WEB-SSRF-002"]
    assert fs == []
    run = runs(clean_oast)["WEB-SSRF-002"]
    # No callback is not proof of absence: the run must be inconclusive.
    assert run["status"] == "inconclusive"
    assert run["outcome"] == "INCONCLUSIVE"


def test_oast_is_blocked_without_provider(servers):
    r = scan(servers["clean"], offline=True)
    run = runs(r).get("WEB-SSRF-002")
    assert run is not None
    assert run["status"] == "blocked" and run["outcome"] == "BLOCKED"
    assert not [f for f in r["findings"] if f["rule_id"] == "WEB-SSRF-002"]
