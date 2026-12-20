"""Unit tests for the central detection-quality gate and evaluation helpers."""
from apex.core.baseline import normalize_dynamic, similarity, interference_label
from apex.core.client import Resp
from apex.core.findings import (Confidence, Evidence, Finding, Severity, State,
                                VerificationPolicy, verify)
from apex import quality
from apex.scanner import PROFILES, PROFILE_MAX_PAGES


def _finding(tags=None, state=State.CONFIRMED, evidence=None, **kw):
    return Finding(rule_id="X-TEST-001", title="t", asset="https://example.invalid", component="/x",
                   category=kw.pop("category", "injection"), observation="observed",
                   evidence=evidence or [Evidence(kind="http_exchange", summary="s", source="https://example.invalid/x", independent_key="k1")],
                   state=state, confidence=Confidence.HIGH, severity=Severity.MEDIUM,
                   tags=tags or [], **kw)


def test_quality_gate_downgrades_reflection_only_confirmation():
    f = _finding(tags=["reflection-only"])
    r = verify(f, VerificationPolicy(can_confirm=True, deterministic=True))
    assert r.from_state == State.CONFIRMED and f.state == State.POTENTIAL
    assert f.detection_quality["downgraded"] is True
    assert f.confidence == Confidence.MEDIUM
    assert any(c["id"] == "claim.non_confirming_evidence" and c["status"] == "fail" for c in f.detection_quality["checks"])


def test_quality_gate_downgrades_version_only_and_error_signature():
    for tag in ("version-only", "error-signature", "stored-html-only", "internal-entity-only"):
        f = _finding(tags=[tag])
        verify(f, VerificationPolicy(can_confirm=True, deterministic=True))
        assert f.state == State.POTENTIAL, tag
        assert f.detection_quality["downgraded"] is True, tag


def test_quality_gate_records_correlated_canaries_without_counting_them_independent():
    ev = [Evidence(kind="http_exchange", summary=f"canary {i}", source="https://example.invalid/x", independent_key="same:probe") for i in range(3)]
    f = _finding(evidence=ev)
    verify(f, VerificationPolicy(can_confirm=True, min_independent_evidence=2))
    assert f.state == State.POTENTIAL
    assert f.detection_quality["independent_evidence"] == 1
    assert any(c["id"] == "evidence.correlation" for c in f.detection_quality["checks"])


def test_quality_gate_blocks_confirmation_when_benign_control_was_dirty():
    f = _finding(quality_context={"baseline_stable": True, "control": "dirty"})
    verify(f, VerificationPolicy(can_confirm=True))
    assert f.state == State.POTENTIAL and f.detection_quality["downgraded"] is True


def test_quality_gate_allows_supported_confirmation_with_two_independent_items():
    ev = [Evidence(kind="http_exchange", summary="one", source="https://example.invalid/x", independent_key="k1"),
          Evidence(kind="http_exchange", summary="two", source="https://example.invalid/y", independent_key="k2")]
    f = _finding(evidence=ev, tags=[])
    verify(f, VerificationPolicy(can_confirm=True, min_independent_evidence=2))
    assert f.state == State.CONFIRMED
    assert f.detection_quality["status"] == "pass" and not f.detection_quality["downgraded"]


def test_quality_gate_never_upgrades_potential():
    f = _finding(state=State.POTENTIAL)
    verify(f, VerificationPolicy(can_confirm=True, deterministic=True))
    assert f.state == State.POTENTIAL


def test_instance_metrics_and_decoy_false_positive():
    labels = [
        {"id": "p1", "target": "http://lab", "rule_id": "R-1", "component": "/vuln", "expected": True, "expected_states": ["CONFIRMED"], "category": "injection"},
        {"id": "n1", "target": "http://lab", "rule_id": "R-1", "component": "/decoy", "expected": False, "category": "injection"},
        {"id": "p2", "target": "http://lab", "rule_id": "R-2", "component": "/miss", "expected": True, "category": "xss"},
    ]
    findings = [{"target": "http://lab", "rule_id": "R-1", "component": "/vuln", "state": "CONFIRMED"},
                {"target": "http://lab", "rule_id": "R-1", "component": "/decoy", "state": "POTENTIAL"}]
    r = quality.evaluate_instances(labels, findings)
    assert r["overall"]["tp"] == 1 and r["overall"]["fp"] == 1 and r["overall"]["fn"] == 1 and r["overall"]["tn"] == 0
    assert r["overall"]["precision"] == 0.5 and r["overall"]["recall"] == 0.5
    assert r["per_rule"]["R-1"]["precision"] == 0.5
    assert "not an estimate" in r["caveat"]


def test_state_summary_is_descriptive_not_accuracy():
    findings = [{"rule_id": "A", "state": "POTENTIAL", "confidence": "medium", "evidence": [{}, {}],
                 "detection_quality": {"downgraded": True}},
                {"rule_id": "A", "state": "CONFIRMED", "confidence": "high", "evidence": [{}]}]
    s = quality.state_summary(findings)
    assert s["total_findings"] == 2 and s["states"] == {"CONFIRMED": 1, "POTENTIAL": 1}
    assert s["evidence_items"] == 3 and s["quality_gate_downgrades"] == 1
    assert "not calibrated" in s["caveat"]


def test_baseline_normalisation_and_intermediary_detection():
    a = "token=abcdef1234567890 time=2026-01-02T03:04:05Z id=1234567890123"
    b = "token=zzzzzz9999999999 time=2026-02-03T04:05:06Z id=9999999999999"
    assert similarity(a, b) > 0.95
    assert "<TOKEN>" not in a and "<TIMESTAMP>" in normalize_dynamic(a)
    r = Resp(url="https://x/", status=200, headers={"cf-ray": "1", "server": "cloudflare"}, set_cookies=[], text="", content_type="text/html", elapsed=0)
    assert interference_label(r) == "cloudflare/CDN"


def test_progressive_profiles_use_existing_modules_and_have_page_caps():
    assert {"quick", "standard", "deep"} <= set(PROFILES)
    assert all(PROFILES[p] for p in ("quick", "standard", "deep"))
    assert PROFILE_MAX_PAGES["quick"] < PROFILE_MAX_PAGES["deep"]
    assert "web_active" in PROFILES["deep"] and "web_active" not in PROFILES["quick"]
