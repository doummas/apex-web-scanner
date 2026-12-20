"""Every artifact reviewer is run on a bad fixture (must produce the sub-rules it was written to trigger)
and a good fixture (must produce nothing, apart from rules listed as allowed). Fixtures are synthetic."""
import hashlib, json
from pathlib import Path
import pytest
from apex.artifacts import run_reviewer, available
from apex.core.registry import REGISTRY
from apex import catalogue

R = Path(__file__).resolve().parents[1] / "apex/lab/fixtures/artifacts"
D = json.loads((R / "EXPECT.json").read_text())
ADV = str(R / "advisories_artifacts.json")


@pytest.mark.parametrize("tid", sorted(D["expect"]))
def test_bad_fixture_triggers_planted_rules(tid):
    status, issues = run_reviewer(tid, [R / tid / "bad"], {"advisory_file": ADV})
    assert status == "executed"
    got = {i.rule for i in issues}
    assert set(D["expect"][tid]) <= got, (tid, sorted(got))


@pytest.mark.parametrize("tid", sorted(D["expect"]))
def test_good_fixture_is_quiet(tid):
    status, issues = run_reviewer(tid, [R / tid / "good"], {"advisory_file": ADV})
    extra = [i.rule for i in issues if i.rule not in D["good_allowed"].get(tid, [])]
    assert extra == [], (tid, extra)


def test_wp_integrity(tmp_path):
    root = tmp_path / "wp"
    (root / "wp-includes").mkdir(parents=True); (root / "wp-admin").mkdir()
    files = {"wp-includes/version.php": b"<?php $wp_version='6.5';", "wp-admin/index.php": b"<?php //a", "wp-login.php": b"<?php //l"}
    for k, v in files.items():
        (root / k).write_bytes(v)
    cs = {k: hashlib.md5(v).hexdigest() for k, v in files.items()}
    (tmp_path / "checksums.json").write_text(json.dumps({"checksums": cs}))
    st, iss = run_reviewer("WP-INTEG-001", [root, tmp_path / "checksums.json"])
    assert st == "executed" and iss == []
    (root / "wp-login.php").write_bytes(b"<?php evil();")
    (root / "wp-includes" / "evil.php").write_bytes(b"<?php")
    (root / "wp-admin" / "index.php").unlink()
    st, iss = run_reviewer("WP-INTEG-001", [root, tmp_path / "checksums.json"])
    assert {i.rule for i in iss} == {"wp-core-modified", "wp-core-extra", "wp-core-missing"}
    st, _ = run_reviewer("WP-INTEG-001", [root])
    assert st == "not_applicable"


def test_not_applicable_marks():
    st, _ = run_reviewer("WP-MS-002", [R / "WP-AGENT-001" / "good"])
    assert st == "not_applicable"


def test_no_advisory_means_no_clean_claim():
    _, iss = run_reviewer("OS-PATCH-001", [R / "OS-PATCH-001" / "good"], {})
    assert any(i.rule == "no-advisory-source" for i in iss)


def test_every_registered_artifact_reviewer_has_a_registry_entry_and_fixture():
    catalogue.load()
    for tid in available():
        assert tid in REGISTRY.tests, tid
        assert tid in D["expect"] or tid == "WP-INTEG-001", f"no fixture for {tid}"
