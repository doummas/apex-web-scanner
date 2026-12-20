import asyncio, json, time, httpx
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from typer.testing import CliRunner
from apex import quality, store
from apex.api.app import create_app
from apex.cli import app as cli_app
from apex.core.scope import trigger_emergency_stop
from apex.db import make_engine, migrate, purge_older_than
from apex.domains import iac, sca
from apex.sast import python_ast, secrets
from apex.reporting import render
from apex.scanner import run_scan, cancel_scan
from tests.conftest import lab_scope

FIX = Path(__file__).resolve().parent.parent / "apex/lab/fixtures"


# ---------------- SAST / IaC / SCA ----------------
def test_python_ast_positive_and_negative():
    vuln = {f.rule_id for f in python_ast.analyze_python("v.py", (FIX / "py/vuln_app.py").read_text())}
    assert vuln == quality.PY_RULES
    assert python_ast.analyze_python("c.py", (FIX / "py/clean_app.py").read_text()) == []


def test_python_ast_edge_cases():
    assert python_ast.analyze_python("a.py", "eval('1+1')") == [] or all(f.rule_id != "SRC-PY-001" for f in python_ast.analyze_python("a.py", "eval('1+1')"))
    assert any(f.rule_id == "SRC-PY-001" for f in python_ast.analyze_python("a.py", "def f(x):\n    return eval(x)\n"))
    assert not any(f.rule_id == "SRC-PY-003" for f in python_ast.analyze_python("a.py", "import yaml\nyaml.safe_load('a: 1')\n"))
    assert python_ast.analyze_python("bad.py", "def (:") == []        # syntax errors do not crash


def test_secret_scanner_detects_and_ignores():
    t = "key = 'AKIAIOSFODNN7EXAMPLE'\n-----BEGIN RSA PRIVATE KEY-----\nnothing = 1\n"
    kinds = {s["kind"] for s in secrets.scan_text("f", t)}
    assert {"AWS access key id", "Private key block"} <= kinds
    assert secrets.scan_text("f", "x = 'hello world'") == []
    assert all("value" not in s for s in secrets.scan_text("f", t))     # values are never returned


@pytest.mark.parametrize("name,rule", [("Dockerfile", "IAC-DOCKER-001"), ("k8s", "IAC-K8S-001"), ("main", "IAC-TF-001"), ("iam", "CLOUD-IAM-001"), ("gha", "CI-GHA-001")])
def test_iac_positive_negative(name, rule):
    vuln = [p for p in (FIX / "iac").iterdir() if p.name.startswith(name) and "vuln" in p.name]
    clean = [p for p in (FIX / "iac").iterdir() if p.name.startswith(name) and "clean" in p.name]
    assert vuln and clean
    assert {f["rule_id"] for f in iac.analyze_path(vuln[0])} == {rule}
    assert iac.analyze_path(clean[0]) == []


def test_sca_parsers_and_incomplete_when_osv_down(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n# c\nflask>=1\n")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/left-pad": {"version": "1.0.0"}}}))
    pk = sca.collect(tmp_path)
    assert {(e[1], e[2]) for e in pk} == {("requests", "2.0.0"), ("left-pad", "1.0.0")}
    from apex.intel.providers import OSVProvider
    down = OSVProvider(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    r = asyncio.run(sca.query(tmp_path, down))
    assert r["complete"] is False and r["lookups_unavailable"] == 2 and r["vulnerable"] == []


def test_sca_with_mock_osv(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n")
    from apex.intel.providers import OSVProvider
    body = {"vulns": [{"id": "GHSA-x", "summary": "s", "aliases": ["CVE-1-1"], "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.1"}]}]}]}]}
    r = asyncio.run(sca.query(tmp_path, OSVProvider(transport=httpx.MockTransport(lambda q: httpx.Response(200, json=body)))))
    assert r["complete"] and r["vulnerable"][0]["advisory"] == "GHSA-x"


# ---------------- DB / store ----------------
def test_migrations_idempotent_and_versioned(tmp_path):
    e = make_engine(f"sqlite:///{tmp_path}/m.db")
    first = migrate(e)
    assert first and migrate(e) == []
    with e.connect() as c:
        tabs = {r[0] for r in c.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert {"scans", "findings", "evidence", "assets", "audit_logs", "test_results", "wordpress_installs", "projects", "schema_migrations"} <= tabs


def test_scan_persist_and_load_roundtrip(servers, engine):
    r = asyncio.run(run_scan(servers["vuln"].url, lab_scope(), "web", {"offline": True}, engine=engine))
    d = store.load_scan(engine, r["id"])
    assert {f["id"] for f in d["findings"]} == {f["id"] for f in r["findings"]}
    assert d["graph"]["nodes"] and d["test_runs"] and d["coverage"]["totals"]["executed"] > 5
    assert any(s["id"] == r["id"] for s in store.list_scans(engine))
    with engine.connect() as c:
        ev = c.execute(text("SELECT COUNT(*) FROM audit_logs WHERE scan_id=:s"), {"s": r["id"]}).scalar()
    assert ev >= 2          # scan_started and scan_finished


def test_two_scans_same_target_do_not_collide(servers, engine):
    a = asyncio.run(run_scan(servers["clean"].url, lab_scope(), "web", {"offline": True}, engine=engine))
    b = asyncio.run(run_scan(servers["clean"].url, lab_scope(), "web", {"offline": True}, engine=engine))
    assert a["id"] != b["id"] and len(store.list_scans(engine)) == 2


def test_retention_purge(servers, engine):
    r = asyncio.run(run_scan(servers["clean"].url, lab_scope(), "web", {"offline": True}, engine=engine))
    with engine.begin() as c:
        c.execute(text("UPDATE scans SET started_at=:t, finished_at=:t WHERE id=:i"), {"t": time.time() - 400 * 86400, "i": r["id"]})
    assert purge_older_than(engine, 365) == 1
    assert store.load_scan(engine, r["id"]) is None
    with engine.connect() as c:
        assert c.execute(text("SELECT COUNT(*) FROM findings")).scalar() == 0


# ---------------- cancel / emergency stop / resume ----------------
def test_emergency_stop_halts_scan(servers, engine):
    trigger_emergency_stop()
    r = asyncio.run(run_scan(servers["vuln"].url, lab_scope(), "web", {"offline": True}, engine=engine))
    assert r["status"] in ("cancelled", "completed_with_errors", "failed")
    assert r["findings"] == [] or len(r["findings"]) < 5


def test_cancel_running_scan(servers, engine):
    async def go():
        t = asyncio.create_task(run_scan(servers["vuln"].url, lab_scope(max_rps=2), "web", {"offline": True}, engine=engine, scan_id="cancelme"))
        for _ in range(100):
            await asyncio.sleep(0.05)
            if cancel_scan("cancelme"):
                break
        return await t
    r = asyncio.run(go())
    assert r["status"] == "cancelled"
    assert any(m["status"] == "cancelled" for m in r["modules"])


def test_resume_skips_completed_modules(servers, engine):
    async def go():
        t = asyncio.create_task(run_scan(servers["vuln"].url, lab_scope(max_rps=3), "web", {"offline": True}, engine=engine, scan_id="resumeme"))
        await asyncio.sleep(1.2)
        cancel_scan("resumeme")
        first = await t
        second = await run_scan(servers["vuln"].url, lab_scope(max_rps=50), "web", {"offline": True}, engine=engine, scan_id="resumeme", resume=True)
        return first, second
    first, second = asyncio.run(go())
    done_first = {m["module"] for m in first["modules"] if m["status"] == "done"}
    assert second["status"] == "completed"
    assert {m["module"] for m in second["modules"] if m["status"] == "done"} >= done_first
    assert quality.WEB_VULN <= {f["rule_id"] for f in second["findings"]}


# ---------------- reporting ----------------
@pytest.fixture(scope="module")
def vuln_scan(servers):
    return asyncio.run(run_scan(servers["wp-vuln"].url, lab_scope(), "wordpress", {"offline": True, "advisory_file": str(FIX / "advisories.json"), "latest_core": "6.5.0"}))


def validate_sarif(doc: dict, scan: dict) -> None:
    assert doc["version"] == "2.1.0" and "$schema" in doc
    run = doc["runs"][0]
    drv = run["tool"]["driver"]
    assert drv["name"] and drv["version"]
    ids = [r["id"] for r in drv["rules"]]
    assert len(ids) == len(set(ids))
    assert len(run["results"]) == len(scan["findings"])
    for res in run["results"]:
        assert res["ruleId"] == ids[res["ruleIndex"]]
        assert res["level"] in ("none", "note", "warning", "error")
        assert res["message"]["text"] and res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_sarif_structure(vuln_scan):
    body, mt = render(vuln_scan, "sarif")
    validate_sarif(json.loads(body), vuln_scan)
    assert "sarif" in mt


def test_json_and_markdown_reports(vuln_scan):
    j = json.loads(render(vuln_scan, "json")[0])
    assert j["schema"] == "apex-report/1" and j["coverage"]["totals"]["registered"] >= j["coverage"]["totals"]["implemented"]
    assert "not mean" in j["notice"]
    md = render(vuln_scan, "md")[0]
    assert "## Coverage" in md and "## Limitations" in md and "[CONFIRMED]" in md
    states = [f["state"] for f in j["findings"]]
    assert states == sorted(states, key=["CONFIRMED", "POTENTIAL", "INFORMATIONAL"].index)


def test_html_report_escapes_evidence():
    scan = {"id": "x", "target": "http://t/<script>alert(1)</script>", "profile": "web", "status": "completed", "tool_version": "0", "coverage": {"domains": {}, "totals": {}},
            "findings": [{"id": "A", "rule_id": "R", "title": "<img src=x onerror=alert(1)>", "asset": "a", "component": "c", "observation": "<b>o</b>", "state": "POTENTIAL", "severity": "low", "confidence": "low",
                          "evidence": [{"kind": "k", "summary": "<script>x</script>", "source": "s", "sha256": "0" * 64}], "remediation": "r", "explanation": "", "cwe": [], "cve": [], "verification_method": ""}]}
    html_doc = render(scan, "html")[0]
    assert "<script>alert" not in html_doc and "<img src=x" not in html_doc and "&lt;script&gt;" in html_doc


def test_empty_report_never_says_secure():
    scan = {"id": "x", "target": "t", "profile": "web", "status": "completed", "tool_version": "0", "findings": [], "coverage": {"domains": {}, "totals": {}}}
    for fmt in ("md", "html"):
        body = render(scan, fmt)[0].lower()
        assert "not a statement that the target is secure" in body
    md = render(scan, "md")[0].lower().replace("not a statement that the target is secure", "").replace("does not mean the target is secure", "")
    assert "is secure" not in md


def test_licensed_advisory_data_not_in_report():
    from apex.intel.providers import Advisory
    a = Advisory(id="WPSCAN-1", source="wpscan", component_type="plugin", component="x", title="SECRET LICENSED TITLE", no_persist=True, cvss=9.9)
    assert "SECRET LICENSED TITLE" not in json.dumps(a.redacted())


# ---------------- API ----------------
@pytest.fixture
def client(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/api.db")
    with TestClient(create_app(eng)) as c:
        yield c


def _body(url, confirmed=True, profile="web"):
    return {"target": url, "profile": profile, "scope": {"allow_cidrs": ["127.0.0.0/8"], "mode": 3, "max_rps": 50, "authorization": {"authorized_by": "pytest", "reference": "lab", "confirmed": confirmed}}}


def wait(c, sid):
    for _ in range(300):
        st = c.get(f"/api/scans/{sid}").json()["status"]
        if st != "running":
            return st
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def test_api_flow(client, servers):
    assert client.get("/api/health").json()["status"] == "ok"
    r = client.post("/api/scans", json=_body(servers["vuln"].url))
    assert r.status_code == 202
    sid = r.json()["id"]
    assert wait(client, sid) == "completed"
    fs = client.get(f"/api/scans/{sid}/findings").json()
    assert fs and all(f["state"] in ("CONFIRMED", "POTENTIAL", "INFORMATIONAL") for f in fs)
    assert all(f["state"] == "CONFIRMED" for f in client.get(f"/api/scans/{sid}/findings?state=CONFIRMED").json())
    assert client.get(f"/api/scans/{sid}/findings?rule_id=WEB-CORS-001").json()[0]["severity"] == "high"
    assert client.get(f"/api/scans/{sid}/graph").json()["nodes"]
    assert client.get(f"/api/scans/{sid}/assets?asset_type=url").status_code == 200
    assert "domains" in client.get(f"/api/scans/{sid}/coverage").json()
    validate_sarif(client.get(f"/api/scans/{sid}/report/sarif").json(), {"findings": fs})
    assert client.get(f"/api/scans/{sid}/report/html").text.startswith("<!doctype html>")
    assert client.get(f"/api/scans/{sid}/report/xml").status_code == 422
    tpl = client.get("/api/reports/templates").json()
    assert "technical" in [t["id"] for t in tpl["templates"]] and "pdf" in tpl["formats"]
    executive = client.get(f"/api/scans/{sid}/report/json?template=executive").json()
    assert executive["template"] == "executive" and executive["quality"]["passed"] is True
    filtered = client.get(f"/api/scans/{sid}/report/json?state=CONFIRMED&severity=high").json()
    assert all(f["state"] == "CONFIRMED" and f["severity"] == "high" for f in filtered["findings"])
    assert client.get(f"/api/scans/{sid}/report/html?include_evidence=false").text.count("Evidence display is disabled") >= 1
    pdf = client.get(f"/api/scans/{sid}/report/pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and pdf.headers["content-type"] == "application/pdf"
    timeline = client.get(f"/api/scans/{sid}/timeline").json()
    assert timeline and any(e["operation"] == "finding_recorded" for e in timeline)
    assert client.get(f"/api/scans/{sid}/timeline?q=finding_recorded").json()
    cmp = client.get(f"/api/scans/{sid}/compare/{sid}").json()
    assert cmp["findings"]["resolved"] == [] and cmp["findings"]["counts"]["unchanged"] == len(fs)
    assert client.get(f"/api/scans/{sid}/report/json?template=finding").status_code == 422
    assert client.get(f"/api/scans/{sid}/report/json?template=nope").status_code == 422
    events = [e["event"] for e in client.get(f"/api/scans/{sid}/audit").json()]
    assert "scan_started" in events and "scan_finished" in events
    reg = client.get("/api/registry?implemented=true").json()
    assert reg["tests"] and all(t["implemented"] for t in reg["tests"])
    assert client.get("/api/scans/nope").status_code == 404
    assert client.get("/").status_code == 200 and "APEX" in client.get("/").text


def test_api_requires_attestation_and_scope(client, servers):
    assert client.post("/api/scans", json=_body(servers["vuln"].url, confirmed=False)).status_code == 403
    b = _body(servers["vuln"].url); b["scope"]["allow_cidrs"] = ["10.0.0.0/8"]
    assert client.post("/api/scans", json=b).status_code == 403
    b = _body(servers["vuln"].url, profile="source")
    assert client.post("/api/scans", json=b).status_code == 422
    b = _body(servers["vuln"].url); b["options"] = {"source_paths": ["/etc"]}
    assert client.post("/api/scans", json=b).status_code == 422
    b = _body(servers["vuln"].url); b["scope"]["max_rps"] = 9999
    assert client.post("/api/scans", json=b).status_code == 422
    assert client.get("/api/scans").json() == []        # nothing was created by refused requests


def test_api_emergency_stop_and_token(client, servers, monkeypatch, tmp_path):
    assert client.post("/api/emergency-stop").status_code == 200
    r = client.post("/api/scans", json=_body(servers["vuln"].url))
    sid = r.json()["id"]
    assert wait(client, sid) in ("cancelled", "completed_with_errors", "failed")
    client.post("/api/emergency-stop/reset")
    monkeypatch.setenv("APEX_API_TOKEN", "s3cr3t")
    from apex.db import make_engine as me
    with TestClient(create_app(me(f"sqlite:///{tmp_path}/tok.db"))) as c2:
        assert c2.get("/api/scans").status_code == 401
        assert c2.get("/api/scans", headers={"Authorization": "Bearer s3cr3t"}).status_code == 200
        assert c2.get("/api/health").status_code == 200


def test_api_projects(client):
    assert client.post("/api/projects", json={"name": "p1"}).status_code == 201
    assert client.post("/api/projects", json={"name": "p1"}).status_code == 409
    assert [p["name"] for p in client.get("/api/projects").json()] == ["p1"]


# ---------------- CLI ----------------
def test_cli_refuses_without_attestation():
    r = CliRunner().invoke(cli_app, ["scan", "http://127.0.0.1:1", "--allow-cidr", "127.0.0.0/8"])
    assert r.exit_code == 2 and "authorized" in r.output


def test_cli_scan_and_report(servers, tmp_path):
    db = f"sqlite:///{tmp_path}/cli.db"
    r = CliRunner().invoke(cli_app, ["scan", servers["clean"].url, "--allow-cidr", "127.0.0.0/8", "--authorized-by", "pytest", "--reference", "lab", "--i-am-authorized",
                                    "--mode", "LAB_ONLY", "--offline", "--db", db, "--out", str(tmp_path), "--fmt", "sarif", "--fmt", "md"])
    assert r.exit_code == 0, r.output
    assert list(tmp_path.glob("apex-*.sarif")) and list(tmp_path.glob("apex-*.md"))
    assert "does not mean secure" in r.output


def test_cli_registry_and_version():
    assert CliRunner().invoke(cli_app, ["version"]).exit_code == 0
    out = CliRunner().invoke(cli_app, ["registry", "--domain", "wordpress", "--implemented-only"]).output
    assert "WP-DET-001" in out


def test_cli_intel_version_match():
    r = CliRunner().invoke(cli_app, ["intel", "version-match", "plugin", "apex-demo-gallery", "1.2.0", str(FIX / "advisories.json")])
    assert "APEXLAB-PLG-0001" in r.output and "confirmed_affected_version" in r.output
    r2 = CliRunner().invoke(cli_app, ["intel", "version-match", "plugin", "apex-demo-gallery", "9.9.9", str(FIX / "advisories.json")])
    assert "not proof of safety" in r2.output or "not_affected" in r2.output


# ---------------- quality + docs consistency ----------------
def test_quality_ground_truth_zero_regressions():
    res = asyncio.run(quality.evaluate())
    bad = {k: v["errors"] for k, v in res["per_rule"].items() if v["errors"]}
    assert not bad, bad


def test_registry_pos_neg_flag_matches_ground_truth():
    from apex.core.registry import REGISTRY
    flagged = {t.id for t in REGISTRY.tests.values() if t.has_positive_negative_tests}
    assert flagged == quality.rules_with_pos_neg() & {t.id for t in REGISTRY.tests.values() if t.implemented}


def test_wp_agent_php_file_is_read_only_by_inspection():
    src = (Path(__file__).resolve().parent.parent / "wp-agent/apex-diagnostic-agent.php").read_text()
    assert "manage_options" in src and "apex-wp-diagnostic/1" in src
    for banned in ("eval(", "system(", "exec(", "shell_exec(", "passthru(", "file_put_contents(", "update_option(", "wp_insert_user(", "unlink("):
        assert banned not in src, banned


def test_analyst_review_is_append_only_and_does_not_change_state(client, servers):
    r = client.post("/api/scans", json=_body(servers["vuln"].url))
    sid = r.json()["id"]
    assert wait(client, sid) == "completed"
    fs = client.get(f"/api/scans/{sid}/findings").json()
    f = next(x for x in fs if x["rule_id"] == "WEB-SQLI-001")
    assert f["state"] == "POTENTIAL"
    rev = client.post(f"/api/scans/{sid}/findings/{f['id']}/review",
                      json={"reviewer": "pytest", "disposition": "rejected",
                            "reason": "Lab fixture reviewed; this is an error differential only."})
    assert rev.status_code == 201, rev.text
    assert rev.json()["scope"] == "instance"
    after = client.get(f"/api/scans/{sid}/findings?rule_id=WEB-SQLI-001").json()[0]
    assert after["state"] == "POTENTIAL" and after["review_disposition"] == "rejected"   # review never rewrites verification
    reviews = client.get(f"/api/scans/{sid}/findings/{f['id']}/reviews").json()
    assert len(reviews) == 1 and reviews[0]["reviewer"] == "pytest"
    events = [e["event"] for e in client.get(f"/api/scans/{sid}/audit").json()]
    assert "finding_reviewed" in events
    bad = client.post(f"/api/scans/{sid}/findings/{f['id']}/review",
                      json={"reviewer": "pytest", "disposition": "rejected",
                            "reason": "attempt global suppression", "scope": "global"})
    assert bad.status_code == 400
    bad2 = client.post(f"/api/scans/{sid}/findings/{f['id']}/review",
                       json={"reviewer": "pytest", "disposition": "not-a-disposition", "reason": "invalid"})
    assert bad2.status_code == 400
    rep = client.get(f"/api/scans/{sid}/report/json").json()
    rf = next(x for x in rep["findings"] if x["id"] == f["id"])
    assert rf["report"]["verification"]["detection_quality"]["status"] in ("limited", "pass", "downgraded")
    assert rf["report"]["verification"]["review_disposition"] == "rejected"


def test_report_profiles_apply_template_sections_and_branding(client, servers):
    r = client.post("/api/scans", json=_body(servers["vuln"].url))
    sid = r.json()["id"]
    assert wait(client, sid) == "completed"

    tpl = client.get("/api/reports/templates").json()
    assert tpl["app_version"] == __import__("apex").__version__ and "csv" in tpl["formats"] and "docx" in tpl["formats"]
    assert len(tpl["templates"]) == 21 and len(tpl["sections"]) >= 20

    payload = {"name": "client-exec", "template": "executive", "format": "pdf",
               "sections": ["summary", "findings", "coverage"],
               "filters": {"state": "CONFIRMED"}, "include_evidence": False,
               "branding": {"organization": "Example Org", "classification": "Confidential",
                            "primary_color": "#123456"}}
    created = client.post("/api/report-profiles", json=payload)
    assert created.status_code == 201, created.text
    pid = created.json()["id"]
    listed = client.get("/api/report-profiles").json()
    assert listed and listed[0]["id"] == pid and listed[0]["sections"] == payload["sections"]
    assert listed[0]["branding"]["organization"] == "Example Org"

    profile_report = client.get(f"/api/scans/{sid}/report/json?profile_id={pid}").json()
    assert profile_report["template"] == "executive"       # profile template is applied
    assert profile_report["branding"]["organization"] == "Example Org"
    assert profile_report["evidence_visibility"]["included"] is False
    assert [s["id"] for s in profile_report["sections"] if s["included"]] == payload["sections"]
    assert all(f["state"] == "CONFIRMED" for f in profile_report["findings"])

    explicit = client.get(f"/api/scans/{sid}/report/json?profile_id={pid}&template=technical").json()
    assert explicit["template"] == "technical"             # explicit caller choice wins

    assert client.post("/api/report-profiles", json=payload).status_code == 409
    assert client.post("/api/report-profiles", json={**payload, "name": "bad-section", "sections": ["nope"]}).status_code == 422
    assert client.post("/api/report-profiles", json={**payload, "name": "bad-colour", "branding": {"primary_color": "red"}}).status_code == 422

    payload["name"] = "client-exec-v2"
    updated = client.put(f"/api/report-profiles/{pid}", json=payload)
    assert updated.status_code == 200 and updated.json()["name"] == "client-exec-v2"
    assert client.delete(f"/api/report-profiles/{pid}").status_code == 204
    assert client.get("/api/report-profiles").json() == []
    assert client.get(f"/api/scans/{sid}/report/json?profile_id={pid}").status_code == 404


def test_module_control_catalog_distinguishes_execution_kinds(client):
    data = client.get("/api/modules").json()
    mods = {m["id"]: m for m in data["modules"]}
    assert {"browser", "artifacts", "web_active", "source", "edge_research"} <= set(mods)
    assert mods["browser"]["kind"] == "optional live web"
    assert any("unavailable" in x.lower() for x in mods["browser"]["limitations"])
    assert mods["artifacts"]["kind"] == "offline configuration review"
    assert any("not a live" in x.lower() for x in mods["artifacts"]["limitations"])
    assert mods["edge_research"]["kind"] == "lab-only active research"
    assert data["profiles"] and all(p["distinct"] for p in data["profiles"])
    assert data["registry_tests_by_domain"]
    assert "Catalogue tests are not functional scanners" in data["note"]
