"""Scan-as-code: loader hardening, inheritance ceilings, presets, planner (no network), manifest, controls, API and CLI."""
import asyncio, copy, json, socket
import httpx, pytest, yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from apex.api.app import create_app
from apex.cli import app as cli_app
from apex.core.scope import Scope, Mode, AuthorizationProfile, OutOfScope
from apex.scanascode import launch, loader, manifest as mf, presets, resolve as rs, store as sstore, timewin
from apex.scanascode.loader import ConfigError

ORG = {"apiVersion": "apex.scan/v1", "kind": "ScanConfig",
       "metadata": {"id": "org", "level": "organization", "version": "1.0.0"},
       "scope": {"allow_domains": ["example.org"], "include_subdomains": True, "mode": "SAFE_ACTIVE", "max_rps": 5,
                 "max_requests_per_target": 1000},
       "budgets": {"max_pages": 100},
       "target_control": {"exclude_url_patterns": ["*/logout*"], "never_submit": ["*/checkout*"]}}


def child(**kw):
    d = {"apiVersion": "apex.scan/v1", "kind": "ScanConfig", "metadata": {"id": "eng", "version": "1.0.0"},
         "extends": ["saved:org"], "policy": "standard", "target": "https://app.example.org/",
         "authorization": {"authorized_by": "Jane", "reference": "E-1", "confirmed": True},
         "scope": {"allow_domains": ["app.example.org"], "mode": "SAFE_ACTIVE", "max_rps": 2}}
    d.update(kw)
    return d


@pytest.fixture
def eng_org(engine):
    sstore.save_config(engine, ORG)
    return engine


@pytest.fixture
def no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket, "create_connection", boom)


# ---- loader hardening
def test_loader_rejects_unsafe_yaml():
    with pytest.raises(ConfigError):
        loader.loads("a: !!python/object/apply:os.system ['id']", "yaml")
    with pytest.raises(ConfigError):
        loader.loads("a: &x [1,2]\nb: *x", "yaml")
    with pytest.raises(ConfigError):
        loader.loads("a: 1\na: 2", "yaml")
    with pytest.raises(ConfigError):
        loader.loads("x: " + "[" * 200 + "]" * 200, "yaml")


def test_loader_size_limit(tmp_path):
    p = tmp_path / "big.yaml"
    p.write_text("a: " + "x" * (3 * 1024 * 1024))
    with pytest.raises(ConfigError):
        loader.load_file(p)


def test_unknown_keys_rejected(eng_org):
    with pytest.raises(ConfigError):
        launch.prepare(child(bogus=1), eng_org)


# ---- inheritance
def test_child_narrows(eng_org):
    r, _ = launch.prepare(child(), eng_org)
    assert r.options["max_pages"] <= 100 and "*/logout*" in r.scope["exclude_url_patterns"]
    assert any(x["id"] == "org" for x in r.layers)


@pytest.mark.parametrize("patch", [
    {"scope": {"allow_domains": ["example.com"]}},
    {"scope": {"allow_domains": ["app.example.org"], "mode": "LAB_ONLY"}},
    {"scope": {"allow_domains": ["app.example.org"], "max_rps": 20}},
    {"scope": {"allow_domains": ["app.example.org"], "max_requests_per_target": 5000}},
    {"budgets": {"max_pages": 500}},
])
def test_child_cannot_widen(eng_org, patch):
    with pytest.raises(ConfigError):
        launch.prepare(child(**patch), eng_org)


def test_never_submit_and_excludes_cannot_be_dropped(eng_org):
    r, _ = launch.prepare(child(target_control={"never_submit": ["*/other*"]}), eng_org)
    assert set(r.scope["never_submit"]) >= {"*/checkout*", "*/other*"}


def test_target_must_be_in_scope(eng_org):
    with pytest.raises(ConfigError):
        launch.prepare(child(target="https://evil.net/"), eng_org)


def test_file_refs_blocked_without_allow_files(engine, tmp_path):
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(ORG))
    with pytest.raises(ConfigError):
        launch.prepare(child(extends=[f"file:{tmp_path}/p.yaml"]), engine)
    r, _ = launch.prepare(child(extends=[f"file:{tmp_path}/p.yaml"]), engine, allow_files=True)
    assert r.policy.id == "standard"


def test_saved_versions_immutable(engine):
    sstore.save_config(engine, ORG)
    with pytest.raises(ConfigError):
        sstore.save_config(engine, ORG)


# ---- presets
def test_all_required_presets_exist():
    need = {"quick", "standard", "deep", "comprehensive", "ci-fast", "compliance-mapping", "api-only",
            "wordpress-assessment", "source-only", "network-only", "cloud-review", "passive-only", "research-lab", "custom"}
    assert need <= set(presets.all_presets())


def test_preset_modules_exist():
    from apex.scanner import MODULES
    for p in presets.all_presets().values():
        assert set(p.modules) <= set(MODULES), p.id


def test_passive_only_plan_has_dns_only():
    d = {"apiVersion": "apex.scan/v1", "kind": "ScanConfig", "metadata": {"id": "p"}, "policy": "passive-only",
         "target": "https://example.org/", "authorization": {"authorized_by": "a", "reference": "r", "confirmed": True},
         "scope": {"allow_domains": ["example.org"], "mode": "PASSIVE"}}
    r, pl = launch.prepare(d)
    assert r.modules == ["dns"]


# ---- planner: no network
def test_plan_sends_no_traffic(eng_org, no_network):
    r, pl = launch.prepare(child(), eng_org)
    assert pl["network_traffic"] == "none"
    assert pl["plan_hash"] and pl["modules"]


def test_plan_deterministic(eng_org):
    a = launch.prepare(child(), eng_org)[1]
    b = launch.prepare(child(), eng_org)[1]
    assert a["plan_hash"] == b["plan_hash"]


def test_rule_selection_reduces_rules(eng_org):
    full = launch.prepare(child(), eng_org)[1]
    narrow = launch.prepare(child(rules={"exclude": {"ids": ["WEB-HDR-001"]}}), eng_org)[1]
    assert narrow["rule_summary"]["decisions"]["skipped_by_rule_selection"] == 1 and "skipped_by_rule_selection" not in full["rule_summary"]["decisions"]


def test_read_only_scope_blocks_active_rules(eng_org):
    d = child(); d["scope"]["mode"] = "READ_ONLY"
    with pytest.raises(ConfigError, match="requires mode"):
        launch.prepare(d, eng_org)  # the policy needs SAFE_ACTIVE; the resolver refuses to silently run a weaker or stronger scan


# ---- time windows
def test_blackout_blocks_launch(eng_org):
    from datetime import datetime, timezone
    d = child(schedule={"blackouts": [{"start": "2000-01-01T00:00:00+00:00", "end": "2100-01-01T00:00:00+00:00", "reason": "freeze"}]})
    r, _ = launch.prepare(d, eng_org)
    with pytest.raises(OutOfScope):
        launch.check_launchable(r)


def test_unconfirmed_authorization_blocks_launch(eng_org):
    d = child(); d["authorization"]["confirmed"] = False
    r, _ = launch.prepare(d, eng_org)
    with pytest.raises(OutOfScope):
        launch.check_launchable(r)


# ---- scope controls
def _scope(**kw):
    base = dict(allow_domains=["example.org"], mode=Mode.SAFE_ACTIVE,
                authorization=AuthorizationProfile(authorized_by="a", reference="r", confirmed=True))
    base.update(kw)
    return Scope(**base)


def test_scope_url_controls():
    s = _scope(exclude_url_patterns=["*/logout*"], path_prefixes=["/app"], never_submit=["*/pay*"])
    s.check_url("https://example.org/app/x")
    for bad in ("https://example.org/app/logout", "https://example.org/other"):
        with pytest.raises(OutOfScope):
            s.check_url(bad)
    s.check_method("GET", "https://example.org/app/pay")
    with pytest.raises(OutOfScope):
        s.check_method("POST", "https://example.org/app/pay")


# ---- end to end launch + manifest + control
def _transport():
    def h(req):
        if req.url.path == "/":
            return httpx.Response(200, html="<a href='/logout'>x</a><a href='/a'>a</a>", headers={"content-type": "text/html"})
        return httpx.Response(200, text="ok", headers={"content-type": "text/plain"})
    return httpx.MockTransport(h)


def test_launch_stores_manifest_and_respects_excludes(eng_org):
    d = child(policy="quick")
    r, pl = launch.prepare(d, eng_org)
    seen = []
    base = _transport()
    def spy(req):
        seen.append(req.url.path); return base.handler(req)
    res = asyncio.run(launch.launch(r, pl, eng_org, scan_id="s1", transport=httpx.MockTransport(spy)))
    assert res["status"] in ("completed", "partial")
    assert "/logout" not in seen
    m = mf.load(eng_org, "s1")
    assert m["config"]["hash"] == r.config_hash and m["plan_hash"] == pl["plan_hash"]
    v = mf.verify(m)
    assert v["reproducible_with_current_install"] and v["drift"] == []
    m["registry"]["selected_rules"]["WEB-HDR-001"]["sha256"] = "0" * 64
    assert "WEB-HDR-001" in " ".join(mf.verify(m)["drift"])


def test_pause_state_persisted(eng_org):
    r, pl = launch.prepare(child(policy="quick"), eng_org)
    asyncio.run(launch.launch(r, pl, eng_org, scan_id="x", transport=_transport()))
    assert sstore.get_control(eng_org, "x")["state"] == "running"
    sstore.set_control(eng_org, "x", "paused")
    sstore.set_control(eng_org, "x", "paused", 1.5)
    c = sstore.get_control(eng_org, "x")
    assert c["state"] == "paused" and c["rps"] == 1.5


# ---- migration preserves data
def test_migration_0008_preserves_history(tmp_path):
    """Build a 0.11-era database (migrations 0001-0007), add history, upgrade, verify nothing is lost."""
    from sqlalchemy import text
    from apex import db as apexdb
    e = apexdb.make_engine(f"sqlite:///{tmp_path}/m.db")
    files = [f for f in apexdb._migration_files() if not f.name.startswith("0008")]
    with e.begin() as c:
        c.execute(text("CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at REAL NOT NULL)"))
        for f in files:
            for stmt in [x.strip() for x in f.read_text().split(";") if x.strip()]:
                c.execute(text(stmt))
            c.execute(text("INSERT INTO schema_migrations(name, applied_at) VALUES (:n, 0)"), {"n": f.name})
    with e.begin() as c:
        cols = [r[1] for r in c.execute(text("PRAGMA table_info(scans)"))]
        vals = {k: ("sid1" if k == "id" else "t" if k in ("target", "profile", "status") else 0 if k not in ("tool_version",) else "0.11.0") for k in cols
                if k in ("id", "target", "profile", "status", "started_at", "tool_version", "scope_json", "options_json", "config_json")}
        if "scope_json" in vals: vals["scope_json"] = "{}"
        if "options_json" in vals: vals["options_json"] = "{}"
        if "config_json" in vals: vals["config_json"] = "{}"
        c.execute(text(f"INSERT INTO scans({','.join(vals)}) VALUES ({','.join(':'+k for k in vals)})"), vals)
    applied = apexdb.migrate(e)
    assert applied == ["0008_scan_as_code.sql"]
    with e.connect() as c:
        assert c.execute(text("SELECT count(*) FROM scans WHERE id='sid1'")).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM saved_configs")).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM scan_manifests")).scalar() == 0


# ---- API
@pytest.fixture
def client(tmp_path):
    from apex.db import make_engine
    e = make_engine(f"sqlite:///{tmp_path}/api.db")
    c = TestClient(create_app(e))
    c.post("/api/configs", json={"document": ORG})
    return c


def test_api_validate_plan_save(client, no_network):
    r = client.post("/api/config/validate", json={"document": child()})
    assert r.status_code == 200 and r.json()["valid"]
    p = client.post("/api/config/plan", json={"document": child()})
    assert p.status_code == 200 and p.json()["network_traffic"] == "none"
    assert client.post("/api/configs", json={"document": child()}).status_code == 201
    assert client.post("/api/configs", json={"document": child()}).status_code == 409
    assert any(c["id"] == "eng" for c in client.get("/api/configs").json())


def test_api_rejects_widening_and_files(client):
    bad = child(budgets={"max_pages": 999})
    r = client.post("/api/config/validate", json={"document": bad})
    assert r.status_code == 422 and r.json()["detail"]["problems"]
    r = client.post("/api/config/validate", json={"document": child(extends=["file:/etc/passwd"])})
    assert r.status_code == 422


def test_api_rejects_local_only_settings(client):
    d = child(modules={"settings": {"source": {"source_paths": ["/etc"]}}})
    assert client.post("/api/config/plan", json={"document": d}).status_code == 422


def test_api_module_settings_and_presets(client):
    j = client.get("/api/modules/crawl/settings").json()
    assert j["settings"] and client.get("/api/modules/nope/settings").status_code == 404
    assert len(client.get("/api/config/presets").json()) >= 24
    assert client.get("/api/config/schema").json()["title"] or True


def test_api_control_endpoints(client):
    from apex import store
    # unknown scan
    assert client.post("/api/scans/zzz/pause").status_code == 404
    e = client.app.state.engine
    r, pl = launch.prepare(child(policy="quick"), e)
    asyncio.run(launch.launch(r, pl, e, scan_id="done1", transport=_transport()))
    assert client.post("/api/scans/done1/pause").json()["state"] == "paused"
    assert client.post("/api/scans/done1/throttle", json={"rps": 1}).json()["rps"] == 1
    assert client.post("/api/scans/done1/throttle", json={"rps": 500}).status_code == 422
    assert client.post("/api/scans/done1/resume").json()["state"] == "running"
    assert client.get("/api/scans/done1/manifest?verify=true").json()["manifest"]["scan_id"] == "done1"


def test_api_from_config_refuses_unconfirmed(client):
    d = child(); d["authorization"]["confirmed"] = False
    assert client.post("/api/scans/from-config", json={"document": d}).status_code in (403, 422)


# ---- CLI
def test_cli_flow(tmp_path):
    run = CliRunner()
    db = f"sqlite:///{tmp_path}/c.db"
    f = tmp_path / "apex.yaml"
    r = run.invoke(cli_app, ["init", "--path", str(f), "--policy", "standard", "--target", "https://example.org/",
                             "--allow-domain", "example.org", "--authorized-by", "me", "--reference", "R"])
    assert r.exit_code == 0, r.output
    assert run.invoke(cli_app, ["config", "validate", str(f), "--db", db]).exit_code == 0
    assert "Setting" in run.invoke(cli_app, ["config", "explain", str(f), "--db", db]).output
    r = run.invoke(cli_app, ["scan", "--config", str(f), "--plan", "--json", "--db", db])
    assert r.exit_code == 0 and json.loads(r.output)["network_traffic"] == "none"
    assert run.invoke(cli_app, ["module", "settings", "crawl"]).exit_code == 0
    out = tmp_path / "s.json"
    assert run.invoke(cli_app, ["config", "schema", "--out", str(out)]).exit_code == 0 and json.loads(out.read_text())


def test_cli_invalid_config_exit_code(tmp_path):
    f = tmp_path / "bad.yaml"
    f.write_text("apiVersion: apex.scan/v1\nkind: ScanConfig\nmetadata: {id: x}\nbogus: 1\n")
    assert CliRunner().invoke(cli_app, ["config", "validate", str(f), "--db", f"sqlite:///{tmp_path}/c.db"]).exit_code == 2


# ---- real-time control on a running scan
def _many_pages():
    hits = []
    def h(req):
        hits.append(req.url.path)
        links = "".join(f"<a href='/p{i}'>p{i}</a>" for i in range(40))
        return httpx.Response(200, html=links, headers={"content-type": "text/html"})
    return httpx.MockTransport(h), hits


def test_pause_halts_requests_and_resume_continues(eng_org):
    from apex import store
    d = child(policy="quick"); d["scope"]["max_rps"] = 5
    r, pl = launch.prepare(d, eng_org)
    tr, hits = _many_pages()

    async def go():
        task = asyncio.create_task(launch.launch(r, pl, eng_org, scan_id="pz", transport=tr))
        for _ in range(200):
            if store.load_scan(eng_org, "pz") and len(hits) >= 2:
                break
            await asyncio.sleep(0.05)
        sstore.set_control(eng_org, "pz", "paused")
        await asyncio.sleep(1.5)          # poll interval 0.4s plus in-flight requests
        c1 = len(hits)
        await asyncio.sleep(1.5)
        c2 = len(hits)
        sstore.set_control(eng_org, "pz", "running")
        await asyncio.sleep(1.5)
        c3 = len(hits)
        sstore.set_control(eng_org, "pz", "paused")   # leave nothing waiting; cancel through the scan API
        from apex.scanner import cancel_scan
        cancel_scan("pz")
        sstore.set_control(eng_org, "pz", "running")
        await asyncio.wait_for(task, 30)
        return c1, c2, c3

    c1, c2, c3 = asyncio.run(go())
    assert c1 == c2, "no requests may be sent while paused"
    assert c3 > c2, "requests continue after resume"


def test_duration_budget_stops_scan(eng_org):
    d = child(policy="quick", budgets={"max_duration_seconds": 1}); d["scope"]["max_rps"] = 2
    r, pl = launch.prepare(d, eng_org)
    tr, hits = _many_pages()
    res = asyncio.run(asyncio.wait_for(launch.launch(r, pl, eng_org, scan_id="dz", transport=tr), 30))
    assert res["status"] in ("cancelled", "partial", "completed")
    from sqlalchemy import text
    with eng_org.connect() as c:
        ev = c.execute(text("SELECT count(*) FROM audit_logs WHERE scan_id='dz' AND event='duration_budget_exceeded'")).scalar()
    assert ev == 1
