import asyncio, socket, pytest
from apex import scanner
from apex.db import make_engine
from apex.lab.services import FakeService
from apex.recon import services as svc
from conftest import lab_scope

IDS = {"a": {"headers": {"Authorization": "Bearer tok-a"}}, "b": {"headers": {"Authorization": "Bearer tok-b"}},
       "admin": {"headers": {"Authorization": "Bearer tok-admin"}, "privileged": True}}


def closed_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@pytest.fixture(scope="module")
def fakes():
    f = {k: FakeService(k).start() for k in ("redis-open", "redis-auth", "mongo-open", "mongo-auth", "es-open", "es-auth", "udp", "grpc-on", "grpc-off")}
    yield f
    for v in f.values():
        v.stop()


def opts(fakes, vuln: bool) -> dict:
    sfx = "open" if vuln else "auth"
    return {"identities": IDS,
            "bola_objects": [{"url": "/api/v1/orders/100", "owner": "a", "control": "/api/v1/orders/999"}],
            "privileged_endpoints": ["/api/v1/admin/stats"], "data_urls": ["/api/v1/me"],
            "grpc_targets": [f"127.0.0.1:{fakes['grpc-on' if vuln else 'grpc-off'].port}"],
            "service_ports": {"redis": fakes["redis-" + sfx].port, "mongo": fakes["mongo-" + sfx].port, "elasticsearch": fakes["es-" + sfx].port},
            "udp_ports": {"dns": fakes["udp"].port, "ntp": fakes["udp"].port} if vuln else {"dns": closed_port()},
            "expected_blocked": ([{"host": "127.0.0.1", "port": fakes["redis-open"].port}] if vuln else []) + [{"host": "127.0.0.1", "port": closed_port()}, {"host": "10.9.9.9", "port": 22}]}


def go(srv, o):
    return asyncio.run(scanner.run_scan(srv.url, lab_scope(), "active", o, engine=make_engine("sqlite://")))


@pytest.fixture(scope="module")
def vuln(servers, fakes):
    return go(servers["vuln"], opts(fakes, True))


@pytest.fixture(scope="module")
def clean(servers, fakes):
    return go(servers["clean"], opts(fakes, False))


def runs(r):
    return {t["test_id"]: t for t in r["test_runs"]}


AUTHZ = ["API-BOLA-001", "API-BFLA-001", "API-DATA-001", "API-MASS-001", "API-OIDC-001", "API-SAML-001", "API-GRPC-001", "API-WS-001"]
SVC = ["DB-REDIS-001", "DB-MONGO-001", "DB-ES-001", "NET-UDP-001", "NET-SEG-001"]


@pytest.mark.parametrize("rid", AUTHZ + SVC)
def test_vuln_triggers(vuln, rid):
    assert rid in {f["rule_id"] for f in vuln["findings"]}, runs(vuln).get(rid)


@pytest.mark.parametrize("rid", [r for r in AUTHZ + SVC if r not in ("API-DATA-001", "API-MASS-001")])
def test_clean_quiet(clean, rid):
    assert not [f["title"] for f in clean["findings"] if f["rule_id"] == rid]
    assert runs(clean)[rid]["status"] in ("executed", "not_applicable"), runs(clean)[rid]


def test_data_and_mass_are_potential(vuln):
    for rid in ("API-DATA-001", "API-MASS-001"):
        assert all(f["state"] == "POTENTIAL" for f in vuln["findings"] if f["rule_id"] == rid)


def test_no_identity_values_stored(vuln):
    import json
    blob = json.dumps(vuln["findings"]) + json.dumps(vuln.get("options", ""))
    assert "tok-a" not in blob and "tok-admin" not in blob and "synthetic-not-a-real-hash" not in blob


def test_bola_without_identities_skipped(servers):
    r = go(servers["vuln"], {})
    assert runs(r)["API-BOLA-001"]["status"] == "skipped"
    assert runs(r)["NET-SEG-001"]["status"] == "skipped"


def test_segmentation_out_of_scope_pair_not_tested(clean):
    assert "10.9.9.9" not in " ".join(f["title"] for f in clean["findings"])
    assert "not tested" in runs(clean)["NET-SEG-001"]["detail"]


def test_redis_sends_ping_only(fakes, vuln):
    sent = b"".join(fakes["redis-open"].received)
    assert sent.startswith(b"PING") and b"INFO" not in sent and b"CONFIG" not in sent


def test_es_only_root_and_health(fakes, vuln):
    assert set(x.decode() for x in fakes["es-open"].received) <= {"/", "/_cluster/health"}


def test_mongo_response_values_not_stored(vuln):
    assert "secretdb" not in str(vuln["findings"])


def test_out_of_scope_service_host_blocked(servers):
    s = lab_scope(allow_cidrs=["127.0.0.0/8"], allow_ports=[int(servers["vuln"].url.rsplit(":", 1)[1])])
    r = asyncio.run(scanner.run_scan(servers["vuln"].url, s, "active", {"service_ports": {"redis": 6379}}, engine=make_engine("sqlite://")))
    assert runs(r)["DB-REDIS-001"]["status"] == "blocked"
    assert runs(r)["DB-ES-001"]["status"] == "blocked"
    assert not [f for f in r["findings"] if f["rule_id"] == "DB-REDIS-001"]


def test_bson_roundtrip():
    d = svc._bson([("hello", 1), ("$db", "admin")])
    assert svc._bson_scalars(d) == {"hello": 1, "$db": "admin"}
