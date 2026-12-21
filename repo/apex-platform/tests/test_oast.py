import asyncio
import time
import urllib.request

import pytest

from apex.oast import (
    AllocationCapacityError, Interaction, LocalCallbackServer, LocalOASTProvider,
    OASTEventStore, correlate, wait_for_interaction,
)
from apex.oast.models import EventRecord


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_allocations_are_unique_unguessable_and_correlate_to_test_context():
    store = OASTEventStore(ttl=60)
    a = store.allocate("scan-1", test_id="WEB-SSRF-002", endpoint="http://t/fetch",
                       insertion_point="url", technique="ssrf")
    b = store.allocate("scan-1", test_id="WEB-SSRF-002")
    assert a.token != b.token and len(a.token) >= 24
    got = store.get(a.token)
    assert got.test_id == "WEB-SSRF-002" and got.endpoint == "http://t/fetch"
    assert got.insertion_point == "url" and got.technique == "ssrf"


def test_event_is_correlated_only_by_exact_token():
    store = OASTEventStore(ttl=60)
    a = store.allocate("s", test_id="T-1")
    rec = store.record(Interaction(token=a.token, kind="http", remote="127.0.0.1",
                                   method="GET", path=f"/{a.token}", query=""))
    assert rec.attributed is True
    res = correlate(store, a.token)
    assert res.confirmed and res.outcome == "CONFIRMED"
    assert res.test_id == "T-1" and len(res.http_events) == 1 and res.dns_events == []
    # A different token (for example a callback from another scanner component)
    # is never attributed to this allocation.
    other = store.record(Interaction(token="other-token", kind="http", remote="127.0.0.1", path="/other-token"))
    assert other.attributed is False
    assert store.unattributed == 1
    res2 = correlate(store, "other-token")
    assert res2.outcome == "NOT_TESTED" and not res2.confirmed
    res_unknown = correlate(store, "never-allocated")
    assert res_unknown.outcome == "NOT_TESTED" and not res_unknown.confirmed


def test_dns_and_http_interactions_are_distinguished():
    store = OASTEventStore(ttl=60)
    a = store.allocate("s", test_id="T-2")
    store.record(Interaction(token=a.token, kind="dns", method="A", path=f"{a.token}.oast.apex.test"))
    res = correlate(store, a.token)
    assert res.outcome == "CONFIRMED"
    assert len(res.dns_events) == 1 and res.http_events == []
    assert res.interaction_kinds == ["dns"]
    store.record(Interaction(token=a.token, kind="http", method="GET", path=f"/{a.token}"))
    res = correlate(store, a.token)
    assert res.interaction_kinds == ["dns", "http"]
    assert len(res.http_events) == 1


def test_duplicate_callbacks_are_deduplicated():
    store = OASTEventStore(ttl=60)
    a = store.allocate("s")
    for _ in range(3):
        store.record(Interaction(token=a.token, kind="http", remote="127.0.0.1", method="GET", path=f"/{a.token}"))
    events = store.events_for(a.token)
    assert len(events) == 1 and events[0].count == 3
    # Different path/query is a distinct interaction.
    store.record(Interaction(token=a.token, kind="http", remote="127.0.0.1", method="GET", path=f"/{a.token}/x"))
    assert len(store.events_for(a.token)) == 2


def test_absence_of_callback_is_never_negative():
    store = OASTEventStore(ttl=60)
    a = store.allocate("s", test_id="T-3")
    res = correlate(store, a.token)
    assert res.outcome == "INCONCLUSIVE" and not res.confirmed
    assert "absence" in res.reason.lower()


def test_delayed_callback_within_ttl_correlates_after_expiry_does_not():
    clock = FakeClock(1000.0)
    store = OASTEventStore(ttl=30, retention=100, clock=clock)
    a = store.allocate("s")
    clock.t = 1020.0                                  # delayed 20s, still inside TTL
    store.record(Interaction(token=a.token, kind="http", received_at=clock.t, path=f"/{a.token}"))
    assert correlate(store, a.token).confirmed
    b = store.allocate("s")
    clock.t = 2000.0                                  # expired
    store.record(Interaction(token=b.token, kind="http", received_at=clock.t, path=f"/{b.token}"))
    res = correlate(store, b.token)
    assert res.outcome == "INCONCLUSIVE" and not res.confirmed


def test_expiry_and_retention_remove_old_state():
    clock = FakeClock(1000.0)
    store = OASTEventStore(ttl=10, retention=20, clock=clock)
    a = store.allocate("s")
    store.record(Interaction(token=a.token, kind="http", received_at=1005.0, path=f"/{a.token}"))
    clock.t = 1040.0
    removed = store.expire()
    assert removed["allocations_removed"] == 1 and removed["events_removed"] >= 1
    assert store.get(a.token) is None and store.all_events() == []


def test_ttl_must_be_positive_and_capacity_is_bounded():
    with pytest.raises(ValueError):
        OASTEventStore(ttl=0)
    store = OASTEventStore(ttl=60, max_allocations=2)
    store.allocate("s")
    store.allocate("s")
    with pytest.raises(AllocationCapacityError):
        store.allocate("s")


def test_local_http_callback_server_receives_request_and_correlates():
    provider = LocalOASTProvider(ttl=60)
    try:
        alloc = provider.allocate("scan-x", test_id="T-HTTP", endpoint="http://target/fetch",
                                  insertion_point="url", technique="ssrf")
        assert alloc.http_url.startswith("http://127.0.0.1:")
        assert alloc.http_url.endswith("/" + alloc.token)
        with urllib.request.urlopen(alloc.http_url + "?data=1", timeout=3) as r:
            assert r.status == 200
        res = provider.correlate(alloc.token)
        assert res.confirmed and res.outcome == "CONFIRMED"
        assert res.test_id == "T-HTTP" and len(res.http_events) == 1
        assert res.http_events[0]["query"] == "data=1"
        av = provider.availability()
        assert av["deployment"] == "local-only" and av["public_dns_supported"] is False
        assert av["http"] is True
    finally:
        provider.stop()


def test_local_dns_callback_server_receives_query():
    import dns.message
    import dns.query
    import dns.rdatatype
    import dns.rcode
    provider = LocalOASTProvider(ttl=60)
    try:
        if not provider.server.dns_port:
            pytest.skip("dnspython DNS callback is not available")
        alloc = provider.allocate("scan-y", test_id="T-DNS", technique="dns")
        assert alloc.dns_name.endswith(".oast.apex.test")
        q = dns.message.make_query(alloc.dns_name, "A")
        reply = dns.query.udp(q, "127.0.0.1", port=provider.server.dns_port, timeout=3)
        assert reply.rcode() == dns.rcode.NOERROR
        assert any(str(rrset[0]) == "127.0.0.1" for rrset in reply.answer)
        res = provider.correlate(alloc.token)
        assert res.confirmed and res.outcome == "CONFIRMED"
        assert res.interaction_kinds == ["dns"] and len(res.dns_events) == 1
    finally:
        provider.stop()


def test_wait_for_interaction_returns_inconclusive_on_timeout_and_never_negative():
    store = OASTEventStore(ttl=60)
    a = store.allocate("s")

    class P:
        def correlate(self, token):
            return correlate(store, token)

    res = asyncio.run(wait_for_interaction(P(), a.token, timeout=0.1, interval=0.02))
    assert res.outcome == "INCONCLUSIVE" and not res.confirmed


def test_non_loopback_bind_is_refused():
    store = OASTEventStore()
    with pytest.raises(ValueError):
        LocalCallbackServer(store, host="0.0.0.0")
