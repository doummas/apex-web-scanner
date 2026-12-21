import asyncio
import httpx
import pytest

from apex.core.scope import Scope, OutOfScope, AuthorizationProfile
from apex.core.client import ScopedClient
from apex.core.network_policy import (
    NetworkPolicy, DestinationRefused, ResolvedDestination, default_resolver,
)


def scope(**kw):
    base = dict(allow_domains=["example.test"], allow_cidrs=["127.0.0.0/8"],
                authorization=AuthorizationProfile(authorized_by="t", confirmed=True))
    base.update(kw)
    return Scope(**base)


def test_ip_literal_in_allowed_cidr_and_excluded_cidr():
    s = scope(allow_cidrs=["127.0.0.0/8"], exclude_cidrs=["127.0.0.2/32"])
    p = NetworkPolicy(s)
    d = p.validate_destination("http://127.0.0.1:8080/a?b=1")
    assert d.ips == ("127.0.0.1",)
    assert d.connect_url == "http://127.0.0.1:8080/a?b=1"
    with pytest.raises(OutOfScope):          # Scope excludes the literal IP first
        p.validate_destination("http://127.0.0.2:8080/")


def test_hostname_is_pinned_to_validated_ip():
    s = scope(allow_domains=["example.test"])
    p = NetworkPolicy(s, resolver=lambda host, port: ["127.0.0.1"])
    d = p.validate_destination("http://example.test:8080/path?q=1")
    assert d.ips == ("127.0.0.1",)
    assert d.pinned_url == "http://127.0.0.1:8080/path?q=1"
    assert d.connect_url == "http://127.0.0.1:8080/path?q=1"
    assert d.sni_hostname == "example.test"
    assert d.host_header() == "example.test:8080"


def test_ipv6_pinning_uses_brackets_and_sni():
    s = scope(allow_domains=["example.test"], allow_cidrs=["::1/128"])
    p = NetworkPolicy(s, resolver=lambda host, port: ["::1"])
    d = p.validate_destination("https://example.test/x")
    assert d.pinned_url == "https://[::1]/x"
    assert d.sni_hostname == "example.test"


def test_mixed_allowed_and_prohibited_answers_are_refused():
    s = scope(allow_cidrs=["127.0.0.0/8"])
    p = NetworkPolicy(s, resolver=lambda host, port: ["127.0.0.1", "10.0.0.5"])
    with pytest.raises(DestinationRefused, match="outside authorized scope"):
        p.validate_destination("http://example.test/")


def test_mixed_ipv4_and_ipv6_answers_are_refused():
    s = scope(allow_cidrs=["127.0.0.0/8"])
    p = NetworkPolicy(s, resolver=lambda host, port: ["127.0.0.1", "::1"])
    with pytest.raises(DestinationRefused):
        p.validate_destination("http://example.test/")


def test_excluded_cidr_applies_to_hostname_without_allow_cidr():
    s = scope(allow_domains=["example.test"], allow_cidrs=[], exclude_cidrs=["10.0.0.0/8"])
    p = NetworkPolicy(s, resolver=lambda host, port: ["10.1.2.3"])
    with pytest.raises(DestinationRefused):
        p.validate_destination("http://example.test/")


def test_dns_failure_fails_closed_when_ip_constraints_exist():
    s = scope(allow_cidrs=["127.0.0.0/8"])
    p = NetworkPolicy(s, resolver=lambda host, port: (_ for _ in ()).throw(OSError("no dns")))
    with pytest.raises(DestinationRefused, match="cannot resolve"):
        p.validate_destination("http://example.test/")


def test_domain_only_scope_does_not_resolve():
    calls = []
    s = scope(allow_domains=["example.test"], allow_cidrs=[])
    p = NetworkPolicy(s, resolver=lambda host, port: calls.append(host) or ["127.0.0.1"])
    d = p.validate_destination("https://example.test/")
    assert calls == []
    assert d.ips == () and d.pinned_url == ""


def test_cname_chain_to_excluded_domain_is_refused():
    s = scope(allow_domains=["example.test"], allow_cidrs=["127.0.0.0/8"],
              exclude_domains=["internal.example.test"])
    p = NetworkPolicy(s, resolver=lambda host, port: ["127.0.0.1"],
                      cname_resolver=lambda host: ["internal.example.test"],
                      check_cname=True)
    with pytest.raises(DestinationRefused, match="CNAME chain"):
        p.validate_destination("http://example.test/")


def test_default_resolver_returns_loopback_for_localhost():
    ips = default_resolver("127.0.0.1", 80)
    assert ips == ["127.0.0.1"]


def test_client_sends_to_pinned_ip_with_original_host_header():
    s = scope(allow_domains=["pinned.test"], allow_cidrs=["127.0.0.0/8"])
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, text="ok")

    policy = NetworkPolicy(s, resolver=lambda host, port: ["127.0.0.1"])
    c = ScopedClient(s, transport=httpx.MockTransport(handler), network_policy=policy)

    async def go():
        r = await c.get("http://pinned.test:8080/hello?x=1")
        await c.aclose()
        return r

    r = asyncio.run(go())
    assert r.status == 200
    assert r.url == "http://pinned.test:8080/hello?x=1"     # evidence keeps the original URL
    assert len(seen) == 1
    assert seen[0].url.host == "127.0.0.1"
    assert seen[0].headers["host"] == "pinned.test:8080"


def test_client_refuses_mixed_dns_answer_before_sending():
    s = scope(allow_domains=["mixed.test"], allow_cidrs=["127.0.0.0/8"])
    calls = []
    policy = NetworkPolicy(s, resolver=lambda host, port: ["127.0.0.1", "192.168.1.10"])
    c = ScopedClient(s, transport=httpx.MockTransport(lambda req: calls.append(req) or httpx.Response(200)),
                     network_policy=policy)
    with pytest.raises(OutOfScope):
        asyncio.run(c.get("http://mixed.test/"))
    assert calls == []
