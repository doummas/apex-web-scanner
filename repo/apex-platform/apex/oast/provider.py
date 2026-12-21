"""OAST provider interface and the self-hosted local provider."""
from __future__ import annotations

from .callback_server import LocalCallbackServer
from .correlation import CorrelationResult, correlate, wait_for_interaction
from .event_store import OASTEventStore
from .models import Allocation


class LocalOASTProvider:
    """OAST provider backed by a loopback HTTP + DNS callback server.

    Explicitly a local provider: ``availability()`` reports ``public_dns_supported:
    False``. Public DNS OAST needs delegated DNS and reachable infrastructure and
    is not claimed by this class.
    """

    name = "local"

    def __init__(self, *, ttl: float = 300.0, retention: float = 600.0,
                 dns_domain: str = "oast.apex.test",
                 max_events: int = 5000, max_allocations: int = 5000) -> None:
        self.store = OASTEventStore(ttl=ttl, retention=retention,
                                    max_events=max_events, max_allocations=max_allocations)
        self.server = LocalCallbackServer(self.store, dns_domain=dns_domain).start()

    def allocate(self, scan_id: str, *, test_id: str = "", endpoint: str = "",
                 insertion_point: str = "", technique: str = "", ttl: float | None = None) -> Allocation:
        alloc = self.store.allocate(scan_id, test_id=test_id, endpoint=endpoint,
                                    insertion_point=insertion_point, technique=technique, ttl=ttl)
        self.store.update_urls(alloc.token,
                               http_url=f"{self.server.base_url}/{alloc.token}",
                               dns_name=f"{alloc.token}.{self.server.dns_domain}")
        return self.store.get(alloc.token) or alloc

    def record_http(self, token: str, **kw) -> None:
        """Record a callback observed by an external component, if ever needed."""
        from .models import Interaction
        self.store.record(Interaction(token=token, kind="http", **kw))

    def correlate(self, token: str) -> CorrelationResult:
        return correlate(self.store, token)

    async def wait(self, token: str, *, timeout: float = 2.0) -> CorrelationResult:
        return await wait_for_interaction(self, token, timeout=timeout)

    def expire(self, now: float | None = None) -> dict[str, int]:
        return self.store.expire(now)

    def availability(self) -> dict:
        return self.server.availability()

    def stop(self) -> None:
        self.server.stop()

    def __enter__(self) -> "LocalOASTProvider":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
