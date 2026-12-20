"""Scoped, rate-limited, audited HTTP client. All active HTTP goes through here."""
from __future__ import annotations
import asyncio, logging, time
from dataclasses import dataclass, field
from urllib.parse import urljoin
import httpx
from .scope import Scope, OutOfScope, EmergencyStop, EMERGENCY, ScopeViolation
from .budget import ResourceBudget

log = logging.getLogger("apex.client")


@dataclass
class Resp:
    url: str
    status: int
    headers: dict[str, str]
    set_cookies: list[str]
    text: str
    content_type: str
    elapsed: float
    history: list[str] = field(default_factory=list)

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


class ScopedClient:
    def __init__(self, scope: Scope, user_agent: str = "APEX", timeout: float = 10.0,
                 audit=None, transport: httpx.AsyncBaseTransport | None = None,
                 verify: bool = True, max_body: int = 512_000,
                 budget: ResourceBudget | None = None) -> None:
        self.scope = scope
        self.audit = audit  # callable(event:str, detail:dict)
        self.max_body = max_body
        self._client = httpx.AsyncClient(
            headers={"User-Agent": user_agent}, timeout=timeout, follow_redirects=False,
            transport=transport, verify=verify)
        self._sem = asyncio.Semaphore(scope.max_concurrency)
        self._interval = 1.0 / scope.max_rps
        self._last = 0.0
        self._lock = asyncio.Lock()
        self.budget = budget or ResourceBudget(scope.max_requests_per_target)
        self.counts: dict[str, int] = self.budget.counts
        self.cancel_event = asyncio.Event()
        self.paused = False          # operator pause: requests wait, nothing is dropped
        self.max_rps = scope.max_rps

    def set_rate(self, rps: float) -> float:
        """Throttle at runtime. Can only move within (0, scope.max_rps]; the scope ceiling is never exceeded."""
        if not 0 < rps <= self.max_rps:
            raise ValueError(f"rate must be in (0, {self.max_rps}] (the scope ceiling)")
        self._interval = 1.0 / rps
        return rps

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _throttle(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait = self._last + self._interval - now
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()

    def _guard(self, url: str) -> str:
        if EMERGENCY.is_set():
            raise EmergencyStop("emergency stop is active")
        if self.cancel_event.is_set():
            raise asyncio.CancelledError()
        self.scope.check_url(url)
        return self.budget.acquire(url, "http")

    async def request(self, method: str, url: str, *, headers: dict | None = None,
                      content: bytes | str | None = None, follow: bool = False,
                      max_redirects: int = 5) -> Resp:
        history: list[str] = []
        cur = url
        for _ in range(max_redirects + 1):
            while self.paused:
                if EMERGENCY.is_set() or self.cancel_event.is_set():
                    break
                await asyncio.sleep(0.1)
            self.scope.check_method(method, cur)
            self._guard(cur)
            async with self._sem:
                await self._throttle()
                t0 = time.monotonic()
                if self.audit:
                    self.audit("http_request", {"method": method, "url": cur})
                r = await self._client.request(method, cur, headers=headers, content=content)
            body = r.content[: self.max_body]
            text = body.decode(r.encoding or "utf-8", errors="replace")
            resp = Resp(url=cur, status=r.status_code,
                        headers={k.lower(): v for k, v in r.headers.items()},
                        set_cookies=r.headers.get_list("set-cookie"), text=text,
                        content_type=r.headers.get("content-type", ""),
                        elapsed=time.monotonic() - t0, history=list(history))
            if follow and r.status_code in (301, 302, 303, 307, 308) and "location" in r.headers:
                history.append(cur)
                nxt = urljoin(cur, r.headers["location"])
                try:
                    self.scope.check_url(nxt)   # never follow redirects out of scope
                except ScopeViolation:
                    resp.history = history
                    return resp
                cur = nxt
                if r.status_code == 303:
                    method = "GET"
                continue
            return resp
        return resp

    async def get(self, url: str, **kw) -> Resp:
        return await self.request("GET", url, **kw)

    async def head(self, url: str, **kw) -> Resp:
        return await self.request("HEAD", url, **kw)
