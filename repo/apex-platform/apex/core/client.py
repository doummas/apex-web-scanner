"""Scoped, rate-limited, audited HTTP client. All active HTTP goes through here."""
from __future__ import annotations
import asyncio, logging, random, socket, time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit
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
    truncated: bool = False          # body was cut at max_body or ended early
    stream_error: str | None = None  # set when the body stream failed mid-read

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

    def _check_destination_ips(self, url: str) -> None:
        """When the scope authorizes IPs, verify the resolved destination IPs.

        A hostname that resolves to an address outside the authorized CIDRs is
        refused before any request is sent.
        """
        if not self.scope.allow_cidrs:
            return
        host = urlsplit(url).hostname
        if not host:
            return
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return
        for info in infos:
            ip = info[4][0]
            if not self.scope.host_in_scope(ip):
                raise OutOfScope(f"resolved address {ip} is not in authorized scope")

    def _guard(self, url: str) -> str:
        if EMERGENCY.is_set():
            raise EmergencyStop("emergency stop is active")
        if self.cancel_event.is_set():
            raise asyncio.CancelledError()
        self.scope.check_url(url)
        self._check_destination_ips(url)
        return self.budget.acquire(url, "http")

    async def _send_and_read(self, method: str, url: str,
                             *, headers: dict | None, content: bytes | str | None
                             ) -> tuple[dict, bytes, bool, str | None]:
        """Send one request with a streaming response, then read at most max_body bytes.

        Returns (response_info, body, truncated, stream_error).
        The response is always closed, so connections are released even when the
        body stream is cut short.
        """
        req = self._client.build_request(method, url, headers=headers, content=content)
        r = await self._client.send(req, stream=True)
        info = {
            "status": r.status_code,
            "headers": {k.lower(): v for k, v in r.headers.items()},
            "set_cookies": r.headers.get_list("set-cookie"),
            "content_type": r.headers.get("content-type", ""),
            "encoding": r.encoding,
        }
        body = bytearray()
        truncated = False
        stream_error: str | None = None
        try:
            async for chunk in r.aiter_bytes():
                if not chunk:
                    continue
                if len(body) + len(chunk) > self.max_body:
                    truncated = True
                    take = self.max_body - len(body)
                    if take > 0:
                        body.extend(chunk[:take])
                    break
                body.extend(chunk)
            if not truncated:
                cl = r.headers.get("content-length")
                if cl is not None:
                    try:
                        if int(cl) > len(body):
                            truncated = True
                    except ValueError:
                        pass
        except asyncio.CancelledError:
            raise
        except Exception as e:  # malformed or failed body stream
            stream_error = f"{type(e).__name__}: {e}"
            truncated = True
        finally:
            try:
                await r.aclose()
            except Exception:
                pass
        return info, bytes(body), truncated, stream_error

    async def _interruptible_sleep(self, seconds: float) -> None:
        """Sleep in short slices so emergency stop and cancellation are honored."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if EMERGENCY.is_set():
                raise EmergencyStop("emergency stop is active")
            if self.cancel_event.is_set():
                raise asyncio.CancelledError()
            await asyncio.sleep(min(0.1, max(0.0, end - time.monotonic())))

    async def request(self, method: str, url: str, *, headers: dict | None = None,
                      content: bytes | str | None = None,
                      follow: bool = False,
                      max_redirects: int = 5) -> Resp:
        # Bounded retries: only safe methods (GET, HEAD, OPTIONS) are retried.
        # State-changing requests are never retried automatically.
        if method.upper() not in Scope.SAFE_METHODS:
            return await self._request_once(method, url, headers=headers, content=content,
                                            follow=follow, max_redirects=max_redirects)
        max_retries = 3
        delay = 0.5
        last: BaseException | None = None
        for attempt in range(max_retries + 1):
            try:
                return await self._request_once(method, url, headers=headers, content=content,
                                                follow=follow, max_redirects=max_redirects)
            except (httpx.TimeoutException, httpx.NetworkError, httpx.ProtocolError) as e:
                last = e
                if attempt >= max_retries:
                    raise
                await self._interruptible_sleep(delay * (0.5 + random.random()))
                delay *= 2.0
        raise last  # pragma: no cover

    async def _request_once(self, method: str, url: str, *, headers: dict | None = None,
                            content: bytes | str | None = None,
                            follow: bool = False,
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
                info, body, truncated, stream_error = await self._send_and_read(
                    method, cur, headers=headers, content=content)
            text = body.decode(info["encoding"] or "utf-8", errors="replace")
            resp = Resp(url=cur, status=info["status"],
                        headers=info["headers"],
                        set_cookies=info["set_cookies"], text=text,
                        content_type=info["content_type"],
                        elapsed=time.monotonic() - t0, history=list(history),
                        truncated=truncated, stream_error=stream_error)
            if follow and resp.status in (301, 302, 303, 307, 308) and "location" in resp.headers:
                history.append(cur)
                nxt = urljoin(cur, resp.headers["location"])
                try:
                    self.scope.check_url(nxt)   # never follow redirects out of scope
                except ScopeViolation:
                    resp.history = history
                    return resp
                cur = nxt
                if resp.status == 303:
                    method = "GET"
                continue
            return resp
        return resp

    async def get(self, url: str, **kw) -> Resp:
        return await self.request("GET", url, **kw)

    async def head(self, url: str, **kw) -> Resp:
        return await self.request("HEAD", url, **kw)
