"""Scoped, rate-limited, audited HTTP client. All active HTTP goes through here."""
from __future__ import annotations
import asyncio, email.utils, logging, random, time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit
import httpx
from .scope import Scope, OutOfScope, EmergencyStop, EMERGENCY, ScopeViolation
from .budget import ResourceBudget
from .network_policy import NetworkPolicy, ResolvedDestination

log = logging.getLogger("apex.client")

THROTTLE_STATUSES = (429, 503)


class TargetThrottled(Exception):
    """The target repeatedly signalled overload (429/503); further requests pause."""

    def __init__(self, host: str, streak: int) -> None:
        super().__init__(f"target {host} throttled {streak} times in a row; circuit open")
        self.host = host
        self.streak = streak


def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    """Parse Retry-After as delay-seconds or an HTTP-date into a bounded delay."""
    if not value:
        return None
    v = value.strip()
    try:
        return max(0.0, float(v))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(v)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    return max(0.0, dt.timestamp() - (time.time() if now is None else now))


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
    throttled: bool = False          # 429 or 503: overload/throttling signal
    retry_after: float | None = None  # parsed Retry-After delay in seconds

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


class ScopedClient:
    def __init__(self, scope: Scope, user_agent: str = "APEX", timeout: float = 10.0,
                 audit=None, transport: httpx.AsyncBaseTransport | None = None,
                 verify: bool = True, max_body: int = 512_000,
                 budget: ResourceBudget | None = None,
                 network_policy: NetworkPolicy | None = None) -> None:
        self.scope = scope
        self.audit = audit  # callable(event:str, detail:dict)
        self.max_body = max_body
        self.policy = network_policy or NetworkPolicy(scope)
        # Circuit breaker for repeated overload signals (429/503).
        self.throttle_threshold = 4
        self.max_throttle_wait = 30.0
        self._throttle_streak: dict[str, int] = {}
        # Optional observer (ScanContext.note_throttle wires this). It records
        # that the target signalled overload, so a probe that completed with
        # zero findings is reported as inconclusive instead of clean.
        self.on_throttle: Callable[[str], None] | None = None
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

    def add_cookies(self, cookies: dict[str, str]) -> None:
        """Add cookies to this client's own jar (never shared with another client)."""
        for name, value in (cookies or {}).items():
            self._client.cookies.set(name, value)

    async def _throttle(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait = self._last + self._interval - now
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()

    def _note_throttle(self, detail: str) -> None:
        if self.on_throttle is None:
            return
        try:
            self.on_throttle(detail)
        except Exception:  # an observer must never break a request
            log.exception("throttle observer failed")

    def _guard(self, url: str) -> ResolvedDestination:
        if EMERGENCY.is_set():
            raise EmergencyStop("emergency stop is active")
        if self.cancel_event.is_set():
            raise asyncio.CancelledError()
        dest = self.policy.validate_destination(url)
        host = dest.host
        if self._throttle_streak.get(host, 0) >= self.throttle_threshold:
            self._note_throttle(f"{host}: circuit open after {self._throttle_streak[host]} throttle responses")
            raise TargetThrottled(host, self._throttle_streak[host])
        self.budget.acquire(url, "http")
        return dest

    async def _send_and_read(self, method: str, url: str,
                             *, headers: dict | None, content: bytes | str | None,
                             dest: ResolvedDestination | None = None
                             ) -> tuple[dict, bytes, bool, str | None]:
        """Send one request with a streaming response, then read at most max_body bytes.

        When ``dest`` carries a pinned address, the request connects to that
        validated IP and keeps the original Host header and TLS SNI hostname.
        Returns (response_info, body, truncated, stream_error).
        The response is always closed, so connections are released even when the
        body stream is cut short.
        """
        send_url = dest.connect_url if dest is not None else url
        send_headers = dict(headers or {})
        extensions = None
        if dest is not None and dest.pinned_url:
            # Preserve the original authority exactly as the caller supplied it.
            sp = urlsplit(url)
            if not any(k.lower() == "host" for k in send_headers):
                send_headers["Host"] = sp.netloc.rsplit("@", 1)[-1]
            if sp.scheme == "https" and dest.sni_hostname:
                extensions = {"sni_hostname": dest.sni_hostname.encode("ascii")}
        req = self._client.build_request(method, send_url, headers=send_headers or None,
                                         content=content, extensions=extensions)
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
                resp = await self._request_once(method, url, headers=headers, content=content,
                                                follow=follow, max_redirects=max_redirects)
            except (httpx.TimeoutException, httpx.NetworkError, httpx.ProtocolError) as e:
                last = e
                if attempt >= max_retries:
                    raise
                await self._interruptible_sleep(delay * (0.5 + random.random()))
                delay *= 2.0
                continue
            # Overload signals (429/503) are retried for safe methods only,
            # with a bounded wait honouring Retry-After. Each retry acquires
            # budget again inside _request_once.
            if resp.throttled and attempt < max_retries:
                wait = resp.retry_after if resp.retry_after is not None else min(0.5 * (2 ** attempt), 4.0)
                await self._interruptible_sleep(max(0.0, min(wait, self.max_throttle_wait)))
                continue
            return resp
        raise last  # pragma: no cover

    async def _request_once(self, method: str, url: str, *, headers: dict | None = None,
                            content: bytes | str | None = None,
                            follow: bool = False,
                            max_redirects: int = 5) -> Resp:
        history: list[str] = []
        cur = url
        body = content
        for _ in range(max_redirects + 1):
            while self.paused:
                if EMERGENCY.is_set() or self.cancel_event.is_set():
                    break
                await asyncio.sleep(0.1)
            self.scope.check_method(method, cur)
            dest = self._guard(cur)
            async with self._sem:
                await self._throttle()
                t0 = time.monotonic()
                if self.audit:
                    self.audit("http_request", {"method": method, "url": cur})
                info, body_bytes, truncated, stream_error = await self._send_and_read(
                    method, cur, headers=headers, content=body, dest=dest)
            text = body_bytes.decode(info["encoding"] or "utf-8", errors="replace")
            status_code = info["status"]
            throttled = status_code in THROTTLE_STATUSES
            if throttled:
                self._throttle_streak[dest.host] = self._throttle_streak.get(dest.host, 0) + 1
                self._note_throttle(f"{dest.host}: HTTP {status_code} on {method} {cur}")
            elif status_code < 500:
                self._throttle_streak.pop(dest.host, None)
            resp = Resp(url=cur, status=status_code,
                        headers=info["headers"],
                        set_cookies=info["set_cookies"], text=text,
                        content_type=info["content_type"],
                        elapsed=time.monotonic() - t0, history=list(history),
                        truncated=truncated, stream_error=stream_error,
                        throttled=throttled,
                        retry_after=parse_retry_after(info["headers"].get("retry-after")) if throttled else None)
            if follow and resp.status in (301, 302, 303, 307, 308) and "location" in resp.headers:
                history.append(cur)
                nxt = urljoin(cur, resp.headers["location"])
                try:
                    self.scope.check_url(nxt)   # never follow redirects out of scope
                except ScopeViolation:
                    resp.history = history
                    return resp
                cur = nxt
                # Browsers and RFC 9110 change a redirected POST to GET for
                # 301/302/303; replaying the body to the new location would be a
                # different request. 307/308 keep the original method.
                if resp.status in (301, 302, 303) and method not in ("GET", "HEAD"):
                    method = "GET"
                    body = None
                continue
            return resp
        return resp

    async def get(self, url: str, **kw) -> Resp:
        return await self.request("GET", url, **kw)

    async def head(self, url: str, **kw) -> Resp:
        return await self.request("HEAD", url, **kw)
