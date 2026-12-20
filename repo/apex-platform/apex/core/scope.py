"""Scope engine: mandatory authorization boundary for every active action."""
from __future__ import annotations
import fnmatch, ipaddress, threading
from typing import ClassVar
from enum import IntEnum
from urllib.parse import urlsplit
from pydantic import BaseModel, Field, model_validator


class Mode(IntEnum):
    PASSIVE = 1
    READ_ONLY = 2
    SAFE_ACTIVE = 3
    AUTHENTICATED_AUDIT = 4
    LAB_ONLY = 5


class OutOfScope(Exception):
    pass


class EmergencyStop(Exception):
    pass


class ScopeViolation(OutOfScope):
    pass


# Process-wide emergency stop. Every ScopedClient request checks it.
EMERGENCY = threading.Event()


def trigger_emergency_stop() -> None:
    EMERGENCY.set()


def clear_emergency_stop() -> None:
    EMERGENCY.clear()


class AuthorizationProfile(BaseModel):
    """Evidence the operator is authorized. Stored in the audit log."""
    authorized_by: str
    statement: str = "I am authorized to assess the in-scope systems."
    reference: str | None = None  # ticket / contract / bug-bounty program URL
    confirmed: bool = False


class Scope(BaseModel):
    allow_domains: list[str] = Field(default_factory=list)   # "example.com" (exact), "*.example.com" (subdomains)
    allow_cidrs: list[str] = Field(default_factory=list)
    exclude_domains: list[str] = Field(default_factory=list)
    exclude_cidrs: list[str] = Field(default_factory=list)
    allow_ports: list[int] | None = None  # None = any port on in-scope hosts
    include_subdomains: bool = False       # inheritance: example.com also allows *.example.com
    mode: Mode = Mode.SAFE_ACTIVE
    max_rps: float = 5.0
    max_requests_per_target: int = 2000   # 0 means no requests allowed
    max_concurrency: int = 4
    authorization: AuthorizationProfile | None = None
    # Target-level controls (scan-as-code).  All are narrowing-only: empty means
    # "no additional restriction".  Globs use fnmatch (no regular expressions,
    # so they cannot cause catastrophic backtracking).
    include_url_patterns: list[str] = Field(default_factory=list)
    exclude_url_patterns: list[str] = Field(default_factory=list)
    path_prefixes: list[str] = Field(default_factory=list)
    allow_methods: list[str] | None = None   # None = no method restriction
    never_submit: list[str] = Field(default_factory=list)  # URL globs that never receive state-changing methods

    @model_validator(mode="after")
    def _validate(self) -> "Scope":
        for name in ("include_url_patterns", "exclude_url_patterns", "never_submit"):
            pats = getattr(self, name)
            if len(pats) > 200:
                raise ValueError(f"{name}: at most 200 patterns")
            for p in pats:
                if not p or len(p) > 512 or p.count("*") > 8:
                    raise ValueError(f"{name}: pattern {p!r} must be 1..512 chars with at most 8 wildcards")
        for pre in self.path_prefixes:
            if not pre.startswith("/"):
                raise ValueError("path_prefixes entries must start with '/'")
        if self.allow_methods is not None:
            self.allow_methods = [m.upper() for m in self.allow_methods]
        for c in self.allow_cidrs + self.exclude_cidrs:
            ipaddress.ip_network(c, strict=False)
        if not self.allow_domains and not self.allow_cidrs:
            raise ValueError("scope must contain at least one allowed domain or CIDR")
        if self.max_requests_per_target < 0:
            raise ValueError("max_requests_per_target must be >= 0 (0 means no requests allowed)")
        if self.max_rps <= 0 or self.max_rps > 50:
            raise ValueError("max_rps must be in (0, 50]")
        if self.max_concurrency < 1 or self.max_concurrency > 16:
            raise ValueError("max_concurrency must be 1..16")
        return self

    # -- helpers -------------------------------------------------------
    @staticmethod
    def _norm(host: str) -> str:
        return host.strip().lower().rstrip(".")

    def _domain_match(self, host: str, pattern: str, inherit: bool) -> bool:
        p = self._norm(pattern)
        if p.startswith("*."):
            base = p[2:]
            return host.endswith("." + base)
        if host == p:
            return True
        return inherit and host.endswith("." + p)

    def _ip(self, host: str):
        try:
            return ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return None

    def host_in_scope(self, host: str) -> bool:
        h = self._norm(host)
        ip = self._ip(h)
        if ip is not None:
            if any(ip in ipaddress.ip_network(c, strict=False) for c in self.exclude_cidrs):
                return False
            return any(ip in ipaddress.ip_network(c, strict=False) for c in self.allow_cidrs)
        if any(self._domain_match(h, d, True) for d in self.exclude_domains):
            return False
        return any(self._domain_match(h, d, self.include_subdomains) for d in self.allow_domains)

    def check_url(self, url: str) -> None:
        sp = urlsplit(url)
        if sp.scheme not in ("http", "https"):
            raise ScopeViolation(f"unsupported scheme in {url!r}")
        if not sp.hostname:
            raise ScopeViolation(f"no host in {url!r}")
        self.check_host(sp.hostname, sp.port or (443 if sp.scheme == "https" else 80))
        self._check_url_controls(url, sp.path or "/")

    def _check_url_controls(self, url: str, path: str) -> None:
        if any(fnmatch.fnmatchcase(url, p) for p in self.exclude_url_patterns):
            raise ScopeViolation(f"URL {url!r} matches an excluded URL pattern")
        if self.include_url_patterns and not any(fnmatch.fnmatchcase(url, p) for p in self.include_url_patterns):
            raise ScopeViolation(f"URL {url!r} does not match any included URL pattern")
        if self.path_prefixes and not any(path == p.rstrip("/") or path.startswith(p if p.endswith("/") else p + "/") or p == "/" for p in self.path_prefixes):
            raise ScopeViolation(f"path {path!r} is outside the configured path prefixes")

    SAFE_METHODS: ClassVar[tuple] = ("GET", "HEAD", "OPTIONS")

    def check_method(self, method: str, url: str) -> None:
        m = method.upper()
        if self.allow_methods is not None and m not in self.allow_methods:
            raise ScopeViolation(f"HTTP method {m} is not permitted by this scope")
        if m not in self.SAFE_METHODS and any(fnmatch.fnmatchcase(url, p) for p in self.never_submit):
            raise ScopeViolation(f"{m} to {url!r} refused: URL is on the never-submit list")

    def check_host(self, host: str, port: int | None = None) -> None:
        if not self.host_in_scope(host):
            raise ScopeViolation(f"host {host!r} is not in authorized scope")
        if port is not None and self.allow_ports is not None and port not in self.allow_ports:
            raise ScopeViolation(f"port {port} on {host!r} is not in authorized scope")

    def allows(self, needed: Mode) -> bool:
        """LAB_ONLY scopes permit every test; other modes permit tests at or below their level."""
        if self.mode == Mode.LAB_ONLY:
            return True
        return needed != Mode.LAB_ONLY and self.mode >= needed

    def require_authorization(self) -> None:
        a = self.authorization
        if a is None or not a.confirmed or not a.authorized_by.strip():
            raise OutOfScope("active assessment requires a confirmed authorization profile")
