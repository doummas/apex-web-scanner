"""Central network policy: one destination decision for every active transport.

The policy combines the authorization boundary (``Scope``) with DNS resolution
so a request cannot leave the authorized address space after the URL check:

* scheme, host, port and URL patterns are validated by ``Scope``;
* hostnames are resolved once per request and every resolved address (IPv4 and
  IPv6) is validated against excluded and allowed CIDRs;
* if DNS returns a mixture of approved and prohibited addresses, the hostname is
  refused. APEX never silently picks one address from a mixed answer;
* an optional CNAME-chain lookup rejects chains that lead to an excluded domain;
* the validated address is returned as a pinned destination. The HTTP adapter
  connects to that address while keeping the original ``Host`` header and TLS
  SNI hostname, which closes the DNS time-of-check/time-of-use gap.

The policy is pure policy and resolution: it sends no HTTP request and consumes
no request budget. Callers (the scoped HTTP client, raw lab transports) still
acquire budget and audit separately.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Callable
from urllib.parse import SplitResult, urlsplit, urlunsplit

from .scope import OutOfScope, Scope

Resolver = Callable[[str, int], list[str]]
CnameResolver = Callable[[str], list[str]]


class DestinationRefused(OutOfScope):
    """The destination cannot be proven to be inside the authorized scope."""


@dataclass(frozen=True)
class ResolvedDestination:
    """Validated destination for one URL.

    ``ips`` holds every validated address. It is empty when the scope has no IP
    constraints and no resolution was needed. ``pinned_url`` is set when the
    connection must use a validated IP instead of resolving the hostname again;
    ``sni_hostname`` is the original hostname for TLS verification/SNI.
    """

    url: str
    host: str
    port: int
    ips: tuple[str, ...] = ()
    pinned_url: str = ""
    sni_hostname: str = ""

    @property
    def connect_url(self) -> str:
        return self.pinned_url or self.url

    def host_header(self, sp: SplitResult | None = None) -> str:
        sp = sp or urlsplit(self.url)
        return sp.netloc.rsplit("@", 1)[-1]


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve a hostname to unique IPv4/IPv6 strings (no caching)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    out: list[str] = []
    for info in infos:
        ip = str(info[4][0]).split("%", 1)[0]
        if ip not in out:
            out.append(ip)
    return out


def default_cname_chain(host: str) -> list[str]:
    """Return CNAME targets for a hostname using dnspython, or [] if unavailable."""
    try:
        import dns.resolver
    except Exception:
        return []
    try:
        answer = dns.resolver.resolve(host, "CNAME", lifetime=2.0)
    except Exception:
        return []
    return [str(r.target).rstrip(".") for r in answer]


class NetworkPolicy:
    """Scope + resolution + destination validation + connection pinning."""

    def __init__(self, scope: Scope, *, resolver: Resolver | None = None,
                 cname_resolver: CnameResolver | None = None,
                 check_cname: bool = False) -> None:
        self.scope = scope
        self._resolver: Resolver = resolver or default_resolver
        self._cname_resolver: CnameResolver = cname_resolver or default_cname_chain
        self.check_cname = check_cname

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _literal_ip(host: str):
        try:
            return ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return None

    def _ip_allowed(self, ip: ipaddress._BaseAddress) -> tuple[bool, str]:
        for cidr in self.scope.exclude_cidrs:
            if ip in ipaddress.ip_network(cidr, strict=False):
                return False, f"address {ip} is inside excluded CIDR {cidr}"
        if self.scope.allow_cidrs:
            if not any(ip in ipaddress.ip_network(cidr, strict=False) for cidr in self.scope.allow_cidrs):
                return False, f"address {ip} is not inside any allowed CIDR"
        return True, ""

    def _needs_resolution(self) -> bool:
        return bool(self.scope.allow_cidrs or self.scope.exclude_cidrs or self.check_cname)

    def cname_chain(self, host: str) -> list[str]:
        """Return the CNAME chain for ``host`` (best effort, bounded by resolver)."""
        if self.check_cname:
            return list(self._cname_resolver(host) or [])
        return []

    def resolve(self, host: str, port: int) -> list[str]:
        """Resolve once and return unique addresses. Raises DestinationRefused if none."""
        literal = self._literal_ip(host)
        if literal is not None:
            return [str(literal)]
        try:
            ips = self._resolver(host, port)
        except OSError as e:
            raise DestinationRefused(f"cannot resolve {host!r} to verify scope: {e}") from e
        unique = list(dict.fromkeys(str(ip).split("%", 1)[0] for ip in (ips or [])))
        if not unique:
            raise DestinationRefused(f"{host!r} did not resolve to any address")
        return unique

    # -- main entry point --------------------------------------------------
    def validate_destination(self, url: str) -> ResolvedDestination:
        """Validate ``url`` and return the destination to connect to.

        Raises ``ScopeViolation`` for a URL outside the scope and
        ``DestinationRefused`` when the resolved destination cannot be verified.
        """
        self.scope.check_url(url)
        sp = urlsplit(url)
        host = sp.hostname or ""
        port = sp.port or (443 if sp.scheme == "https" else 80)
        self.scope.check_host(host, port)

        literal = self._literal_ip(host)
        if literal is not None:
            ok, why = self._ip_allowed(literal)
            if not ok:
                raise DestinationRefused(f"host {host!r} refused: {why}")
            return ResolvedDestination(url=url, host=host, port=port, ips=(str(literal),))

        if self.check_cname:
            for target in self.cname_chain(host):
                if any(self.scope._domain_match(target, d, True) for d in self.scope.exclude_domains):
                    raise DestinationRefused(f"CNAME chain for {host!r} reaches excluded domain {target!r}")
                if not any(self.scope._domain_match(target, d, self.scope.include_subdomains)
                           for d in self.scope.allow_domains) and self.scope.allow_domains:
                    # A CNAME target can be a third-party CDN host. It is not
                    # refused for its name alone; its resolved addresses are
                    # still validated below when IP constraints exist.
                    pass

        if not self._needs_resolution():
            return ResolvedDestination(url=url, host=host, port=port, ips=())

        ips = self.resolve(host, port)
        allowed: list[str] = []
        refused: list[str] = []
        for raw in ips:
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                refused.append(raw)
                continue
            ok, _ = self._ip_allowed(ip)
            (allowed if ok else refused).append(str(ip))
        if refused:
            # Mixed answers are never narrowed silently: one prohibited address
            # is enough to refuse the hostname.
            raise DestinationRefused(
                f"{host!r} resolves to address(es) outside authorized scope: {', '.join(refused)}")
        if not allowed:
            raise DestinationRefused(f"{host!r} resolved to no usable address")
        pinned, sni = self._pin(url, sp, host, allowed[0])
        return ResolvedDestination(url=url, host=host, port=port, ips=tuple(allowed),
                                   pinned_url=pinned, sni_hostname=sni)

    @staticmethod
    def _pin(url: str, sp: SplitResult, host: str, ip: str) -> tuple[str, str]:
        """Build a URL that connects to ``ip`` while keeping the hostname for Host/SNI."""
        if host == ip:
            return "", ""
        host_part = f"[{ip}]" if ":" in ip else ip
        netloc = f"{host_part}:{sp.port}" if sp.port is not None else host_part
        pinned = urlunsplit((sp.scheme, netloc, sp.path or "/", sp.query, ""))
        return pinned, host
