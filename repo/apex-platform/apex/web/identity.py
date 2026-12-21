"""Identity-isolated authenticated sessions.

Each identity owns a separate ScopedClient, so its cookie jar, authentication
state, request history and evidence association are isolated from every other
identity. Passwords are held in memory only for the lifetime of the session,
never written to history, logs or scan options, and are cleared on close.

Authentication is verified with positive evidence (expected text, logout
marker, successful URL change, or an auth-check endpoint), not by assuming that
HTTP 200 means authenticated. Session expiry (401, redirect to login, or a
login form on a protected page) is detected; expired sessions are re-established
only for safe methods (GET/HEAD/OPTIONS), so state-changing requests are never
silently replayed.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from ..core.budget import ResourceBudget
from ..core.client import Resp, ScopedClient, TargetThrottled
from ..core.scope import Scope

_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I | re.S)
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_PASSWORD_INPUT_RE = re.compile(r"<input[^>]+type\s*=\s*['\"]?password", re.I)
_CSRF_NAME_RE = re.compile(r"csrf|xsrf|authenticity|nonce|token", re.I)
_LOGIN_PATH_RE = re.compile(r"login|signin|sign-in|sign_in", re.I)

DEFAULT_FAILURE_MARKERS = (
    "invalid credentials", "incorrect username", "login failed", "bad credentials",
    "authentication failed", "invalid password",
)


def _attrs(tag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _ATTR_RE.finditer(tag):
        out[m.group(1).lower()] = m.group(2) if m.group(2) is not None else (
            m.group(3) if m.group(3) is not None else m.group(4))
    return out


def extract_login_form(html_text: str, base_url: str) -> tuple[str, dict[str, str]] | None:
    """Return (action_url, hidden_fields) for the form that has a password input."""
    for form_attrs, inner in _FORM_RE.findall(html_text or ""):
        inputs = [_attrs(tag) for tag in _INPUT_RE.findall(inner)]
        if not any((i.get("type") or "").lower() == "password" for i in inputs):
            continue
        fa = _attrs(form_attrs)
        action = urljoin(base_url, fa.get("action") or base_url)
        hidden = {i["name"]: i.get("value") or "" for i in inputs
                  if i.get("name") and (i.get("type") or "").lower() == "hidden"}
        return action, hidden
    return None


def has_password_form(html_text: str) -> bool:
    return bool(_PASSWORD_INPUT_RE.search(html_text or ""))


def find_csrf_field(fields: dict[str, str], configured: str = "") -> str:
    if configured and configured in fields:
        return configured
    for name in fields:
        if _CSRF_NAME_RE.search(name):
            return name
    return ""


@dataclass
class IdentityConfig:
    """Non-secret configuration of one test identity.

    Credentials are passed separately to ``IdentitySession.login`` and are never
    stored in this object.
    """
    name: str
    role: str = "unspecified"
    privileged: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    login_url: str = ""
    username_field: str = "username"
    password_field: str = "password"
    csrf_field: str = ""
    extra_fields: dict[str, str] = field(default_factory=dict)
    auth_check_url: str = ""
    expect_text: str = ""
    logout_marker: str = "logout"
    success_url_contains: str = ""
    failure_markers: tuple[str, ...] = DEFAULT_FAILURE_MARKERS

    @property
    def has_login(self) -> bool:
        return bool(self.login_url)

    @classmethod
    def from_options(cls, name: str, entry: dict[str, Any]) -> "IdentityConfig":
        login = entry.get("login") or {}
        return cls(
            name=name,
            role=str(entry.get("role") or "unspecified"),
            privileged=bool(entry.get("privileged")),
            headers=dict(entry.get("headers") or {}),
            login_url=str(login.get("url") or login.get("login_url") or ""),
            username_field=str(login.get("username_field") or "username"),
            password_field=str(login.get("password_field") or "password"),
            csrf_field=str(login.get("csrf_field") or ""),
            extra_fields=dict(login.get("extra_fields") or {}),
            auth_check_url=str(login.get("auth_check_url") or entry.get("auth_check_url") or ""),
            expect_text=str(login.get("expect_text") or entry.get("expect_text") or ""),
            logout_marker=str(login.get("logout_marker") or entry.get("logout_marker") or "logout"),
            success_url_contains=str(login.get("success_url_contains") or entry.get("success_url_contains") or ""),
        )


class IdentitySession:
    """One identity: isolated client, cookie jar, history and authentication state."""

    def __init__(self, name: str, *, scope: Scope, budget: ResourceBudget | None = None,
                 transport=None, audit=None, timeout: float = 10.0, verify: bool = True,
                 headers: dict[str, str] | None = None, max_history: int = 200) -> None:
        self.name = name
        self.scope = scope
        self.client = ScopedClient(scope, timeout=timeout, transport=transport, verify=verify,
                                   budget=budget, audit=audit)
        self._static_headers = dict(headers or {})
        self.max_history = max_history
        self.history: list[dict] = []
        self.authenticated: bool | None = None
        self.expired = False            # current session is expired and was not re-established
        self.expiry_count = 0           # how many times expiry was detected
        self.reauth_count = 0
        self.last_auth_error = ""
        self._cfg: IdentityConfig | None = None
        self._username: str | None = None
        self._password: str | None = None
        self._secrets: set[str] = set()

    # -- secret handling ---------------------------------------------------
    def scrub(self, text: str) -> str:
        out = text or ""
        for secret in self._secrets:
            if secret:
                out = out.replace(secret, "[REDACTED]")
        return out

    def __repr__(self) -> str:
        return f"IdentitySession(name={self.name!r}, authenticated={self.authenticated!r})"

    def _record(self, method: str, url: str, status: int | None) -> None:
        # Only metadata: no headers, cookies, bodies, credentials or query strings.
        sp = urlsplit(url)
        self.history.append({"at": time.time(), "identity": self.name, "method": method.upper(),
                             "origin": f"{sp.scheme}://{sp.netloc}", "path": sp.path or "/",
                             "status": status, "session": "authenticated" if self.authenticated else "unauthenticated"})
        if len(self.history) > self.max_history:
            del self.history[:len(self.history) - self.max_history]

    def add_cookies(self, cookies: dict[str, str]) -> None:
        if cookies:
            self.client.add_cookies(cookies)

    # -- request path ------------------------------------------------------
    def _expired_response(self, r: Resp) -> bool:
        if not self.authenticated:
            return False
        if r.status == 401:
            return True
        loc = r.headers.get("location", "")
        if r.status in (301, 302, 303, 307, 308) and _LOGIN_PATH_RE.search(loc):
            return True
        if r.status == 200 and has_password_form(r.text) and _LOGIN_PATH_RE.search(r.url):
            return True
        if self._cfg and self._cfg.expect_text and self._cfg.expect_text not in r.text \
                and has_password_form(r.text):
            return True
        return False

    async def request(self, method: str, url: str, **kw) -> Resp:
        headers = dict(self._static_headers)
        headers.update(kw.pop("headers", None) or {})
        r = await self.client.request(method, url, headers=headers, **kw)
        self._record(method, r.url, r.status)
        if self._expired_response(r):
            self.expired = True
            self.expiry_count += 1
            self.authenticated = False
            # Never replay state-changing requests after expiry.
            if (self._cfg is not None and self._username is not None and self._password is not None
                    and method.upper() in ("GET", "HEAD", "OPTIONS")):
                ok, _ = await self.login(self._cfg, self._username, self._password)
                if ok:
                    self.reauth_count += 1
                    r = await self.client.request(method, url, headers=headers, **kw)
                    self._record(method, r.url, r.status)
        return r

    async def get(self, url: str, **kw) -> Resp:
        return await self.request("GET", url, **kw)

    # -- login workflow ----------------------------------------------------
    async def login(self, cfg: IdentityConfig, username: str, password: str) -> tuple[bool, str]:
        self._cfg = cfg
        self._username = username
        self._password = password
        if password:
            self._secrets.add(password)
        if not cfg.has_login:
            self.authenticated = False
            self.last_auth_error = "no login URL configured"
            return False, self.last_auth_error
        if self.expired:
            self.expired = False
        try:
            page = await self.client.get(cfg.login_url, headers=self._static_headers, follow=True)
            self._record("GET", page.url, page.status)
            form = extract_login_form(page.text, page.url)
            action = form[0] if form else page.url
            hidden = dict(form[1]) if form else {}
            fields = dict(cfg.extra_fields or {})
            fields.update(hidden)
            csrf_name = find_csrf_field(fields, cfg.csrf_field)
            if csrf_name and cfg.csrf_field and csrf_name not in fields:
                fields[csrf_name] = ""
            fields[cfg.username_field] = username
            fields[cfg.password_field] = password
            login_resp = await self.client.request(
                "POST", action,
                headers={**self._static_headers, "Content-Type": "application/x-www-form-urlencoded"},
                content=urlencode(fields), follow=True)
            self._record("POST", login_resp.url, login_resp.status)
        except TargetThrottled:
            self.authenticated = False
            self.last_auth_error = "target throttled the login request"
            return False, self.last_auth_error
        except Exception as e:
            self.authenticated = False
            self.last_auth_error = f"login request failed: {type(e).__name__}"
            return False, self.last_auth_error
        return await self._verify(cfg, login_resp)

    async def _verify(self, cfg: IdentityConfig, login_resp: Resp | None) -> tuple[bool, str]:
        problems: list[str] = []
        positive: list[str] = []
        if login_resp is not None:
            body = login_resp.text.lower()
            if login_resp.status in (401, 403):
                problems.append(f"login returned HTTP {login_resp.status}")
            if any(m in body for m in cfg.failure_markers):
                problems.append("login response contains a failure message")
            login_path = urlsplit(cfg.login_url).path.rstrip("/") or "/"
            final_path = urlsplit(login_resp.url).path.rstrip("/") or "/"
            if final_path == login_path and login_resp.status < 300:
                problems.append("still on the login path after POST")
            if cfg.success_url_contains and cfg.success_url_contains in login_resp.url:
                positive.append("success_url_contains matched")
        check_url = cfg.auth_check_url or cfg.login_url
        try:
            r = await self.client.get(check_url, headers=self._static_headers, follow=True)
        except TargetThrottled:
            r = None
            problems.append("target throttled the authentication check")
        except Exception as e:
            r = None
            problems.append(f"authentication check failed: {type(e).__name__}")
        if r is not None:
            self._record("GET", r.url, r.status)
            path = urlsplit(r.url).path
            if r.status in (401, 403):
                problems.append(f"auth check returned HTTP {r.status}")
            if _LOGIN_PATH_RE.search(path) and not cfg.expect_text:
                problems.append("auth check ended on a login path")
            if cfg.expect_text:
                if cfg.expect_text in r.text:
                    positive.append("expect_text matched")
                else:
                    problems.append("expect_text was not present on the auth check")
            if cfg.logout_marker and cfg.logout_marker.lower() in r.text.lower():
                positive.append("logout marker present")
            if cfg.success_url_contains and cfg.success_url_contains in r.url:
                positive.append("success_url_contains matched on auth check")
            if has_password_form(r.text):
                problems.append("login form present on auth check")
        if problems:
            self.authenticated = False
            self.last_auth_error = "; ".join(problems)
            return False, self.last_auth_error
        if positive:
            self.authenticated = True
            self.last_auth_error = ""
            return True, "; ".join(sorted(set(positive)))
        if cfg.expect_text or cfg.success_url_contains:
            self.authenticated = False
            self.last_auth_error = "configured positive authentication marker was not observed"
            return False, self.last_auth_error
        if login_resp is not None:
            # No positive marker configured. This is a weaker signal and is
            # reported as such: the POST left the login form without a failure
            # indicator and the auth check did not show a login form.
            self.authenticated = True
            self.last_auth_error = ""
            return True, "POST left the login form; no failure indicator (no stronger marker configured)"
        self.authenticated = False
        self.last_auth_error = "no positive authentication evidence"
        return False, self.last_auth_error

    async def relogin(self) -> tuple[bool, str]:
        if self._cfg is None or self._username is None or self._password is None:
            self.authenticated = False
            self.last_auth_error = "no stored login workflow for reauthentication"
            return False, self.last_auth_error
        return await self.login(self._cfg, self._username, self._password)

    async def close(self) -> None:
        self._password = None
        self._secrets.clear()
        await self.client.aclose()


class IdentityManager:
    """Owns one isolated session per test identity."""

    def __init__(self, scope: Scope, *, budget: ResourceBudget | None = None,
                 transport=None, audit=None, timeout: float = 10.0, verify: bool = True) -> None:
        self.scope = scope
        self.budget = budget
        self.transport = transport
        self.audit = audit
        self.timeout = timeout
        self.verify = verify
        self._sessions: dict[str, IdentitySession] = {}

    def create(self, name: str, *, headers: dict[str, str] | None = None) -> IdentitySession:
        if name in self._sessions:
            raise ValueError(f"identity {name!r} already exists")
        session = IdentitySession(name, scope=self.scope, budget=self.budget,
                                  transport=self.transport, audit=self.audit,
                                  timeout=self.timeout, verify=self.verify, headers=headers)
        self._sessions[name] = session
        return session

    def get(self, name: str) -> IdentitySession | None:
        return self._sessions.get(name)

    def names(self) -> list[str]:
        return list(self._sessions)

    async def login(self, name: str, entry: dict[str, Any]) -> tuple[bool, str]:
        """Create (if needed) and authenticate the identity described by an options entry."""
        cfg = IdentityConfig.from_options(name, entry)
        session = self.get(name) or self.create(name, headers=cfg.headers)
        login = entry.get("login") or {}
        return await session.login(cfg, str(login.get("username") or ""), str(login.get("password") or ""))

    async def close(self) -> None:
        for session in self._sessions.values():
            await session.close()
        self._sessions.clear()
