"""Authenticated identity context for the APEX API.

Two authentication modes, selected by configuration (never silently):

* **Token mode (default, backward compatible)** — ``APEX_API_TOKEN`` is set: every
  ``/api/*`` request must present ``Authorization: Bearer <token>``. This preserves the
  pre-0.13 single-operator workflow used by existing tests and deployments. When the
  environment variable is *absent*, the API runs unauthenticated; this is only safe when
  bound to localhost and is reported loudly in ``/api/health`` and at startup.

* **Identity mode** — ``APEX_AUTH_MODE=identity``: requests authenticate with per-user
  API tokens created through :class:`apex.security.service.SecurityService`
  (``Authorization: Bearer apx_...``) or session secrets issued by ``POST /api/auth/login``
  (``Cookie: apex_session=...``). Every request resolves to a :class:`Principal` carrying
  role, tenant and (for tokens) scope restrictions. All object-level authorization checks
  downstream use that principal; nothing here trusts the client's claims.

The module deliberately keeps the DB-API adapter thin so the same SecurityService tested
against real SQLite migrations is used unchanged by the web layer.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any

from fastapi import HTTPException, Query, Request, Response

from ..security.rbac import Forbidden, Principal
from ..security.service import AuthError, SecurityService


def auth_mode() -> str:
    mode = os.environ.get("APEX_AUTH_MODE", "token").strip().lower()
    if mode not in ("token", "identity"):
        raise RuntimeError(f"APEX_AUTH_MODE must be 'token' or 'identity', got {mode!r}")
    return mode


class _SqliteAdapter:
    """Adapts a PEP-249 sqlite3 connection to the small DB-API surface SecurityService uses.

    SQLAlchemy's Engine exposes ``execute(text(...), params)`` while SecurityService was
    built and tested against raw DB-API connections with qmark parameters. Rather than
    duplicating the service logic (which would fork the security semantics), we hand it a
    thin adapter over the engine's underlying sqlite3 driver connection. The adapter never
    rewrites SQL; parameterisation stays exactly as the service composes it.
    """

    def __init__(self, engine) -> None:
        self._engine = engine
        self._conn: sqlite3.Connection | None = None

    def _raw(self) -> sqlite3.Connection:
        if self._conn is None:
            if self._engine.dialect.name != "sqlite":
                # PostgreSQL support needs paramstyle adaptation + integration testing
                # before it may be advertised (see docs/DEPLOYMENT.md).
                raise RuntimeError(
                    "APEX identity mode currently binds SQLite connections; configure "
                    "APEX_DATABASE_URL=sqlite:///... or run in token mode until the "
                    "PostgreSQL adapter passes integration tests")
            self._conn = self._engine.raw_connection().connection
            self._conn.isolation_level = None  # explicit commit()/rollback() like the tests
        return self._conn

    def execute(self, sql: str, params: tuple = ()) -> Any:
        cur = self._raw().cursor()
        cur.execute(sql, params)
        return _CursorAdapter(cur)

    def commit(self) -> None:
        self._raw().commit()

    def rollback(self) -> None:
        self._raw().rollback()


class _CursorAdapter:
    def __init__(self, cur) -> None:
        self._cur = cur

    @property
    def lastrowid(self):
        return self._cur.lastrowid

    @property
    def rowcount(self):
        return self._cur.rowcount

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()


@dataclass
class IdentityContext:
    """Per-application identity runtime shared by routes."""
    service: SecurityService
    mode: str = field(default="token")


def build_identity(engine) -> IdentityContext | None:
    """Return an IdentityContext when identity mode is enabled, else None."""
    if auth_mode() != "identity":
        return None
    svc = SecurityService(_SqliteAdapter(engine))
    return IdentityContext(service=svc, mode="identity")


def _extract_credential(request: Request) -> tuple[str | None, str | None]:
    """Returns (bearer_token, session_secret) from headers/cookies."""
    bearer = None
    hdr = request.headers.get("authorization") or ""
    if hdr.lower().startswith("bearer "):
        bearer = hdr[7:].strip() or None
    session = request.cookies.get("apex_session") or None
    return bearer, session


def require_principal(request: Request) -> Principal:
    """FastAPI dependency: resolve the caller to a Principal or raise 401/403.

    In identity mode both API tokens and sessions are honoured. CSRF applies to
    mutating requests made with a *session* cookie (browsers attach cookies
    automatically; bearer tokens are not ambient, so they need no CSRF token).
    """
    ctx: IdentityContext | None = getattr(request.app.state, "identity", None)
    if ctx is None:  # pragma: no cover - guarded by registration site
        raise HTTPException(500, "identity mode requested but not initialised")
    bearer, session = _extract_credential(request)
    try:
        if bearer and bearer.startswith("apx_"):
            return ctx.service.verify_token(bearer)
        if session:
            mutating = request.method not in ("GET", "HEAD", "OPTIONS")
            csrf = request.headers.get("x-apex-csrf")
            return ctx.service.verify_session(session, csrf, mutating=mutating)
        if bearer:
            raise AuthError("invalid token format")
        raise AuthError("no credentials")
    except AuthError as e:
        raise HTTPException(401, str(e))
    except Forbidden as e:
        raise HTTPException(403, str(e))


def register_auth_routes(app, ctx: IdentityContext, eng) -> None:
    """Session login/logout/whoami plus admin provisioning endpoints.

    Mounted only in identity mode. The auth dependency below is shared with every
    protected /api route via app.state.auth_dep so authorization semantics stay in one
    place.
    """
    from pydantic import BaseModel, Field
    from fastapi import Depends
    from fastapi.responses import JSONResponse
    from .. import __version__
    from ..db import audit
    from ..security.service import SESSION_TTL

    class LoginRequest(BaseModel):
        name: str = Field(min_length=1, max_length=200)
        password: str = Field(min_length=1, max_length=512)
        tenant_id: str = Field(min_length=1, max_length=200)

    class TokenRequest(BaseModel):
        name: str = Field(min_length=1, max_length=200)
        scopes: list[str] = Field(default_factory=list)
        ttl: int = Field(default=7 * 86400, ge=1, le=365 * 86400)

    class UserRequest(BaseModel):
        name: str = Field(min_length=1, max_length=200)
        password: str = Field(min_length=12, max_length=512)
        role: str
        project_ids: list[int] | None = None

    class TenantRequest(BaseModel):
        name: str = Field(min_length=1, max_length=200)

    def dep(request: Request) -> Principal:
        p = require_principal(request)
        request.state.principal = p
        return p

    app.state.auth_dep = Depends(dep)
    app.state.identity_principal_fn = dep

    @app.post("/api/auth/login")
    def login(req: LoginRequest):
        try:
            secret, csrf, principal = ctx.service.login(req.name, req.password, req.tenant_id)
        except AuthError:
            # generic message; never reveal which factor failed
            raise HTTPException(401, "invalid credentials")
        audit(eng, None, "auth_login", {"user": principal.user_id, "tenant": principal.tenant_id})
        body = JSONResponse({
            "csrf_token": csrf,
            "principal": {"user_id": principal.user_id, "tenant_id": principal.tenant_id,
                          "role": principal.role},
            "expires_in": int(SESSION_TTL),
        })
        # HttpOnly + SameSite=Lax session cookie; the CSRF token is returned out-of-band
        # and must be echoed in X-Apex-CSRF for mutating requests.
        body.set_cookie("apex_session", secret, httponly=True, samesite="lax",
                        secure=_is_https(), max_age=int(SESSION_TTL))
        return body

    @app.post("/api/auth/logout")
    def logout(request: Request, _: Principal = Depends(dep)):
        _, session = _extract_credential(request)
        if session:
            ctx.service.logout(session)
        r = JSONResponse({"status": "logged out"})
        r.delete_cookie("apex_session")
        return r

    @app.get("/api/auth/whoami")
    def whoami(request: Request, p: Principal = Depends(dep)) -> dict:
        return {"user_id": p.user_id, "tenant_id": p.tenant_id, "role": p.role,
                "projects": sorted(p.project_ids) if p.project_ids is not None else None,
                "token_scopes": sorted(p.token_scopes) if p.token_scopes is not None else None,
                "via": p.via, "version": __version__, "now": time.time()}

    # ------------------------------------------------------ self-service tokens
    @app.post("/api/auth/tokens", status_code=201)
    def create_token(req: TokenRequest, p: Principal = Depends(dep)) -> dict:
        try:
            return ctx.service.create_token(p, req.name, req.scopes, req.ttl)
        except Forbidden as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(422, str(e))

    @app.get("/api/auth/tokens")
    def list_tokens(p: Principal = Depends(dep)) -> list[dict]:
        p.require("token:manage")
        cur = ctx.service.db.execute(
            "SELECT id,name,prefix,scopes_json,created_at,expires_at,revoked_at,last_used_at "
            "FROM api_tokens WHERE tenant_id=? AND (user_id=? OR ?) ORDER BY created_at DESC",
            (p.tenant_id, p.user_id, 1 if p.can("user:manage") else 0))
        rows = cur.fetchall() if hasattr(cur, "fetchall") else []
        return [{"id": r[0], "name": r[1], "prefix": r[2], "scopes": json.loads(r[3]),
                 "created_at": r[4], "expires_at": r[5], "revoked": r[6] is not None,
                 "last_used_at": r[7]} for r in rows]

    @app.delete("/api/auth/tokens/{token_id}", status_code=204)
    def revoke_token(token_id: str, p: Principal = Depends(dep)):
        try:
            ctx.service.revoke_token(p, token_id)
        except Forbidden as e:
            raise HTTPException(404, "unknown token")  # same shape as missing vs other-tenant
        return Response(status_code=204)

    @app.post("/api/auth/tokens/{token_id}/rotate", status_code=201)
    def rotate_token(token_id: str, req: TokenRequest, p: Principal = Depends(dep)) -> dict:
        try:
            return ctx.service.rotate_token(p, token_id, req.ttl)
        except Forbidden as e:
            raise HTTPException(404, "unknown token")

    # ------------------------------------------------------- admin provisioning
    @app.post("/api/tenants", status_code=201)
    def create_tenant(req: TenantRequest, p: Principal = Depends(dep)) -> dict:
        if not p.can("tenant:manage"):
            raise HTTPException(403, "platform administrator role required")
        tid = ctx.service.create_tenant(req.name)
        return {"id": tid, "name": req.name}

    @app.get("/api/tenants")
    def list_tenants(p: Principal = Depends(dep)) -> list[dict]:
        if not p.can("tenant:manage"):
            # tenants are not enumerated for non-admins; a caller may still operate inside
            # its own tenant which is visible via /api/auth/whoami
            raise HTTPException(403, "platform administrator role required")
        cur = ctx.service.db.execute("SELECT id,name,created_at FROM tenants ORDER BY created_at")
        rows = cur.fetchall() if hasattr(cur, "fetchall") else []
        return [{"id": r[0], "name": r[1], "created_at": r[2]} for r in rows]

    @app.post("/api/tenants/{tenant_id}/users", status_code=201)
    def create_user(tenant_id: str, req: UserRequest, p: Principal = Depends(dep)) -> dict:
        if not p.can("user:manage"):
            raise HTTPException(403, "user management permission required")
        if p.project_ids is not None:
            raise HTTPException(403, "project-scoped users cannot provision accounts")
        try:
            uid = ctx.service.create_user(req.name, req.password, tenant_id, req.role, req.project_ids)
        except ValueError as e:
            raise HTTPException(422, str(e))
        return {"id": uid, "name": req.name, "tenant_id": tenant_id, "role": req.role}

    @app.get("/api/users")
    def list_users(p: Principal = Depends(dep)) -> list[dict]:
        p.require("user:manage")
        cur = ctx.service.db.execute(
            "SELECT u.id,u.name,m.role,m.created_at FROM users u JOIN memberships m ON m.user_id=u.id "
            "WHERE m.tenant_id=? GROUP BY u.id ORDER BY u.id", (p.tenant_id,))
        rows = cur.fetchall() if hasattr(cur, "fetchall") else []
        return [{"id": r[0], "name": r[1], "role": r[2], "created_at": r[3]} for r in rows]

    @app.get("/api/security/events")
    def security_events(p: Principal = Depends(dep), limit: int = Query(100, ge=1, le=500)) -> list[dict]:
        try:
            return ctx.service.events(p, limit)
        except Forbidden:
            raise HTTPException(403, "audit:read permission required")


def _is_https() -> bool:
    return os.environ.get("APEX_COOKIE_SECURE", "").lower() in ("1", "true", "yes")
