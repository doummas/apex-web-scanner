"""Identity service over a DB-API 2.0 connection using qmark parameters.

Tested on SQLite only. PostgreSQL needs paramstyle adaptation and a real integration test
before it may be advertised. Secrets: passwords use scrypt (stdlib, memory-hard; Argon2id is
preferred when the `argon2-cffi` package is available and is a planned drop-in). API tokens and
session ids are high-entropy random values stored only as SHA-256 hashes; the raw value is
returned exactly once.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import uuid

from .rbac import PERMISSIONS, ROLES, Forbidden, Principal
from .redact import redact

SCRYPT = (2 ** 14, 8, 1)
MAX_FAILS = 5
LOCK_SECONDS = 900
SESSION_TTL = 8 * 3600
TOKEN_MAX_TTL = 365 * 86400
MIN_PASSWORD = 12


class AuthError(Exception):
    """Generic authentication failure. Never says which part was wrong."""


def hash_password(pw: str, params=SCRYPT) -> str:
    if not isinstance(pw, str) or len(pw) < MIN_PASSWORD:
        raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
    n, r, p = params
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=128 * 1024 * 1024)
    b = lambda x: base64.b64encode(x).decode()
    return f"scrypt${n}${r}${p}${b(salt)}${b(dk)}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              dklen=32, maxmem=128 * 1024 * 1024)
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except Exception:  # noqa: BLE001 - malformed hash must not crash or leak
        return False


def _h(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


_DUMMY = None


class SecurityService:
    def __init__(self, conn, clock=time.time):
        self.db = conn
        self.now = clock

    # ---------------------------------------------------------------- audit
    def log(self, event: str, *, tenant_id=None, actor=None, **detail) -> None:
        self.db.execute("INSERT INTO security_events(at,tenant_id,actor_user_id,event,detail_json) VALUES (?,?,?,?,?)",
                        (self.now(), tenant_id, actor, event, json.dumps(redact(detail), default=str)))
        self.db.commit()

    def events(self, principal: Principal, limit: int = 100) -> list[dict]:
        principal.require("audit:read")
        cur = self.db.execute("SELECT at,actor_user_id,event,detail_json FROM security_events WHERE tenant_id=? "
                              "ORDER BY id DESC LIMIT ?", (principal.tenant_id, min(limit, 500)))
        return [{"at": a, "actor": u, "event": e, "detail": json.loads(d)} for a, u, e, d in cur.fetchall()]

    # ------------------------------------------------------------ provisioning
    def create_tenant(self, name: str) -> str:
        tid = "ten_" + uuid.uuid4().hex[:12]
        self.db.execute("INSERT INTO tenants(id,name,created_at) VALUES (?,?,?)", (tid, name, self.now()))
        self.db.commit()
        self.log("tenant.created", tenant_id=tid, name=name)
        return tid

    def create_user(self, name: str, password: str, tenant_id: str, role: str,
                    project_ids: list[int] | None = None) -> int:
        if role not in ROLES:
            raise ValueError(f"unknown role {role!r}")
        if role == "customer_project_viewer" and not project_ids:
            raise ValueError("customer_project_viewer requires at least one project")
        ph = hash_password(password)
        cur = self.db.execute("INSERT INTO users(name,role,created_at) VALUES (?,?,?)", (name, role, self.now()))
        uid = cur.lastrowid
        self.db.execute("INSERT INTO user_credentials(user_id,password_hash,updated_at) VALUES (?,?,?)",
                        (uid, ph, self.now()))
        for pid in (project_ids or [None]):
            if pid is not None:
                row = self.db.execute("SELECT tenant_id FROM projects WHERE id=?", (pid,)).fetchone()
                if not row or row[0] != tenant_id:
                    self.db.rollback()
                    raise ValueError("project does not belong to the tenant")
            self.db.execute("INSERT INTO memberships(user_id,tenant_id,project_id,role,created_at) VALUES (?,?,?,?,?)",
                            (uid, tenant_id, pid, role, self.now()))
        self.db.commit()
        self.log("user.created", tenant_id=tenant_id, user=uid, role=role)
        return uid

    def create_project(self, tenant_id: str, name: str) -> int:
        cur = self.db.execute("INSERT INTO projects(name,tenant_id,created_at) VALUES (?,?,?)",
                              (name, tenant_id, self.now()))
        self.db.commit()
        return cur.lastrowid

    def change_role(self, actor: Principal, user_id: int, role: str) -> None:
        actor.require("user:manage")
        if role not in ROLES:
            raise ValueError("unknown role")
        n = self.db.execute("UPDATE memberships SET role=? WHERE user_id=? AND tenant_id=?",
                            (role, user_id, actor.tenant_id)).rowcount
        if not n:
            raise Forbidden("user not in tenant")
        self.db.commit()
        self.log("role.changed", tenant_id=actor.tenant_id, actor=actor.user_id, user=user_id, role=role)

    # ------------------------------------------------------------ authentication
    def _principal(self, user_id: int, tenant_id: str, scopes=None, via="session") -> Principal:
        rows = self.db.execute("SELECT role, project_id FROM memberships WHERE user_id=? AND tenant_id=?",
                               (user_id, tenant_id)).fetchall()
        if not rows:
            raise AuthError("invalid credentials")
        role = rows[0][0]
        pids = {r[1] for r in rows if r[1] is not None}
        restricted = role == "customer_project_viewer" or (pids and None not in {r[1] for r in rows})
        return Principal(user_id, tenant_id, role, frozenset(pids) if restricted else None,
                         frozenset(scopes) if scopes is not None else None, via)

    def login(self, name: str, password: str, tenant_id: str, *, ttl: int = SESSION_TTL) -> tuple[str, str, Principal]:
        """Returns (session_secret, csrf_token, principal). Raises AuthError generically."""
        global _DUMMY
        now = self.now()
        row = self.db.execute("SELECT u.id, c.password_hash, c.failed_logins, c.locked_until, c.disabled "
                              "FROM users u JOIN user_credentials c ON c.user_id=u.id WHERE u.name=?", (name,)).fetchone()
        if row is None:
            _DUMMY = _DUMMY or hash_password("dummy-password-for-timing")
            verify_password(password, _DUMMY)  # equalise timing for unknown users
            self.log("auth.failed", tenant_id=tenant_id, reason="unknown_user")
            raise AuthError("invalid credentials")
        uid, ph, fails, locked, disabled = row
        if disabled or locked > now:
            self.log("auth.blocked", tenant_id=tenant_id, actor=uid)
            raise AuthError("invalid credentials")
        if not verify_password(password, ph):
            fails += 1
            lock = now + LOCK_SECONDS if fails >= MAX_FAILS else 0
            self.db.execute("UPDATE user_credentials SET failed_logins=?, locked_until=? WHERE user_id=?",
                            (0 if lock else fails, lock, uid))
            self.db.commit()
            self.log("auth.failed", tenant_id=tenant_id, actor=uid, locked=bool(lock))
            raise AuthError("invalid credentials")
        try:
            principal = self._principal(uid, tenant_id)
        except AuthError:
            self.log("auth.failed", tenant_id=tenant_id, actor=uid, reason="no_membership")
            raise
        self.db.execute("UPDATE user_credentials SET failed_logins=0, locked_until=0 WHERE user_id=?", (uid,))
        secret, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        self.db.execute("INSERT INTO sessions(id,user_id,tenant_id,token_hash,csrf_hash,created_at,expires_at) VALUES (?,?,?,?,?,?,?)",
                        ("ses_" + uuid.uuid4().hex[:12], uid, tenant_id, _h(secret), _h(csrf), now, now + min(ttl, SESSION_TTL)))
        self.db.commit()
        self.log("auth.login", tenant_id=tenant_id, actor=uid)
        return secret, csrf, principal

    def verify_session(self, secret: str, csrf: str | None = None, *, mutating: bool = False) -> Principal:
        row = self.db.execute("SELECT user_id,tenant_id,csrf_hash,expires_at,revoked_at FROM sessions WHERE token_hash=?",
                              (_h(secret or ""),)).fetchone()
        if not row or row[4] is not None or row[3] <= self.now():
            raise AuthError("invalid session")
        if mutating and not (csrf and hmac.compare_digest(_h(csrf), row[2])):
            raise AuthError("csrf check failed")
        return self._principal(row[0], row[1])

    def logout(self, secret: str) -> None:
        self.db.execute("UPDATE sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL", (self.now(), _h(secret)))
        self.db.commit()

    # ------------------------------------------------------------------ tokens
    def create_token(self, actor: Principal, name: str, scopes: list[str], ttl: int, *, rotated_from=None) -> dict:
        actor.require("token:manage")
        bad = [s for s in scopes if not actor.can(s)]
        if bad:
            raise Forbidden(f"cannot grant scopes you do not hold: {sorted(bad)}")
        if not scopes or not (0 < ttl <= TOKEN_MAX_TTL):
            raise ValueError("scopes required and ttl must be 1..365 days")
        raw = "apx_" + secrets.token_urlsafe(32)
        tid = "tok_" + uuid.uuid4().hex[:12]
        now = self.now()
        self.db.execute("INSERT INTO api_tokens(id,user_id,tenant_id,name,prefix,token_hash,scopes_json,created_at,expires_at,rotated_from) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (tid, actor.user_id, actor.tenant_id, name, raw[:8], _h(raw), json.dumps(sorted(scopes)), now, now + ttl, rotated_from))
        self.db.commit()
        self.log("token.created", tenant_id=actor.tenant_id, actor=actor.user_id, token_id=tid, scopes=sorted(scopes))
        return {"id": tid, "token": raw, "expires_at": now + ttl, "shown_once": True}

    def verify_token(self, raw: str) -> Principal:
        row = self.db.execute("SELECT id,user_id,tenant_id,scopes_json,expires_at,revoked_at FROM api_tokens WHERE token_hash=?",
                              (_h(raw or ""),)).fetchone()
        if not row or row[5] is not None or row[4] <= self.now():
            raise AuthError("invalid token")
        self.db.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (self.now(), row[0]))
        self.db.commit()
        return self._principal(row[1], row[2], json.loads(row[3]), via="token")

    def revoke_token(self, actor: Principal, token_id: str) -> None:
        owner_or_admin = actor.can("user:manage")
        q = "UPDATE api_tokens SET revoked_at=? WHERE id=? AND tenant_id=? AND revoked_at IS NULL"
        args = [self.now(), token_id, actor.tenant_id]
        if not owner_or_admin:
            q += " AND user_id=?"
            args.append(actor.user_id)
        actor.require("token:manage")
        if not self.db.execute(q, args).rowcount:
            raise Forbidden("token not found")
        self.db.commit()
        self.log("token.revoked", tenant_id=actor.tenant_id, actor=actor.user_id, token_id=token_id)

    def rotate_token(self, actor: Principal, token_id: str, ttl: int) -> dict:
        row = self.db.execute("SELECT name,scopes_json FROM api_tokens WHERE id=? AND tenant_id=? AND user_id=? AND revoked_at IS NULL",
                              (token_id, actor.tenant_id, actor.user_id)).fetchone()
        if not row:
            raise Forbidden("token not found")
        new = self.create_token(actor, row[0], json.loads(row[1]), ttl, rotated_from=token_id)
        self.revoke_token(actor, token_id)
        return new

    # ------------------------------------------------ tenant-scoped data access
    def list_scans(self, p: Principal) -> list[dict]:
        p.require("scan:read")
        rows = self.db.execute("SELECT s.id,s.project_id,s.target,s.status FROM scans s JOIN projects pr ON pr.id=s.project_id "
                               "WHERE pr.tenant_id=? ORDER BY s.started_at DESC", (p.tenant_id,)).fetchall()
        return [{"id": i, "project_id": pid, "target": t, "status": st} for i, pid, t, st in rows if p.can_access_project(pid)]

    def get_scan(self, p: Principal, scan_id: str) -> dict:
        """Returns the scan or raises Forbidden with the SAME error for 'missing' and 'other tenant'."""
        p.require("scan:read")
        row = self.db.execute("SELECT s.id,s.project_id,s.target,s.status FROM scans s JOIN projects pr ON pr.id=s.project_id "
                              "WHERE s.id=? AND pr.tenant_id=?", (scan_id, p.tenant_id)).fetchone()
        if not row or not p.can_access_project(row[1]):
            raise Forbidden("not found")
        return {"id": row[0], "project_id": row[1], "target": row[2], "status": row[3]}

    def list_findings(self, p: Principal, scan_id: str) -> list[dict]:
        p.require("finding:read")
        self.get_scan(p, scan_id)
        cols = [r[1] for r in self.db.execute("PRAGMA table_info(findings)").fetchall()]
        sel = ", ".join(c for c in ("id", "rule_id", "title", "severity", "state") if c in cols) or "id"
        cur = self.db.execute(f"SELECT {sel} FROM findings WHERE scan_id=?", (scan_id,))  # noqa: S608 - fixed identifiers
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]
