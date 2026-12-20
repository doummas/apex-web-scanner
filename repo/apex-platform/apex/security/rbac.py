"""Role/permission matrix. Authorization is decided server-side from this table only."""
from __future__ import annotations

from dataclasses import dataclass, field

ROLES = ("platform_admin", "security_admin", "analyst", "read_only_auditor", "customer_project_viewer")
_TENANT_ALL = {"scan:read", "scan:run", "scan:stop", "finding:read", "finding:review", "plugin:read",
               "plugin:manage", "user:manage", "token:manage", "report:export", "audit:read",
               "project:manage", "emergency:stop"}
PERMISSIONS: dict[str, frozenset[str]] = {
    # Platform administrators manage tenants/users/plugins. They have NO implicit read access to tenant scan data.
    "platform_admin": frozenset({"tenant:manage", "user:manage", "plugin:read", "plugin:manage", "audit:read"}),
    "security_admin": frozenset(_TENANT_ALL),
    "analyst": frozenset({"scan:read", "scan:run", "scan:stop", "finding:read", "finding:review",
                          "plugin:read", "token:manage", "report:export", "emergency:stop"}),
    "read_only_auditor": frozenset({"scan:read", "finding:read", "plugin:read", "audit:read", "report:export"}),
    "customer_project_viewer": frozenset({"scan:read", "finding:read"}),
}


class Forbidden(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    user_id: int
    tenant_id: str
    role: str
    project_ids: frozenset[int] | None = None   # None = all projects in tenant; set = restricted
    token_scopes: frozenset[str] | None = None  # None = session (full role); set = token narrows role
    via: str = "session"

    def can(self, permission: str) -> bool:
        base = PERMISSIONS.get(self.role, frozenset())
        if permission not in base:
            return False
        return self.token_scopes is None or permission in self.token_scopes

    def require(self, permission: str) -> None:
        if not self.can(permission):
            raise Forbidden(permission)

    def can_access_project(self, project_id: int | None) -> bool:
        if project_id is None:
            return False
        return self.project_ids is None or project_id in self.project_ids
