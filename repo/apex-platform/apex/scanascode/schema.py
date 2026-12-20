"""Scan-as-code document schema (apiVersion apex.scan/v1).

One document describes everything the CLI, API and dashboard can configure.
Every field is optional at layer level: a layer states only what it sets, and
the resolver (resolve.py) combines layers with narrowing-only inheritance.
"""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..core.scope import Mode
from ..scanconfig import CRAWL_LIMITS, FLOAT_LIMITS

API_VERSION = "apex.scan/v1"
LEVELS = ("organization", "team", "project", "engagement")
MODES = {m.name: m for m in Mode}
HTTP_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
COSTS = ("none", "low", "medium", "elevated", "laboratory-only")
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def parse_mode(v) -> int:
    if isinstance(v, str):
        k = v.strip().upper()
        if k in MODES:
            return int(MODES[k])
        raise ValueError(f"unknown mode {v!r}; choose from {sorted(MODES)}")
    if isinstance(v, int) and not isinstance(v, bool) and v in [int(m) for m in Mode]:
        return v
    raise ValueError(f"invalid mode {v!r}")


class Metadata(_Strict):
    id: str
    name: str = ""
    owner: str = ""
    description: str = ""
    version: str = "1.0.0"
    level: Literal["organization", "team", "project", "engagement"] | None = None

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("id must match [a-z0-9][a-z0-9._-]{0,63}")
        return v

    @field_validator("version")
    @classmethod
    def _ver(cls, v: str) -> str:
        if not re.match(r"^\d+\.\d+\.\d+$", v):
            raise ValueError("version must be semantic (MAJOR.MINOR.PATCH)")
        return v


class AuthorizationCfg(_Strict):
    authorized_by: str = ""
    reference: str | None = None
    confirmed: bool = False
    statement: str | None = None


class ScopeCfg(_Strict):
    allow_domains: list[str] | None = None
    allow_cidrs: list[str] | None = None
    exclude_domains: list[str] | None = None
    exclude_cidrs: list[str] | None = None
    allow_ports: list[int] | None = None
    include_subdomains: bool | None = None
    mode: str | int | None = None
    max_rps: float | None = Field(None, gt=0, le=50)
    max_concurrency: int | None = Field(None, ge=1, le=16)
    max_requests_per_target: int | None = Field(None, ge=1, le=20000)

    @field_validator("mode")
    @classmethod
    def _mode(cls, v):
        return None if v is None else parse_mode(v)

    @field_validator("allow_domains", "exclude_domains", "allow_cidrs", "exclude_cidrs")
    @classmethod
    def _lists(cls, v):
        if v is not None and (len(v) > 500 or any((not isinstance(x, str)) or not x or len(x) > 255 for x in v)):
            raise ValueError("at most 500 non-empty entries of up to 255 characters")
        return v


class ModulesCfg(_Strict):
    enabled: list[str] | None = None
    disabled: list[str] = Field(default_factory=list)
    settings: dict[str, dict] = Field(default_factory=dict)


class RuleSelector(_Strict):
    """Within one dimension values are alternatives (OR); dimensions combine with AND."""
    ids: list[str] = Field(default_factory=list)          # exact IDs; trailing '*' allowed (prefix)
    tags: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    mitre: list[str] = Field(default_factory=list)
    max_intrusiveness: str | None = None                  # a scope mode name
    max_cost: str | None = None                           # none|low|medium|elevated|laboratory-only

    @field_validator("max_intrusiveness")
    @classmethod
    def _i(cls, v):
        if v is not None and v.upper() not in MODES:
            raise ValueError(f"max_intrusiveness must be one of {sorted(MODES)}")
        return v.upper() if v else v

    @field_validator("max_cost")
    @classmethod
    def _c(cls, v):
        if v is not None and v not in COSTS:
            raise ValueError(f"max_cost must be one of {list(COSTS)}")
        return v

    def is_empty(self) -> bool:
        return not any((self.ids, self.tags, self.domains, self.categories, self.cwe, self.owasp, self.mitre,
                        self.max_intrusiveness, self.max_cost))


class RulesCfg(_Strict):
    include: RuleSelector | None = None
    exclude: RuleSelector | None = None

    @model_validator(mode="after")
    def _ex(self):
        if self.exclude and (self.exclude.max_intrusiveness or self.exclude.max_cost):
            raise ValueError("rules.exclude cannot use max_intrusiveness/max_cost; put limits in rules.include")
        return self


class BudgetsCfg(_Strict):
    max_pages: int | None = None
    max_depth: int | None = None
    max_endpoints: int | None = None
    max_forms: int | None = None
    max_scripts: int | None = None
    max_resources: int | None = None
    max_browser_states: int | None = None
    max_api_operations: int | None = None
    max_requests: int | None = None
    max_sitemaps: int | None = None
    max_response_size: int | None = None
    crawl_concurrency: int | None = None
    request_timeout: float | None = None
    crawl_budget_seconds: float | None = None
    max_duration_seconds: float | None = Field(None, ge=1, le=86400)

    @model_validator(mode="after")
    def _ranges(self):
        for k, (lo, hi) in CRAWL_LIMITS.items():
            v = getattr(self, k, None)
            if v is not None and (isinstance(v, bool) or not lo <= v <= hi):
                raise ValueError(f"{k} must be in [{lo}, {hi}]")
        for k, (lo, hi) in FLOAT_LIMITS.items():
            v = getattr(self, k, None)
            if v is not None and not lo <= v <= hi:
                raise ValueError(f"{k} must be in [{lo}, {hi}]")
        return self


class TargetControl(_Strict):
    include_url_patterns: list[str] = Field(default_factory=list)
    exclude_url_patterns: list[str] = Field(default_factory=list)
    path_prefixes: list[str] = Field(default_factory=list)
    http_methods: list[str] | None = None
    never_submit: list[str] = Field(default_factory=list)
    user_agent: str | None = Field(None, max_length=256)
    crawl_seeds: list[str] = Field(default_factory=list)
    sitemap_seeds: list[str] = Field(default_factory=list)

    @field_validator("http_methods")
    @classmethod
    def _m(cls, v):
        if v is None:
            return v
        up = [x.upper() for x in v]
        bad = [x for x in up if x not in HTTP_METHODS]
        if bad:
            raise ValueError(f"unsupported HTTP methods {bad}")
        return up

    @field_validator("user_agent")
    @classmethod
    def _ua(cls, v):
        if v is not None and any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("user_agent must not contain control characters")
        return v

    @field_validator("include_url_patterns", "exclude_url_patterns", "never_submit")
    @classmethod
    def _pats(cls, v):
        if len(v) > 200:
            raise ValueError("at most 200 patterns")
        for p in v:
            if not p or len(p) > 512 or p.count("*") > 8:
                raise ValueError(f"pattern {p!r} must be 1..512 characters with at most 8 wildcards")
        return v

    @field_validator("path_prefixes", "sitemap_seeds")
    @classmethod
    def _paths(cls, v):
        if any(not p.startswith("/") for p in v):
            raise ValueError("entries must start with '/'")
        return v


class Window(_Strict):
    days: list[str] = Field(default_factory=lambda: list(_DAYS))
    start: str = "00:00"
    end: str = "23:59"
    tz: str = "UTC"

    @model_validator(mode="after")
    def _w(self):
        for d in self.days:
            if d.lower() not in _DAYS:
                raise ValueError(f"unknown day {d!r}")
        self.days = [d.lower() for d in self.days]
        if not _TIME.match(self.start) or not _TIME.match(self.end):
            raise ValueError("start/end must be HH:MM")
        try:
            from zoneinfo import ZoneInfo
            ZoneInfo(self.tz)
        except Exception:
            raise ValueError(f"unknown time zone {self.tz!r}")
        return self


class Blackout(_Strict):
    start: str          # ISO-8601 with offset
    end: str
    reason: str = ""

    @model_validator(mode="after")
    def _b(self):
        from datetime import datetime
        try:
            a, b = datetime.fromisoformat(self.start), datetime.fromisoformat(self.end)
        except ValueError:
            raise ValueError("blackout start/end must be ISO-8601 timestamps")
        if a.tzinfo is None or b.tzinfo is None:
            raise ValueError("blackout timestamps must include a UTC offset")
        if b <= a:
            raise ValueError("blackout end must be after start")
        return self


class ScheduleCfg(_Strict):
    windows: list[Window] = Field(default_factory=list)
    blackouts: list[Blackout] = Field(default_factory=list)


class ScanConfig(_Strict):
    apiVersion: Literal["apex.scan/v1"] = API_VERSION
    kind: Literal["ScanConfig"] = "ScanConfig"
    metadata: Metadata
    extends: list[str] = Field(default_factory=list)
    policy: str | None = None
    target: str | None = None
    project: str | None = None
    engagement: str | None = None
    authorization: AuthorizationCfg | None = None
    scope: ScopeCfg = Field(default_factory=ScopeCfg)
    modules: ModulesCfg = Field(default_factory=ModulesCfg)
    rules: RulesCfg = Field(default_factory=RulesCfg)
    budgets: BudgetsCfg = Field(default_factory=BudgetsCfg)
    target_control: TargetControl = Field(default_factory=TargetControl)
    schedule: ScheduleCfg = Field(default_factory=ScheduleCfg)
    labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("extends")
    @classmethod
    def _ext(cls, v):
        if len(v) > 8:
            raise ValueError("at most 8 parents")
        for e in v:
            if not (e.startswith("builtin:") or e.startswith("saved:") or e.startswith("file:")):
                raise ValueError(f"extends entry {e!r} must start with builtin:, saved: or file:")
        return v

    @field_validator("labels")
    @classmethod
    def _labels(cls, v):
        if len(v) > 50 or any(len(k) > 64 or len(x) > 256 for k, x in v.items()):
            raise ValueError("at most 50 labels (key<=64, value<=256 characters)")
        return v


def json_schema() -> dict:
    s = ScanConfig.model_json_schema()
    s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    s["$id"] = "https://apex.local/schemas/apex-scan-v1.json"
    s["title"] = "APEX scan configuration (apex.scan/v1)"
    return s
