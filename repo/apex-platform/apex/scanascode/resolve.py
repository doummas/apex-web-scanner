"""Layered configuration resolution with narrowing-only inheritance.

Layers are applied parent-first (organization, team, project, engagement).  A
child may only narrow its ancestors: it cannot widen the authorization ceiling
(scope, mode, rate, concurrency, budgets, module set, HTTP methods).  Every
violation is collected and reported with the layer and path responsible; the
resolver never silently clamps a child value.

Policies (presets) are defaults, never ceilings.  Every effective value records
the layer that set it so `apex config explain` can show provenance.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from pydantic import ValidationError

from ..core.registry import REGISTRY
from ..core.scope import Mode, Scope
from ..scanconfig import CRAWL_LIMITS, FLOAT_LIMITS, PROFILE_CRAWL
from . import loader, modules as modreg, presets
from .loader import ConfigError
from .rules_select import excluded_by, matches, unknown_ids
from .schema import API_VERSION, BudgetsCfg, RuleSelector, ScanConfig, Window

MAX_DEPTH = 8
BUDGET_KEYS = tuple(CRAWL_LIMITS) + tuple(FLOAT_LIMITS) + ("max_duration_seconds",)
OFFLINE_MODULES = {"source", "research", "artifacts"}
MODE_NAMES = {int(m): m.name for m in Mode}

# resolver(ref, base_dir) -> raw document dict.  `saved:` refs are looked up in the database.
RefLoader = Callable[[str, Path | None], dict]


@dataclass
class Resolved:
    document: dict                 # canonical effective configuration (no provenance)
    scope: dict                    # kwargs for core.scope.Scope
    target: str | None
    policy: presets.Preset
    modules: list[str]
    options: dict                  # scanner options (budgets + module settings + exclude_tests)
    module_settings: dict[str, dict]
    selected_rules: list[str]
    rule_includes: list[dict]
    rule_excludes: list[dict]
    schedule: dict
    provenance: dict[str, str]
    layers: list[dict]
    notes: list[str]
    warnings: list[str]
    config_hash: str
    exclude_tests: list[str] = field(default_factory=list)

    def build_scope(self) -> Scope:
        return Scope(**self.scope)


# ---------------------------------------------------------------- helpers
def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def sha256(obj) -> str:
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


def _norm(h: str) -> str:
    return h.strip().lower().rstrip(".")


def domain_covered(child: str, parent: str, parent_subdomains: bool) -> bool:
    c, p = _norm(child), _norm(parent)
    if c == p:
        return True
    c0 = c[2:] if c.startswith("*.") else c
    if p.startswith("*."):
        b = p[2:]
        return c0.endswith("." + b)
    return parent_subdomains and (c0 == p or c0.endswith("." + p))


def cidr_covered(child: str, parent: str) -> bool:
    try:
        c, p = ipaddress.ip_network(child, strict=False), ipaddress.ip_network(parent, strict=False)
    except ValueError:
        return False
    return c.version == p.version and c.subnet_of(p)


def _union(a: list | None, b: list | None) -> list:
    out = list(a or [])
    for x in b or []:
        if x not in out:
            out.append(x)
    return out


# ---------------------------------------------------------------- loading
def load_layers(doc: dict, ref_loader: RefLoader | None = None, base_dir: Path | None = None,
                _stack: tuple = ()) -> list[tuple[str, ScanConfig, dict]]:
    """Return [(layer_name, config, raw)] ordered parent-first, ending with `doc`."""
    cfg = parse(doc)
    name = cfg.metadata.id
    if name in _stack:
        raise ConfigError(f"extends cycle: {' -> '.join(_stack + (name,))}")
    if len(_stack) >= MAX_DEPTH:
        raise ConfigError(f"extends chain deeper than {MAX_DEPTH}")
    layers: list[tuple[str, ScanConfig, dict]] = []
    for ref in cfg.extends:
        if ref.startswith("builtin:"):
            pid = ref.split(":", 1)[1]
            try:
                presets.get(pid)
            except KeyError as e:
                raise ConfigError(str(e))
            parent_doc = {"apiVersion": API_VERSION, "kind": "ScanConfig",
                          "metadata": {"id": f"builtin-{pid}", "name": pid, "owner": "apex"}, "policy": pid}
        else:
            if ref_loader is None:
                raise ConfigError(f"extends {ref!r} cannot be resolved in this context")
            parent_doc = ref_loader(ref, base_dir)
        layers += load_layers(parent_doc, ref_loader, base_dir, _stack + (name,))
    layers.append((name, cfg, doc))
    return layers


def parse(doc: dict) -> ScanConfig:
    try:
        return ScanConfig.model_validate(doc)
    except ValidationError as e:
        raise ConfigError([f"{'.'.join(str(x) for x in err['loc']) or '<root>'}: {err['msg']}" for err in e.errors()])


# ---------------------------------------------------------------- resolution
class _State:
    def __init__(self) -> None:
        self.scope: dict = {}
        self.budgets: dict = {}
        self.enabled: list[str] | None = None
        self.disabled: list[str] = []
        self.settings: dict[str, dict] = {}
        self.includes: list[tuple[str, RuleSelector]] = []
        self.excludes: list[tuple[str, RuleSelector]] = []
        self.tc: dict = {"include_url_patterns": None, "exclude_url_patterns": [], "path_prefixes": None,
                         "http_methods": None, "never_submit": [], "user_agent": None, "crawl_seeds": [],
                         "sitemap_seeds": []}
        self.windows: list[tuple[str, list[Window]]] = []
        self.blackouts: list[dict] = []
        self.auth: dict | None = None
        self.target: str | None = None
        self.policy: str | None = None
        self.project = self.engagement = None
        self.prov: dict[str, str] = {}
        self.violations: list[str] = []
        self.notes: list[str] = []

    def bad(self, layer: str, path: str, msg: str) -> None:
        self.violations.append(f"[{layer}] {path}: {msg}")


def _apply(st: _State, layer: str, cfg: ScanConfig) -> None:
    S = cfg.scope
    sc = st.scope
    # --- scope lists: allow = must be covered by parent ---
    parent_sub = bool(sc.get("include_subdomains"))
    if S.include_subdomains is not None:
        if S.include_subdomains and "allow_domains" in sc and not sc.get("include_subdomains"):
            st.bad(layer, "scope.include_subdomains", "cannot enable subdomain inheritance that the ancestor did not grant")
        sc["include_subdomains"] = S.include_subdomains
        st.prov["scope.include_subdomains"] = layer
    if S.allow_domains is not None:
        if "allow_domains" in sc:
            for d in S.allow_domains:
                if not any(domain_covered(d, p, parent_sub) for p in sc["allow_domains"]):
                    st.bad(layer, "scope.allow_domains", f"{d!r} is not covered by the parent allow list {sc['allow_domains']}")
        sc["allow_domains"] = list(S.allow_domains)
        st.prov["scope.allow_domains"] = layer
    if S.allow_cidrs is not None:
        if "allow_cidrs" in sc:
            for c in S.allow_cidrs:
                if not any(cidr_covered(c, p) for p in sc["allow_cidrs"]):
                    st.bad(layer, "scope.allow_cidrs", f"{c!r} is not inside the parent allow list {sc['allow_cidrs']}")
        sc["allow_cidrs"] = list(S.allow_cidrs)
        st.prov["scope.allow_cidrs"] = layer
    for k in ("exclude_domains", "exclude_cidrs"):
        v = getattr(S, k)
        if v:
            sc[k] = _union(sc.get(k), v)
            st.prov[f"scope.{k}"] = layer
    if S.allow_ports is not None:
        if sc.get("allow_ports") is not None and not set(S.allow_ports) <= set(sc["allow_ports"]):
            st.bad(layer, "scope.allow_ports", f"ports {sorted(set(S.allow_ports) - set(sc['allow_ports']))} are outside the parent allow list")
        sc["allow_ports"] = list(S.allow_ports)
        st.prov["scope.allow_ports"] = layer
    for k in ("mode", "max_rps", "max_concurrency", "max_requests_per_target"):
        v = getattr(S, k)
        if v is None:
            continue
        if k in sc and v > sc[k]:
            shown = (MODE_NAMES[v], MODE_NAMES[sc[k]]) if k == "mode" else (v, sc[k])
            st.bad(layer, f"scope.{k}", f"{shown[0]} exceeds the parent ceiling {shown[1]}")
        sc[k] = v
        st.prov[f"scope.{k}"] = layer
    # --- budgets ---
    for k in BUDGET_KEYS:
        v = getattr(cfg.budgets, k, None)
        if v is None:
            continue
        if k in st.budgets and v > st.budgets[k]:
            st.bad(layer, f"budgets.{k}", f"{v} exceeds the parent ceiling {st.budgets[k]}")
        st.budgets[k] = v
        st.prov[f"budgets.{k}"] = layer
    # --- modules ---
    M = cfg.modules
    if M.enabled is not None:
        unknown = [m for m in M.enabled if m not in modreg.MODULE_INFO]
        if unknown:
            st.bad(layer, "modules.enabled", f"unknown modules {unknown}")
        if st.enabled is not None:
            extra = [m for m in M.enabled if m not in st.enabled]
            if extra:
                st.bad(layer, "modules.enabled", f"modules {extra} are not enabled by the parent")
        st.enabled = list(dict.fromkeys(M.enabled))
        st.prov["modules.enabled"] = layer
    if M.disabled:
        unknown = [m for m in M.disabled if m not in modreg.MODULE_INFO]
        if unknown:
            st.bad(layer, "modules.disabled", f"unknown modules {unknown}")
        st.disabled = _union(st.disabled, M.disabled)
        st.prov["modules.disabled"] = layer
    for mid, vals in M.settings.items():
        if mid not in modreg.MODULE_INFO:
            st.bad(layer, f"modules.settings.{mid}", "unknown module")
            continue
        idx = modreg.setting_index(mid)
        for key, raw in vals.items():
            spec = idx.get(key)
            path = f"modules.settings.{mid}.{key}"
            if spec is None:
                st.bad(layer, path, f"unknown setting; valid: {sorted(idx) or 'none (module has no settings)'}")
                continue
            try:
                val = spec.validate(raw)
            except ValueError as e:
                st.bad(layer, path, str(e))
                continue
            prev = st.settings.get(mid, {}).get(key)
            if prev is not None:
                if spec.narrowing == "max" and val > prev:
                    st.bad(layer, path, f"{val} exceeds the parent ceiling {prev}")
                elif spec.narrowing == "subset" and not set(val) <= set(prev):
                    st.bad(layer, path, "must be a subset of the parent value")
            st.settings.setdefault(mid, {})[key] = val
            st.prov[path] = layer
    # --- rules (layered: AND for includes, union for excludes) ---
    if cfg.rules.include and not cfg.rules.include.is_empty():
        st.includes.append((layer, cfg.rules.include))
        st.prov["rules.include"] = layer
    if cfg.rules.exclude and not cfg.rules.exclude.is_empty():
        st.excludes.append((layer, cfg.rules.exclude))
        st.prov["rules.exclude"] = layer
    # --- target control ---
    T, tc = cfg.target_control, st.tc
    if T.include_url_patterns:
        if tc["include_url_patterns"] is not None:
            for p in T.include_url_patterns:
                if p not in tc["include_url_patterns"]:
                    st.bad(layer, "target_control.include_url_patterns", f"{p!r} cannot be proven narrower than the parent patterns; repeat a parent pattern or use exclude_url_patterns")
        tc["include_url_patterns"] = list(T.include_url_patterns)
        st.prov["target_control.include_url_patterns"] = layer
    if T.path_prefixes:
        if tc["path_prefixes"] is not None:
            for p in T.path_prefixes:
                if not any(p == q or p.startswith(q.rstrip("/") + "/") or q == "/" for q in tc["path_prefixes"]):
                    st.bad(layer, "target_control.path_prefixes", f"{p!r} is not under a parent prefix {tc['path_prefixes']}")
        tc["path_prefixes"] = list(T.path_prefixes)
        st.prov["target_control.path_prefixes"] = layer
    for k in ("exclude_url_patterns", "never_submit", "crawl_seeds", "sitemap_seeds"):
        v = getattr(T, k)
        if v:
            tc[k] = _union(tc[k], v)
            st.prov[f"target_control.{k}"] = layer
    if T.http_methods is not None:
        if tc["http_methods"] is not None and not set(T.http_methods) <= set(tc["http_methods"]):
            st.bad(layer, "target_control.http_methods", f"{sorted(set(T.http_methods) - set(tc['http_methods']))} not permitted by the parent")
        tc["http_methods"] = list(T.http_methods)
        st.prov["target_control.http_methods"] = layer
    if T.user_agent:
        tc["user_agent"] = T.user_agent
        st.prov["target_control.user_agent"] = layer
    # --- schedule ---
    if cfg.schedule.windows:
        st.windows.append((layer, list(cfg.schedule.windows)))
        st.prov["schedule.windows"] = layer
    if cfg.schedule.blackouts:
        st.blackouts += [b.model_dump() | {"layer": layer} for b in cfg.schedule.blackouts]
        st.prov["schedule.blackouts"] = layer
    # --- overrides ---
    if cfg.authorization is not None:
        st.auth = cfg.authorization.model_dump(exclude_none=True)
        st.prov["authorization"] = layer
    for k in ("target", "project", "engagement"):
        v = getattr(cfg, k)
        if v is not None:
            setattr(st, k, v)
            st.prov[k] = layer
    if cfg.policy is not None:
        st.policy = cfg.policy
        st.prov["policy"] = layer


def resolve(doc: dict, ref_loader: RefLoader | None = None, base_dir: Path | None = None,
            overrides: dict | None = None) -> Resolved:
    """Resolve a document and its ancestry. Raises ConfigError listing every problem."""
    from .. import catalogue
    catalogue.load()
    layers = load_layers(doc, ref_loader, base_dir)
    st = _State()
    layer_info = []
    for name, cfg, raw in layers:
        _apply(st, name, cfg)
        layer_info.append({"id": name, "level": cfg.metadata.level, "name": cfg.metadata.name,
                           "owner": cfg.metadata.owner, "version": cfg.metadata.version, "sha256": sha256(raw)})
    problems = list(st.violations)

    # ---- policy ----
    pid = st.policy or "standard"
    try:
        preset = presets.get(pid)
    except KeyError as e:
        raise ConfigError(problems + [str(e)])
    if st.policy is None:
        st.notes.append("No policy set; defaulting to the 'standard' policy.")

    # ---- mode ----
    req_mode = int(Mode[preset.required_mode])
    if "mode" not in st.scope:
        st.scope["mode"] = req_mode
        st.prov["scope.mode"] = f"policy:{preset.id}"
        st.notes.append(f"scope.mode not set; defaulted to {preset.required_mode}, the minimum mode policy '{preset.id}' needs.")
    elif st.scope["mode"] < req_mode:
        problems.append(f"policy '{preset.id}' requires mode {preset.required_mode} but the effective scope.mode is {MODE_NAMES[st.scope['mode']]}")

    # ---- modules ----
    explicit = st.enabled is not None
    base = list(st.enabled) if explicit else list(preset.modules)
    if not explicit:
        st.prov["modules.enabled"] = f"policy:{preset.id}"
    chosen = [m for m in base if m not in st.disabled]
    dropped = [m for m in base if m in st.disabled]
    if dropped:
        st.notes.append(f"Modules {dropped} are disabled by configuration.")
    from ..scanner import MODULES
    for m in list(chosen):
        if m not in MODULES:
            problems.append(f"module {m!r} is not available in the scanner")
            chosen.remove(m)
    changed = True
    while changed:
        changed = False
        for m in list(chosen):
            for dep in MODULES[m].depends_on:
                if dep not in chosen:
                    if dep in st.disabled or (st.enabled is not None and dep not in st.enabled):
                        problems.append(f"module {m!r} requires {dep!r}, which is disabled or not permitted by an ancestor")
                        chosen.remove(m)
                    else:
                        chosen.append(dep)
                        st.notes.append(f"Module {dep!r} added because {m!r} requires it.")
                    changed = True
                    break
            if changed:
                break
    order = _topo(chosen, MODULES)

    # ---- scope object ----
    sc = dict(st.scope)
    tc = st.tc
    sc.setdefault("max_rps", 5.0)
    sc.setdefault("max_concurrency", 4)
    sc.setdefault("max_requests_per_target", 2000)
    if tc["include_url_patterns"]:
        sc["include_url_patterns"] = tc["include_url_patterns"]
    if tc["exclude_url_patterns"]:
        sc["exclude_url_patterns"] = tc["exclude_url_patterns"]
    if tc["path_prefixes"]:
        sc["path_prefixes"] = tc["path_prefixes"]
    if tc["http_methods"] is not None:
        sc["allow_methods"] = tc["http_methods"]
    if tc["never_submit"]:
        sc["never_submit"] = tc["never_submit"]
    if st.auth:
        sc["authorization"] = st.auth
    try:
        scope_obj = Scope(**sc)
    except Exception as e:
        problems.append(f"scope: {str(e).splitlines()[0] if str(e) else e}")
        scope_obj = None

    target = (overrides or {}).get("target") or st.target
    offline_only = bool(order) and set(order) <= OFFLINE_MODULES
    if scope_obj is not None and target and not offline_only:
        try:
            scope_obj.check_url(target)
        except Exception as e:
            problems.append(f"target: {e}")
    elif not target and not offline_only:
        problems.append("target is required for modules that send network requests")
    if scope_obj is not None:
        for seed in tc["crawl_seeds"]:
            try:
                scope_obj.check_url(seed)
            except Exception as e:
                problems.append(f"target_control.crawl_seeds: {e}")

    # ---- rules ----
    all_defs = [t for t in REGISTRY.tests.values() if t.implemented]
    sels = [s for _, s in st.includes] + [s for _, s in st.excludes]
    unk = unknown_ids(sels)
    if unk:
        problems.append(f"rules: unknown rule IDs {unk}")
    selected = [t.id for t in all_defs
                if all(matches(s, t) for _, s in st.includes) and not any(excluded_by(s, t) for _, s in st.excludes)]
    # preset-level rule filter acts as a default include when no layer filtered
    if preset.rule_include and not st.includes:
        sel = RuleSelector(**preset.rule_include)
        selected = [t.id for t in all_defs if matches(sel, t)]
    filtered = bool(st.includes or st.excludes or preset.rule_include)
    exclude_tests = sorted({t.id for t in all_defs} - set(selected)) if filtered else []

    # ---- options ----
    options: dict = {}
    crawl_profile = preset.crawl_profile if preset.crawl_profile in PROFILE_CRAWL else "standard"
    options["_crawl_profile"] = crawl_profile
    defaults = dict(PROFILE_CRAWL[crawl_profile]) | dict(preset.budgets)
    for k in BUDGET_KEYS:
        if k in st.budgets:
            options[k] = st.budgets[k]
        elif k in defaults:
            options[k] = defaults[k]
    # module settings that alias budgets: stricter value wins, noted
    for mid, vals in st.settings.items():
        for k, v in vals.items():
            if k in options and isinstance(v, (int, float)) and not isinstance(v, bool):
                if k in st.budgets and v != st.budgets[k]:
                    st.notes.append(f"{k}: module setting {mid}.{k}={v} and budgets.{k}={st.budgets[k]} both set; the lower value is used.")
                    v = min(v, st.budgets[k])
            options[k] = v
    options.pop("max_duration_seconds", None)
    if "max_duration_seconds" in st.budgets:
        options["max_duration_seconds"] = st.budgets["max_duration_seconds"]
    elif "max_duration_seconds" in preset.budgets:
        options["max_duration_seconds"] = preset.budgets["max_duration_seconds"]
    if tc["user_agent"]:
        options["user_agent"] = tc["user_agent"]
    if tc["sitemap_seeds"]:
        options["sitemap_paths"] = tc["sitemap_seeds"][:50]
    if exclude_tests:
        options["exclude_tests"] = exclude_tests
    if (overrides or {}).get("options"):
        # operator-supplied runtime inputs (e.g. source_paths) -- recorded, never widen scope
        options.update(overrides["options"])

    warnings: list[str] = []
    for r in preset.requires:
        if r not in options:
            warnings.append(f"policy '{preset.id}' expects input '{r}', which is not provided; dependent tests will be skipped")
    if problems:
        raise ConfigError(problems)

    schedule = {"windows": [{"layer": n, "windows": [w.model_dump() for w in ws]} for n, ws in st.windows],
                "blackouts": st.blackouts, "max_duration_seconds": options.get("max_duration_seconds")}
    doc_eff = {
        "apiVersion": API_VERSION, "kind": "ScanConfig", "target": target, "policy": preset.id,
        "project": st.project, "engagement": st.engagement,
        "scope": {k: v for k, v in scope_obj.model_dump(mode="json").items() if k != "authorization"},
        "modules": order, "module_settings": st.settings,
        "rules": {"includes": [s.model_dump(exclude_defaults=True) for _, s in st.includes],
                  "excludes": [s.model_dump(exclude_defaults=True) for _, s in st.excludes]},
        "options": {k: v for k, v in options.items() if k not in ("exclude_tests",)},
        "target_control": {k: v for k, v in tc.items() if v},
        "schedule": schedule,
    }
    chash = sha256({"effective": doc_eff, "layers": [l["sha256"] for l in layer_info], "selected_rules": selected})
    return Resolved(document=doc_eff, scope=scope_obj.model_dump(mode="json") | {"mode": int(scope_obj.mode)}, target=target,
                    policy=preset, modules=order, options=options, module_settings=st.settings,
                    selected_rules=sorted(selected), rule_includes=[s.model_dump(exclude_defaults=True) for _, s in st.includes],
                    rule_excludes=[s.model_dump(exclude_defaults=True) for _, s in st.excludes],
                    schedule=schedule, provenance=st.prov, layers=layer_info, notes=st.notes,
                    warnings=warnings, config_hash=chash, exclude_tests=exclude_tests)


def _topo(names: list[str], MODULES) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    s = set(names)

    def visit(n: str) -> None:
        if n in seen:
            return
        seen.add(n)
        for d in MODULES[n].depends_on + MODULES[n].optional_deps:
            if d in s:
                visit(d)
        out.append(n)
    for n in names:
        visit(n)
    return out


def explain(r: Resolved) -> list[dict]:
    """Flat list of effective values with the layer that set them."""
    rows = []
    sc = r.scope
    for k in ("allow_domains", "allow_cidrs", "exclude_domains", "exclude_cidrs", "allow_ports", "include_subdomains",
              "mode", "max_rps", "max_concurrency", "max_requests_per_target"):
        v = sc.get(k)
        if k == "mode":
            v = MODE_NAMES.get(v, v)
        rows.append({"path": f"scope.{k}", "value": v, "source": r.provenance.get(f"scope.{k}", "default")})
    rows.append({"path": "policy", "value": r.policy.id, "source": r.provenance.get("policy", "default")})
    rows.append({"path": "target", "value": r.target, "source": r.provenance.get("target", "unset")})
    rows.append({"path": "modules", "value": r.modules, "source": r.provenance.get("modules.enabled", "default")})
    for k, v in sorted(r.options.items()):
        if k in ("exclude_tests", "_crawl_profile"):
            continue
        rows.append({"path": f"options.{k}", "value": v,
                     "source": r.provenance.get(f"budgets.{k}") or next((p for pk, p in r.provenance.items() if pk.endswith("." + k) and pk.startswith("modules.settings")), f"policy:{r.policy.id}")})
    rows.append({"path": "rules.selected", "value": f"{len(r.selected_rules)} of {sum(1 for t in REGISTRY.tests.values() if t.implemented)} implemented rules",
                 "source": r.provenance.get("rules.include") or r.provenance.get("rules.exclude") or "default (all)"})
    for k, v in sorted(r.document.get("target_control", {}).items()):
        rows.append({"path": f"target_control.{k}", "value": v, "source": r.provenance.get(f"target_control.{k}", "default")})
    return rows
