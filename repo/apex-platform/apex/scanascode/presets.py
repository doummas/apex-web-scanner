"""Built-in scan policies.

Policies are defaults, not ceilings: they supply the module set, assessment mode
and budget defaults for values a configuration does not set.  Policies for the
legacy profiles (web, recon, full, ...) are generated from `scanner.PROFILES`
so the existing module sets stay authoritative and cannot drift.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from ..core.scope import Mode


@dataclass(frozen=True)
class Preset:
    id: str
    name: str
    description: str
    modules: tuple[str, ...]
    required_mode: str = ""       # lowest scope mode the policy needs to be meaningful
    crawl_profile: str = "standard"        # source of budget defaults
    budgets: dict = field(default_factory=dict)
    rule_include: dict | None = None
    requires: tuple[str, ...] = ()
    owner: str = "apex"
    version: str = "1.0.0"
    notes: str = ""
    legacy: bool = False


def _legacy() -> dict[str, Preset]:
    from ..scanner import PROFILES
    from ..scanconfig import PROFILE_CRAWL
    desc = {
        "passive": "DNS observations only.", "recon": "DNS, HTTP, TLS and bounded port checks.",
        "web": "Crawl, HTTP, TLS, DNS, JavaScript, API documents and web checks.",
        "wordpress": "Web assessment plus WordPress inventory and intelligence correlation.",
        "full": "The broadest registered module set; still bounded by scope and budgets.",
        "source": "Offline source and artifact review.", "research": "Hypothesis generation over local source.",
        "nuclei": "Nuclei adapter under APEX scope controls.", "edge": "Loopback-only edge-case laboratory.",
        "active": "Web assessment with bounded active verification.",
        "quick": "Fast crawl and web checks.", "standard": "Balanced web assessment.",
        "deep": "Adds active verification, ports, API authorization and WordPress.",
        "comprehensive": "Deepest bounded profile including source and artifact review.",
    }
    req = {"edge": "LAB_ONLY", "source": "PASSIVE"}
    out = {}
    for pid, mods in PROFILES.items():
        out[pid] = Preset(pid, pid.replace("_", " ").title(), desc.get(pid, pid), tuple(mods),
                          req.get(pid, ""), pid if pid in PROFILE_CRAWL else "standard",
                          notes="Legacy profile; module set is defined by scanner.PROFILES.", legacy=True)
    return out


def _new() -> dict[str, Preset]:
    P = Preset
    return {p.id: p for p in [
        P("ci-fast", "CI fast", "Short, bounded web checks suitable for pull-request pipelines.",
          ("http", "tls", "crawl", "web_checks"), "", "quick",
          {"max_pages": 10, "max_depth": 2, "max_requests": 120, "max_duration_seconds": 300},
          notes="Deterministic and bounded; not a substitute for a full assessment."),
        P("compliance-mapping", "Compliance mapping", "Evidence collection for control mapping: headers, TLS, DNS posture and offline configuration review.",
          ("dns", "http", "tls", "crawl", "web_checks", "artifacts"), "", "standard",
          notes="Maps findings to frameworks; does not establish regulatory compliance. Controls not assessed are listed in the report."),
        P("api-only", "API only", "API discovery, schema-aware checks and (with test identities) authorization comparison.",
          ("http", "crawl", "js", "api", "api_authz"), "", "standard",
          {"max_pages": 50}, notes="api_authz needs operator-supplied synthetic identities; skipped without them."),
        P("wordpress-assessment", "WordPress", "WordPress detection, inventory and intelligence correlation with supporting web checks.",
          ("dns", "http", "tls", "crawl", "web_checks", "wordpress"), "", "wordpress"),
        P("source-only", "Source only", "Offline source and artifact review. Never opens the network.",
          ("source", "artifacts"), "PASSIVE", "standard", requires=("source_paths",)),
        P("network-only", "Network only", "DNS, TLS, bounded TCP ports and service exposure observations.",
          ("dns", "tls", "ports", "services"), "", "quick"),
        P("cloud-review", "Cloud review (offline)", "Offline review of supplied cloud and infrastructure-as-code exports.",
          ("artifacts", "source"), "PASSIVE", "standard", requires=("artifacts",),
          notes="Offline evidence only. Authenticated read-only cloud APIs are not implemented in this release."),
        P("passive-only", "Passive only", "DNS observations; no request is sent to the target web application.",
          ("dns",), "", "quick"),
        P("research-lab", "Research laboratory", "Loopback-only research and edge-case experiments in an isolated laboratory.",
          ("research", "edge_research"), "LAB_ONLY", "quick", requires=("source_paths",),
          notes="Refuses non-loopback targets."),
        P("custom", "Custom", "No modules selected: choose modules explicitly in the configuration.",
          (), "", "standard"),
    ]}


def derive_required_mode(modules) -> str:
    """Highest mode among the rules these modules can run, ignoring LAB_ONLY and AUTHENTICATED_AUDIT.

    Authenticated-audit rules need an explicit higher scope; they appear as blocked in the plan
    instead of silently raising the default.  Derived from the registry, never hand-maintained.
    """
    from .. import catalogue
    from ..core.registry import REGISTRY
    from . import modmap
    catalogue.load()
    mr = modmap.module_rules()
    top = Mode.PASSIVE
    for m in modules:
        for rid in mr.get(m, ()):
            md = REGISTRY.tests[rid].mode
            if md not in (Mode.LAB_ONLY, Mode.AUTHENTICATED_AUDIT) and md > top:
                top = md
    return top.name


_cache: dict[str, Preset] | None = None


def all_presets() -> dict[str, Preset]:
    global _cache
    if _cache is None:
        d = _legacy()
        d.update(_new())
        _cache = {k: replace(v, required_mode=v.required_mode or derive_required_mode(v.modules)) for k, v in d.items()}
    return _cache


def get(pid: str) -> Preset:
    try:
        return all_presets()[pid]
    except KeyError:
        raise KeyError(f"unknown policy {pid!r}; choose from {sorted(all_presets())}")


def as_dict(p: Preset) -> dict:
    return {"id": p.id, "name": p.name, "description": p.description, "modules": list(p.modules),
            "required_mode": p.required_mode, "crawl_profile": p.crawl_profile, "budgets": dict(p.budgets),
            "requires": list(p.requires), "owner": p.owner, "version": p.version, "notes": p.notes,
            "legacy": p.legacy}
