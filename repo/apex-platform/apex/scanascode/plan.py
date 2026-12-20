"""Dry-run planner.  Generates NO network traffic.

The planner works only from the resolved configuration and the static
registry: it never constructs an HTTP client, resolves DNS or opens a socket.
It therefore cannot know what a crawl will find; rules that depend on observed
asset types are reported as conditional, with the reason.
"""
from __future__ import annotations

from .. import __version__
from ..core.registry import REGISTRY, REGISTRY_VERSION
from ..core.scope import Mode
from . import modmap, modules as modreg, timewin
from .resolve import Resolved, sha256
from .rules_select import cost, tags

NET_FREE_NOTE = "Planning is a pure computation over the configuration and static registry; no request, DNS lookup or socket is created."


def _module_requests(r: Resolved, mid: str) -> dict:
    o = r.options
    ceiling = r.scope["max_requests_per_target"]
    if mid == "crawl":
        cap = min(o.get("max_requests", ceiling), ceiling)
        return {"cap": cap, "basis": "options.max_requests bounded by scope.max_requests_per_target"}
    if mid == "ports":
        ports = o.get("ports")
        return {"cap": len(ports) if ports else None, "unit": "TCP connection attempts (not HTTP)",
                "basis": "explicit port list" if ports else "no ports configured; the module uses its built-in bounded default"}
    if mid in ("dns",):
        return {"cap": None, "unit": "DNS queries (not HTTP)", "basis": "a small fixed set of record lookups for the target host"}
    if mid in ("source", "research", "artifacts", "appmap", "edge_research"):
        return {"cap": 0, "basis": "offline or derived module; sends no HTTP requests" if mid != "edge_research" else "loopback-only laboratory traffic"}
    if mid == "api":
        n = o.get("max_api_operations")
        return {"cap": None, "basis": f"inspects at most {n} API operations; HTTP volume bounded only by the shared per-target budget"}
    return {"cap": None, "basis": "no module-specific cap; bounded by the shared per-target request budget"}


def build(r: Resolved, now=None) -> dict:
    from .. import catalogue
    catalogue.load()
    scope_mode = Mode(r.scope["mode"])
    scope_obj = r.build_scope()
    selected_modules = set(r.modules)
    selected_rule_ids = set(r.selected_rules)
    rmods = modmap.rule_modules()
    options = r.options
    have_ids = bool(options.get("identities"))
    have_art = bool(options.get("artifacts"))
    have_src = bool(options.get("source_paths"))

    rules = []
    counts: dict[str, int] = {}
    for t in sorted(REGISTRY.tests.values(), key=lambda x: (x.domain, x.id)):
        cands = rmods.get(t.id, ())
        active = [m for m in cands if m in selected_modules]
        reasons: list[str] = []
        if not t.implemented:
            decision = "unavailable"; reasons.append("No implementation is registered; this is a coverage gap.")
        elif t.id not in selected_rule_ids:
            decision = "skipped_by_rule_selection"; reasons.append("Excluded by the effective rule selection (rules.include / rules.exclude).")
        elif not cands:
            decision = "skipped_no_module"; reasons.append("No execution module references this rule; it cannot run in this release.")
        elif not active:
            decision = "skipped_module_not_selected"; reasons.append(f"Only runs in module(s) {', '.join(cands)}, none of which is selected.")
        elif not scope_obj.allows(t.mode):
            decision = "blocked_by_mode"
            reasons.append("LAB_ONLY rules never run outside a LAB_ONLY scope." if t.mode == Mode.LAB_ONLY
                           else f"Requires mode {t.mode.name}; effective scope mode is {scope_mode.name}.")
        else:
            decision = "will_attempt"
            reasons.append(f"Selected via module(s): {', '.join(active)}.")
            if any(m == "artifacts" for m in active) and not have_art:
                decision = "needs_operator_input"; reasons.append("Offline reviewer needs an artifact mapping, which is not provided.")
            elif any(m in ("source", "research") for m in active) and not have_src and set(active) <= {"source", "research"}:
                decision = "needs_operator_input"; reasons.append("Requires source_paths, which are not provided.")
            elif "identity" in (t.preconditions or "").lower() and not have_ids:
                decision = "needs_operator_input"; reasons.append("Requires operator-supplied test identities, which are not provided.")
            elif t.asset_types:
                reasons.append(f"Conditional: dispatches only if asset type(s) {', '.join(t.asset_types)} are observed during the scan.")
        counts[decision] = counts.get(decision, 0) + 1
        rules.append({"id": t.id, "name": t.name, "domain": t.domain, "category": t.category, "mode": t.mode.name,
                      "cost": cost(t), "cwe": t.cwe, "owasp": t.owasp, "tags": sorted(tags(t)),
                      "modules": list(cands), "decision": decision, "reasons": reasons,
                      "rule_version": t.rule_version})

    mods = []
    for i, m in enumerate(r.modules, 1):
        info = modreg.get(m)
        mr = [x["id"] for x in rules if m in x["modules"] and x["decision"] in ("will_attempt", "needs_operator_input", "blocked_by_mode")]
        mods.append({"order": i, "id": m, "name": info.name, "status": info.status, "kind": info.kind,
                     "settings": r.module_settings.get(m, {}), "inputs_required": list(info.inputs),
                     "candidate_rules": len(mr), "requests": _module_requests(r, m),
                     "limitations": list(info.limitations)})
    not_selected = [{"id": m, "reason": "disabled by configuration" if m in r.document.get("modules_disabled", []) else "not part of the effective module set"}
                    for m in modreg.MODULE_INFO if m not in selected_modules]

    ceiling = r.scope["max_requests_per_target"]
    rps = r.scope["max_rps"]
    net_modules = [m for m in r.modules if m not in ("source", "research", "artifacts", "appmap")]
    sched = timewin.evaluate(r.schedule, now) if (r.schedule["windows"] or r.schedule["blackouts"]) else {"allowed": True, "reasons": [], "evaluated_at": None}
    warnings = list(r.warnings)
    if not sched["allowed"]:
        warnings.append("Launch would be refused now: " + "; ".join(sched["reasons"]))
    blocked = [x for x in rules if x["decision"] in ("blocked_by_mode",)]
    plan = {
        "schema": "apex-plan/2",
        "network_traffic": "none",
        "network_note": NET_FREE_NOTE,
        "tool_version": __version__, "registry_version": REGISTRY_VERSION,
        "config_hash": r.config_hash, "policy": r.policy.id, "target": r.target,
        "layers": r.layers,
        "scope": {"mode": scope_mode.name, "allow_domains": r.scope["allow_domains"], "allow_cidrs": r.scope["allow_cidrs"],
                  "exclude_domains": r.scope["exclude_domains"], "exclude_cidrs": r.scope["exclude_cidrs"],
                  "allow_ports": r.scope["allow_ports"], "max_rps": rps, "max_concurrency": r.scope["max_concurrency"],
                  "max_requests_per_target": ceiling,
                  "restrictions": {k: r.scope.get(k) for k in ("include_url_patterns", "exclude_url_patterns", "path_prefixes", "allow_methods", "never_submit") if r.scope.get(k)}},
        "modules": mods, "modules_not_selected": not_selected,
        "rules": rules, "rule_summary": {"total": len(rules), "decisions": counts},
        "blocked_tests": blocked,
        "expected_requests": {
            "hard_ceiling": ceiling if net_modules else 0,
            "ceiling_basis": "scope.max_requests_per_target; enforced per target by the shared request budget",
            "note": "Actual request counts depend on what is discovered. These are ceilings and caps, not predictions.",
        },
        "resources": {
            "max_rps": rps, "max_concurrency": r.scope["max_concurrency"],
            "min_seconds_to_exhaust_ceiling": round(ceiling / rps, 1) if net_modules else 0,
            "duration_budget_seconds": r.schedule.get("max_duration_seconds"),
            "crawl_budget_seconds": options.get("crawl_budget_seconds") if "crawl" in r.modules else None,
            "memory": "not estimated; per-scan memory is not predicted by the planner",
        },
        "schedule": {"configured": bool(r.schedule["windows"] or r.schedule["blackouts"]), **sched},
        "notes": r.notes, "warnings": warnings,
    }
    plan["plan_hash"] = sha256({k: v for k, v in plan.items() if k not in ("schedule",)})
    return plan
