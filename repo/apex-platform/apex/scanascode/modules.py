"""Module metadata and typed per-module settings schemas.

This is the single declaration of what each execution module accepts.  The
scan-as-code resolver validates against it, the CLI prints it
(`apex module settings <id>`), and the dashboard renders its forms from it
(`GET /api/modules/{id}/settings`), so the three surfaces cannot drift.

Settings map onto the existing validated option keys used by `scanner.run_scan`.
Nothing here widens scope: settings can only tune bounded limits.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

from ..scanconfig import CRAWL_LIMITS, FLOAT_LIMITS, PROFILE_CRAWL


@dataclass(frozen=True)
class Setting:
    key: str                       # option key consumed by the scanner
    type: str                      # integer | number | boolean | string | string_list | integer_list
    description: str
    default: Any = None            # None => profile default / unset
    minimum: float | None = None
    maximum: float | None = None
    narrowing: str = "max"         # max: child <= parent | subset: child subset of parent | override
    local_only: bool = False       # needs server-side paths; refused from the API/dashboard
    unit: str = ""

    def validate(self, value: Any) -> Any:
        t = self.type
        if t == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{self.key} must be an integer")
            self._range(value)
            return value
        if t == "number":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{self.key} must be a number")
            self._range(float(value))
            return float(value)
        if t == "boolean":
            if not isinstance(value, bool):
                raise ValueError(f"{self.key} must be true or false")
            return value
        if t == "string":
            if not isinstance(value, str) or len(value) > 2048:
                raise ValueError(f"{self.key} must be a string of at most 2048 characters")
            return value
        if t == "string_list":
            if not isinstance(value, list) or len(value) > 500 or any(not isinstance(x, str) or not x or len(x) > 2048 for x in value):
                raise ValueError(f"{self.key} must be a list of at most 500 non-empty strings")
            return list(value)
        if t == "integer_list":
            if not isinstance(value, list) or len(value) > 1000 or any(isinstance(x, bool) or not isinstance(x, int) or not 1 <= x <= 65535 for x in value):
                raise ValueError(f"{self.key} must be a list of at most 1000 ports (1-65535)")
            return list(value)
        raise ValueError(f"unsupported setting type {t}")

    def _range(self, v: float) -> None:
        if self.minimum is not None and v < self.minimum or self.maximum is not None and v > self.maximum:
            raise ValueError(f"{self.key} must be in [{self.minimum}, {self.maximum}]")

    def describe(self) -> dict:
        return {k: v for k, v in asdict(self).items()}


def _crawl_setting(key: str, desc: str) -> Setting:
    if key in CRAWL_LIMITS:
        lo, hi = CRAWL_LIMITS[key]
        return Setting(key, "integer", desc, PROFILE_CRAWL["standard"].get(key), lo, hi)
    lo, hi = FLOAT_LIMITS[key]
    return Setting(key, "number", desc, PROFILE_CRAWL["standard"].get(key), lo, hi,
                   unit="seconds" if "seconds" in key or "timeout" in key else "")


CRAWL_SETTINGS = [
    _crawl_setting("max_pages", "Maximum HTML pages to observe."),
    _crawl_setting("max_depth", "Maximum link depth from the seed."),
    _crawl_setting("max_endpoints", "Maximum distinct endpoints to record."),
    _crawl_setting("max_forms", "Maximum forms to record (forms are never auto-submitted)."),
    _crawl_setting("max_scripts", "Maximum script assets to record."),
    _crawl_setting("max_resources", "Maximum static resources to record."),
    _crawl_setting("max_requests", "Maximum requests the crawler may issue."),
    _crawl_setting("max_response_size", "Maximum response body bytes read per request."),
    _crawl_setting("request_timeout", "Per-request timeout."),
    _crawl_setting("crawl_budget_seconds", "Wall-clock budget for the crawl."),
    _crawl_setting("crawl_concurrency", "Bounded parallel crawl requests."),
    _crawl_setting("max_sitemaps", "Maximum sitemap documents to read."),
    Setting("sitemap_paths", "string_list", "Absolute URL paths of sitemap seeds (each must start with '/').",
            None, narrowing="override"),
]


@dataclass(frozen=True)
class ModuleInfo:
    id: str
    name: str
    domain: str
    kind: str                      # live-web | live-network | live-recon | offline-artifact | local-source | external-integration | lab-only | derived
    status: str                    # implemented_tested | partial | offline_artifact_reviewer | external_integration | lab_only
    description: str
    min_mode: str                  # lowest scope mode in which the module does useful work
    asset_types: tuple[str, ...] = ()
    inputs: tuple[str, ...] = ()
    safety: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    settings: tuple[Setting, ...] = field(default_factory=tuple)


_COMMON_SAFETY = ("Every request passes scope, mode, rate, request-budget and emergency-stop checks.",)

MODULE_INFO: dict[str, ModuleInfo] = {m.id: m for m in [
    ModuleInfo("dns", "DNS and email authentication", "network", "live-recon", "implemented_tested",
               "DNS records, DNSSEC and SPF/DMARC posture.", "PASSIVE", ("domain",), (),
               ("Only resolves the in-scope host name.",), ("Cannot see DKIM selectors without a known selector.",),
               (Setting("resolver", "string", "Optional resolver IP address.", None, narrowing="override"),)),
    ModuleInfo("http", "HTTP inventory", "web", "live-recon", "implemented_tested",
               "Root request, technology fingerprinting, header, cookie and information-disclosure checks.", "READ_ONLY",
               ("webapp",), (), _COMMON_SAFETY, ("Single-page observation; does not crawl.",),
               (_crawl_setting("request_timeout", "Per-request timeout."), _crawl_setting("max_response_size", "Maximum response body bytes read."))),
    ModuleInfo("tls", "TLS configuration", "network", "live-network", "implemented_tested",
               "Certificate and protocol observations for https targets.", "READ_ONLY", ("service",), (), _COMMON_SAFETY,
               ("Only applies to https targets.",)),
    ModuleInfo("ports", "Bounded TCP service observation", "network", "live-network", "implemented_tested",
               "Connect checks for an operator-listed set of TCP ports.", "SAFE_ACTIVE", ("ip", "service"), (),
               ("Not a high-volume sweep; ports are explicit and bounded.",), ("TCP only.",),
               (Setting("ports", "integer_list", "TCP ports to check.", None, narrowing="subset"),
                Setting("expected_ports", "integer_list", "Ports expected to be open (not reported).", None, narrowing="override"))),
    ModuleInfo("crawl", "HTTP crawler", "web", "live-web", "implemented_tested",
               "Scope-validated discovery of links, forms, parameters, scripts, sitemaps and endpoints.", "READ_ONLY",
               ("webapp", "page", "form", "endpoint"), (), _COMMON_SAFETY + ("Forms are never submitted.",),
               ("Does not execute JavaScript; see the browser module.",), tuple(CRAWL_SETTINGS)),
    ModuleInfo("browser", "Browser crawler", "web", "external-integration", "external_integration",
               "Rendered-page discovery through Playwright using the shared scope and request budget.", "READ_ONLY",
               ("page", "endpoint"), ("Playwright and Chromium installed on the server",), _COMMON_SAFETY,
               ("Reports unavailable (not success) when Playwright cannot launch.",),
               (_crawl_setting("max_browser_states", "Maximum distinct browser states."),)),
    ModuleInfo("web_checks", "Web security checks", "web", "live-web", "implemented_tested",
               "Evidence-based passive and read-only checks over crawled pages.", "READ_ONLY", ("page", "form", "endpoint"),
               (), _COMMON_SAFETY, ("Findings require verification policy evidence; suspicious names alone are not reported.",)),
    ModuleInfo("js", "JavaScript analysis", "web", "live-web", "implemented_tested",
               "Static review of fetched script assets for endpoints and risky client-side patterns.", "READ_ONLY",
               ("script",), (), _COMMON_SAFETY, ("Static only; no runtime observation.",)),
    ModuleInfo("api", "API discovery", "api", "live-web", "implemented_tested",
               "OpenAPI/GraphQL document discovery and schema-aware read-only checks.", "READ_ONLY", ("api", "endpoint"),
               (), _COMMON_SAFETY, ("Authorization testing needs the api_authz module and test identities.",),
               (_crawl_setting("max_api_operations", "Maximum API operations to inspect."),)),
    ModuleInfo("wordpress", "WordPress assessment", "wordpress", "live-web", "implemented_tested",
               "WordPress detection, core/plugin/theme inventory and intelligence correlation.", "READ_ONLY",
               ("cms", "plugin", "theme"), (), _COMMON_SAFETY,
               ("Weak fingerprints never assert installation or affected versions.",),
               (Setting("latest_core", "string", "Operator-supplied latest core version for comparison.", None, narrowing="override"),
                Setting("offline", "boolean", "Disable outbound intelligence lookups.", False, narrowing="override"))),
    ModuleInfo("web_active", "Active verification probes", "web", "live-web", "implemented_tested",
               "Bounded, non-destructive verification probes (mode-gated).", "SAFE_ACTIVE", ("endpoint", "form"), (),
               ("No exploitation, credential attacks or denial-of-service testing.",) + _COMMON_SAFETY,
               ("LAB_ONLY probes are blocked outside a LAB_ONLY scope.",)),
    ModuleInfo("api_authz", "API authorization comparison", "api", "live-web", "partial",
               "BOLA/BFLA/sensitive-data comparisons using operator-supplied test identities.", "AUTHENTICATED_AUDIT",
               ("api", "endpoint"), ("Operator-supplied synthetic test identities (CLI/options file only)",),
               ("Does not guess credentials.",) + _COMMON_SAFETY,
               ("Identities cannot be supplied through the API or dashboard yet; skipped without them.",)),
    ModuleInfo("services", "Service exposure observations", "network", "live-network", "implemented_tested",
               "Read-only probes for Redis, MongoDB, Elasticsearch, UDP DNS/NTP.", "SAFE_ACTIVE", ("service",), (),
               ("Each probe checks scope first; no authentication guessing.",), ("Fixed probe set.",),
               (Setting("service_ports", "integer_list", "Ports to probe for supported services.", None, narrowing="subset"),
                Setting("udp_ports", "integer_list", "UDP ports to identify conservatively.", None, narrowing="subset"))),
    ModuleInfo("source", "Source-code analysis", "source", "local-source", "implemented_tested",
               "Static rules, secret indicators, IaC and dependency review of a local source tree.", "PASSIVE",
               ("source_file",), ("Server-side source path (CLI/options file)",),
               ("Offline; never opens the network.",), ("Source upload from the dashboard is not implemented.",),
               (Setting("source_paths", "string_list", "Server-side source directories to analyse.", None, narrowing="override", local_only=True),)),
    ModuleInfo("research", "Vulnerability research (hypotheses)", "research", "local-source", "partial",
               "Semantic taint analysis producing unconfirmed research candidates.", "PASSIVE", ("source_file",),
               ("Server-side source path",), ("Candidates are hypotheses, never confirmed.",),
               ("Execution requires CLI; dashboard shows stored candidates only.",),
               (Setting("source_paths", "string_list", "Server-side source directories to analyse.", None, narrowing="override", local_only=True),)),
    ModuleInfo("appmap", "Application map", "intelligence", "derived", "implemented_tested",
               "Builds the application map from persisted crawl, API and source records.", "PASSIVE", (), (),
               ("Inferred relationships are labelled and never executed.",)),
    ModuleInfo("artifacts", "Offline artifact reviewers", "config", "offline-artifact", "offline_artifact_reviewer",
               "Read-only review of supplied cloud, container, Kubernetes, mobile, identity and similar exports.", "PASSIVE",
               ("source_file",), ("Artifact files mapped per reviewer (CLI/options file)",),
               ("Never opens the network; not a live cloud scanner.",),
               ("Tests without an artifact mapping are skipped; dashboard upload is not implemented.",),
               (Setting("artifacts", "string", "Artifact mapping (server-side paths; set via options file).", None, narrowing="override", local_only=True),)),
    ModuleInfo("nuclei", "Nuclei adapter", "web", "external-integration", "external_integration",
               "Runs an explicitly installed Nuclei under APEX scope, mode and budget controls.", "SAFE_ACTIVE",
               ("webapp",), ("Nuclei binary installed on the server",), _COMMON_SAFETY,
               ("Reports unavailable when Nuclei is absent.",),
               (Setting("nuclei_ids", "string_list", "Template IDs to run.", None, narrowing="subset"),
                Setting("nuclei_timeout", "integer", "Nuclei execution timeout.", None, 1, 3600, unit="seconds"))),
    ModuleInfo("attack_paths", "Attack-path composition", "intelligence", "derived", "partial",
               "Composes recorded findings into ranked, non-validating attack-path hypotheses.",
               "PASSIVE", (), (), ("No request is sent; paths are not exploit demonstrations.",),
               ("Interactive validation and reporting renderers are not implemented."),),
    ModuleInfo("edge_research", "Edge-case laboratory", "research", "lab-only", "lab_only",
               "Loopback-only business-logic and parser-consistency experiments.", "LAB_ONLY", (), (),
               ("Refuses anything except a loopback target in LAB_ONLY scope.",), ("Never for production systems.",)),
]}


def get(module_id: str) -> ModuleInfo:
    try:
        return MODULE_INFO[module_id]
    except KeyError:
        raise KeyError(f"unknown module {module_id!r}")


def setting_index(module_id: str) -> dict[str, Setting]:
    return {s.key: s for s in get(module_id).settings}


def describe(module_id: str) -> dict:
    m = get(module_id)
    d = asdict(m)
    d["settings"] = [s.describe() for s in m.settings]
    return d
