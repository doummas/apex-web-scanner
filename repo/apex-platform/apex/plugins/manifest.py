"""Plugin manifest validation (strict; unknown fields rejected). Stdlib only."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

API_VERSION = "apex.io/v1"
APEX_VERSION = "0.14.0"
MODES = ("PASSIVE", "READ_ONLY", "SAFE_ACTIVE", "AUTHENTICATED_AUDIT", "LAB_ONLY")  # mirrors apex.core.scope.Mode order (tested)
INTRUSIVENESS = ("none", "low", "medium", "elevated")
PLUGIN_TYPES = ("builtin", "declarative_rule", "isolated_worker")
CAPABILITIES = {"http.read", "http.safe_active", "browser.read", "source.read", "artifact.read",
                "dns.read", "websocket.handshake", "report.annotate", "finding.emit"}
SAFE_ACTIVE_CAPS = {"http.safe_active", "websocket.handshake"}
STATUSES = ("available", "enabled", "disabled", "incompatible", "quarantined", "failed", "deprecated")
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,79}$")
_SEMVER = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")
_OPT_TYPES = {"boolean", "integer", "number", "string", "enum"}
MAX_OPTIONS = 40


class ManifestError(ValueError):
    def __init__(self, problems):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


def vtuple(v: str) -> tuple:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", v)
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


@dataclass(frozen=True)
class Manifest:
    id: str
    name: str
    version: str
    category: str
    description: str
    plugin_type: str
    required_mode: str
    max_intrusiveness: str
    capabilities: tuple[str, ...]
    options: dict[str, dict]
    tests: tuple[str, ...]
    license: str
    min_apex: str
    max_apex: str | None = None
    source_url: str | None = None
    author: str = ""
    checksum_sha256: str | None = None
    dependencies: tuple[str, ...] = ()
    extra: dict = field(default_factory=dict)

    @property
    def secret_options(self) -> set[str]:
        return {k for k, v in self.options.items() if v.get("secret")}


def _only(d: dict, allowed: set[str], where: str, out: list[str]) -> None:
    for k in d:
        if k not in allowed:
            out.append(f"{where}: unknown field {k!r}")


def parse_manifest(doc: Any) -> Manifest:
    out: list[str] = []
    if not isinstance(doc, dict):
        raise ManifestError("manifest must be a mapping")
    _only(doc, {"apiVersion", "kind", "metadata", "spec"}, "manifest", out)
    if doc.get("apiVersion") != API_VERSION:
        out.append(f"apiVersion must be {API_VERSION}")
    if doc.get("kind") != "Plugin":
        out.append("kind must be 'Plugin'")
    md, sp = doc.get("metadata"), doc.get("spec")
    if not isinstance(md, dict) or not isinstance(sp, dict):
        raise ManifestError(out + ["metadata and spec must be mappings"])
    _only(md, {"id", "name", "version", "category", "description", "license", "author", "sourceUrl", "documentationUrl"}, "metadata", out)
    _only(sp, {"pluginType", "minApexVersion", "maxApexVersion", "requiredMode", "maxIntrusiveness", "capabilities",
               "options", "tests", "dependencies", "checksumSha256"}, "spec", out)
    if not isinstance(md.get("id"), str) or not _ID.match(md["id"]):
        out.append("metadata.id must match [a-z0-9][a-z0-9._-]{2,79}")
    for f in ("name", "category", "description", "license"):
        if not isinstance(md.get(f), str) or not md[f].strip():
            out.append(f"metadata.{f} is required")
    if not isinstance(md.get("version"), str) or not _SEMVER.match(md["version"]):
        out.append("metadata.version must be semantic")
    for f in ("sourceUrl", "documentationUrl"):
        if md.get(f) is not None and not (isinstance(md[f], str) and md[f].startswith("https://")):
            out.append(f"metadata.{f} must be an https URL")
    if sp.get("pluginType") not in PLUGIN_TYPES:
        out.append(f"spec.pluginType must be one of {list(PLUGIN_TYPES)}")
    if sp.get("requiredMode") not in MODES:
        out.append(f"spec.requiredMode must be one of {list(MODES)}")
    if sp.get("maxIntrusiveness", "none") not in INTRUSIVENESS:
        out.append(f"spec.maxIntrusiveness must be one of {list(INTRUSIVENESS)}")
    for f in ("minApexVersion", "maxApexVersion"):
        if sp.get(f) is not None and not (isinstance(sp[f], str) and _SEMVER.match(sp[f])):
            out.append(f"spec.{f} must be semantic")
    if "minApexVersion" not in sp:
        out.append("spec.minApexVersion is required")
    caps = sp.get("capabilities")
    if not isinstance(caps, list) or not caps or not all(isinstance(c, str) for c in caps):
        out.append("spec.capabilities must be a non-empty list")
        caps = []
    for c in caps:
        if c not in CAPABILITIES:
            out.append(f"unknown capability {c!r}")
    if len(set(caps)) != len(caps):
        out.append("duplicate capabilities")
    mode, intr = sp.get("requiredMode"), sp.get("maxIntrusiveness", "none")
    if mode in ("PASSIVE", "READ_ONLY") and set(caps) & SAFE_ACTIVE_CAPS:
        out.append(f"capabilities {sorted(set(caps) & SAFE_ACTIVE_CAPS)} require requiredMode SAFE_ACTIVE or higher")
    if mode in ("PASSIVE", "READ_ONLY") and intr in ("medium", "elevated"):
        out.append("maxIntrusiveness medium/elevated is inconsistent with a PASSIVE/READ_ONLY requiredMode")
    tests = sp.get("tests", [])
    if not isinstance(tests, list) or not tests or not all(isinstance(t, str) and t for t in tests):
        out.append("spec.tests must list at least one test id (modules without tests cannot be enabled)")
        tests = []
    deps = sp.get("dependencies", [])
    if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
        out.append("spec.dependencies must be a list of strings")
        deps = []
    chk = sp.get("checksumSha256")
    if chk is not None and not (isinstance(chk, str) and re.fullmatch(r"[0-9a-f]{64}", chk)):
        out.append("spec.checksumSha256 must be 64 hex characters")
    opts = sp.get("options", {})
    if not isinstance(opts, dict) or len(opts) > MAX_OPTIONS:
        out.append(f"spec.options must be a mapping of at most {MAX_OPTIONS} entries")
        opts = {}
    for name, o in opts.items():
        w = f"options.{name}"
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", str(name)):
            out.append(f"{w}: invalid option name")
        if not isinstance(o, dict):
            out.append(f"{w}: must be a mapping")
            continue
        _only(o, {"type", "default", "min", "max", "enum", "secret", "description"}, w, out)
        t = o.get("type")
        if t not in _OPT_TYPES:
            out.append(f"{w}: type must be one of {sorted(_OPT_TYPES)}")
            continue
        if "default" not in o and not o.get("secret"):
            out.append(f"{w}: a safe default is required")
        if o.get("secret") and "default" in o:
            out.append(f"{w}: secret options must not have a default")
        if "default" in o:
            try:
                _check_value(w, o, o["default"])
            except ManifestError as e:
                out.extend(e.problems)
    if out:
        raise ManifestError(out)
    return Manifest(md["id"], md["name"], md["version"], md["category"], md["description"], sp["pluginType"],
                    sp["requiredMode"], intr, tuple(caps), dict(opts), tuple(tests), md["license"],
                    sp["minApexVersion"], sp.get("maxApexVersion"), md.get("sourceUrl"), md.get("author", ""),
                    sp.get("checksumSha256"), tuple(deps))


def _check_value(where: str, o: dict, v: Any) -> Any:
    t = o["type"]
    if t == "boolean":
        ok = isinstance(v, bool)
    elif t == "integer":
        ok = isinstance(v, int) and not isinstance(v, bool)
    elif t == "number":
        ok = isinstance(v, (int, float)) and not isinstance(v, bool)
    elif t == "string":
        ok = isinstance(v, str) and len(v) <= 2000
    else:
        ok = isinstance(v, str) and v in o.get("enum", [])
    if not ok:
        raise ManifestError(f"{where}: expected {t}")
    if t in ("integer", "number"):
        if "min" in o and v < o["min"]:
            raise ManifestError(f"{where}: below minimum {o['min']}")
        if "max" in o and v > o["max"]:
            raise ManifestError(f"{where}: above maximum {o['max']}")
    return v


def validate_options(m: Manifest, supplied: dict | None) -> dict:
    """Return the effective options (defaults + validated overrides). Unknown options are rejected."""
    supplied = supplied or {}
    probs: list[str] = []
    eff: dict = {}
    for k in supplied:
        if k not in m.options:
            probs.append(f"unknown option {k!r}")
    for k, o in m.options.items():
        if k in supplied:
            try:
                eff[k] = _check_value(f"options.{k}", o, supplied[k])
            except ManifestError as e:
                probs.extend(e.problems)
        elif "default" in o:
            eff[k] = o["default"]
        elif o.get("secret"):
            continue
        else:
            probs.append(f"options.{k}: required")
    if probs:
        raise ManifestError(probs)
    return eff


def compatibility(m: Manifest, apex_version: str = APEX_VERSION) -> tuple[bool, str]:
    v = vtuple(apex_version)
    if v < vtuple(m.min_apex):
        return False, f"requires APEX >= {m.min_apex}"
    if m.max_apex and v > vtuple(m.max_apex):
        return False, f"requires APEX <= {m.max_apex}"
    return True, "compatible"
