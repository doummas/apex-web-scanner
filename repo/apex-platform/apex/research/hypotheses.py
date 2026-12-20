"""Structured research hypotheses built from semantic flows.

A hypothesis is not a vulnerability. It records what was observed, why it might
violate a security property, and exactly what evidence is still missing. The
classifier may attach CWE/OWASP mappings and check existing advisories, but it
never invents a CVE and never promotes a hypothesis on its own.
"""
from __future__ import annotations
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .semantic.ir import Flow

CWE = {
    "sql": "CWE-89", "html": "CWE-79", "file": "CWE-22", "exec": "CWE-78",
    "deser": "CWE-502", "ssrf": "CWE-918", "include": "CWE-98", "redirect": "CWE-601",
    "ldap": "CWE-90", "memory": "CWE-120", "xxe": "CWE-611",
    "authz": "CWE-862", "csrf": "CWE-352", "secret": "CWE-798", "access_control": "CWE-639",
}
CWE_NAME = {
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-98": "Improper Control of Filename for Include/Require (PHP File Inclusion)",
    "CWE-601": "URL Redirection to Untrusted Site (Open Redirect)",
    "CWE-90": "Improper Neutralization of Special Elements used in an LDAP Query",
    "CWE-120": "Buffer Copy without Checking Size of Input (Classic Buffer Overflow)",
    "CWE-611": "Improper Restriction of XML External Entity Reference",
    "CWE-862": "Missing Authorization",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-639": "Authorization Bypass Through User-Controlled Key",
}
OWASP = {
    "sql": "A03:2021-Injection", "html": "A03:2021-Injection", "exec": "A03:2021-Injection",
    "include": "A03:2021-Injection", "ldap": "A03:2021-Injection", "xxe": "A05:2021-Security Misconfiguration",
    "deser": "A08:2021-Software and Data Integrity Failures", "ssrf": "A10:2021-Server-Side Request Forgery",
    "file": "A01:2021-Broken Access Control", "redirect": "A01:2021-Broken Access Control",
    "memory": "A06:2021-Vulnerable and Outdated Components",
    "authz": "A01:2021-Broken Access Control", "csrf": "A01:2021-Broken Access Control",
    "secret": "A02:2021-Cryptographic Failures", "access_control": "A01:2021-Broken Access Control",
}
IMPACT = {
    "sql": "An attacker who controls the value may alter the SQL statement and read or modify data beyond the intended query.",
    "html": "An attacker who controls the value may execute script in another user's browser session.",
    "file": "An attacker who controls the path may read, overwrite or delete files outside the intended directory.",
    "exec": "An attacker who controls the value may execute arbitrary operating-system commands or code.",
    "deser": "An attacker who supplies the serialized value may instantiate arbitrary objects and, with a suitable gadget chain, execute code.",
    "ssrf": "An attacker who controls the URL may make the server issue requests to internal services.",
    "include": "An attacker who controls the include target may load attacker-chosen code or read arbitrary files.",
    "redirect": "An attacker may use the trusted domain to redirect users to an attacker-controlled destination.",
    "ldap": "An attacker may alter the LDAP query and bypass authentication filters or read directory data.",
    "memory": "An attacker-supplied value may overflow a fixed-size buffer and corrupt memory.",
    "xxe": "An attacker may cause the XML parser to resolve external entities, exposing local files or internal services.",
    "authz": "A user who should not have permission may perform a privileged action.",
    "csrf": "A third-party site may cause a logged-in user's browser to perform an unintended state-changing request.",
    "secret": "A credential embedded in source may grant access to a connected service if the code is exposed.",
    "access_control": "A user may access another user's or tenant's records by supplying a different object identifier.",
}
CONTEXT_LABEL = {
    "sql": "SQL construction", "html": "HTML output", "file": "file handling", "exec": "command execution",
    "deser": "deserialization", "ssrf": "outbound request", "include": "dynamic include",
    "redirect": "redirect target", "ldap": "LDAP query", "memory": "memory copy", "xxe": "XML parsing",
}


@dataclass
class Hypothesis:
    id: str
    rule_id: str
    title: str
    language: str
    component: str
    file: str
    line: int
    function: str
    context: str
    sink: str
    trust_boundary: str
    reachable: bool
    data_flow: list[dict[str, Any]]
    unsafe_operation: str
    missing_validation: list[str]
    potential_impact: str
    evidence: list[dict[str, str]]
    missing_verification: list[str]
    cwe: list[str]
    owasp: list[str]
    existing_correlations: list[str] = field(default_factory=list)
    heuristic: bool = False
    auth_checks: list[str] = field(default_factory=list)
    nonce_checks: list[str] = field(default_factory=list)
    severity: str = "medium"
    confidence: str = "low"

    def to_dict(self) -> dict:
        import dataclasses
        return dataclasses.asdict(self)


def _hid(flow: Flow, component: str) -> str:
    raw = f"{flow.file}|{flow.function}|{flow.sink}|{flow.context}|{flow.line}|{component}"
    return "HYP-" + hashlib.sha256(raw.encode()).hexdigest()[:12].upper()


def _read_lines(root: Path, rel: str) -> list[str]:
    p = root / rel if not Path(rel).is_absolute() else Path(rel)
    try:
        return p.read_text(errors="replace").splitlines()
    except OSError:
        return []


def _snippet(lines: list[str], line: int) -> str:
    return lines[line - 1].strip()[:220] if 0 < line <= len(lines) else ""


def _severity(flow: Flow) -> str:
    if flow.context in ("exec", "deser", "sql") and flow.reachable and flow.entry:
        return "high"
    if flow.context in ("memory", "xxe"):
        return "high"
    if flow.reachable:
        return "medium"
    return "low"


def _confidence(flow: Flow) -> str:
    if flow.heuristic:
        return "low"
    if flow.reachable and len(flow.path) >= 2:
        return "medium"
    return "low"


def build_hypothesis(flow: Flow, source_root: str | Path, component: str = "", language: str = "unknown") -> Hypothesis:
    root = Path(source_root)
    lines = _read_lines(root, flow.file)
    cwe = CWE.get(flow.context, "CWE-693")
    label = CONTEXT_LABEL.get(flow.context, flow.context)
    comp = component or Path(flow.file).stem
    lang = language
    title = f"Possible {label} weakness: request-influenced data reaches {flow.sink}"
    flow_data = [{"file": p.file, "line": p.line, "function": p.function, "kind": p.kind, "detail": p.detail} for p in flow.path]
    missing = [
        "Confirm the source is reachable by an attacker in this deployment (route registration, authentication state).",
        "Confirm the value is not neutralised by a framework default that static analysis cannot see.",
        "Reproduce the data flow in an authorized local laboratory build.",
    ]
    if not flow.reachable:
        missing.insert(0, "No registered trust boundary reaches this function; prove an entry point exists before treating this as exploitable.")
    if flow.heuristic:
        missing.insert(0, "Parser is approximate for this language; verify the reported call and argument positions manually.")
    if flow.auth_checks:
        missing.append("An authorization check exists near the handler; verify it dominates the sink on every path.")
    if flow.context == "html":
        missing.append("Check whether the output context auto-escapes (for example Django templates, React JSX, Go html/template).")
    if flow.context == "sql":
        missing.append("Check whether the query is parameterized at runtime (placeholders with bound parameters).")
    evidence = []
    seen = set()
    for p in flow.path:
        key = (p.file, p.line)
        if key in seen:
            continue
        seen.add(key)
        evidence.append({
            "kind": "source_flow",
            "summary": f"{p.kind} at {p.file}:{p.line} in {p.function}",
            "detail": (p.detail or "") + (" | " + _snippet(_read_lines(root, p.file), p.line) if p.file == flow.file else ""),
            "source": f"{p.file}:{p.line}",
        })
    if flow.nonce_checks:
        evidence.append({"kind": "note", "summary": "Nonce checks observed (CSRF intent, not authorization)",
                         "detail": "; ".join(flow.nonce_checks), "source": f"{flow.file}:{flow.line}"})
    return Hypothesis(
        id=_hid(flow, comp), rule_id="RES-SEM-001", title=title, language=lang, component=comp,
        file=flow.file, line=flow.line, function=flow.function, context=flow.context, sink=flow.sink,
        trust_boundary=flow.entry or ("unregistered function (no known trust boundary)" if not flow.reachable else "internal code reachable from an entry point"),
        reachable=flow.reachable, data_flow=flow_data,
        unsafe_operation=f"{flow.sink} used at {flow.file}:{flow.line}",
        missing_validation=[f"No context-appropriate neutralisation for {label.lower()} was found on the analysed path."],
        potential_impact=IMPACT.get(flow.context, "The weakness may allow an attacker to influence a security-sensitive operation."),
        evidence=evidence, missing_verification=missing, cwe=[cwe], owasp=[OWASP.get(flow.context, "A04:2021-Insecure Design")],
        heuristic=flow.heuristic, auth_checks=flow.auth_checks, nonce_checks=flow.nonce_checks,
        severity=_severity(flow), confidence=_confidence(flow))
