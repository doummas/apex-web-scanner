"""First-party passive module: reviews already-observed response headers and cookies.

Reads only what earlier scoped requests observed (capability http.read). Makes no requests of its own.
A missing header is reported as INFORMATIONAL, never as a vulnerability.
"""
MANIFEST = {
    "apiVersion": "apex.io/v1", "kind": "Plugin",
    "metadata": {"id": "apex.web.security-headers", "name": "HTTP Security Headers Review", "version": "1.0.0",
                 "category": "web-posture", "license": "Apache-2.0", "author": "APEX",
                 "description": "Reviews observed HTTP response headers and cookie flags."},
    "spec": {"pluginType": "builtin", "minApexVersion": "0.14.0", "requiredMode": "PASSIVE", "maxIntrusiveness": "none",
             "capabilities": ["http.read", "finding.emit"],
             "options": {"check_csp": {"type": "boolean", "default": True},
                         "check_hsts": {"type": "boolean", "default": True},
                         "check_cookie_flags": {"type": "boolean", "default": True}},
             "tests": ["WEB-HEADER-001", "WEB-HEADER-002", "WEB-COOKIE-001"]},
}


def _hdr(h, name):
    for k, v in (h or {}).items():
        if str(k).lower() == name:
            return str(v)
    return None


class Plugin:
    async def run(self, fac, options):
        for r in fac.observed_responses():
            url, h = r.get("url", ""), r.get("headers") or {}
            https = url.startswith("https://")
            if options["check_hsts"] and https and _hdr(h, "strict-transport-security") is None:
                fac.emit_finding({
                    "rule_id": "WEB-HEADER-001", "title": "HSTS header not observed", "asset": url,
                    "state": "INFORMATIONAL", "confidence": "high", "detection_method": "observed response header absence",
                    "evidence": [{"type": "response_headers_checked", "url": url, "header": "strict-transport-security", "present": False}],
                    "limitations": "Absence on this single response; HSTS may be set elsewhere or by a preload list.",
                    "remediation": "Send Strict-Transport-Security on HTTPS responses after confirming all subdomains support HTTPS."})
            csp = _hdr(h, "content-security-policy")
            if options["check_csp"] and csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
                fac.emit_finding({
                    "rule_id": "WEB-HEADER-002", "title": "CSP allows unsafe script execution sources", "asset": url,
                    "state": "POTENTIAL", "confidence": "medium", "detection_method": "CSP directive parsing",
                    "evidence": [{"type": "header_value", "header": "content-security-policy", "value": csp[:300]}],
                    "limitations": "Policy strength depends on which directive carries the keyword and on nonces/hashes.",
                    "remediation": "Remove unsafe-inline/unsafe-eval from script-src; use nonces or hashes."})
            if options["check_cookie_flags"]:
                for sc in [v for k, v in h.items() if str(k).lower() == "set-cookie"]:
                    low = str(sc).lower()
                    name = str(sc).split("=", 1)[0].strip()
                    if https and "secure" not in low:
                        fac.emit_finding({
                            "rule_id": "WEB-COOKIE-001", "title": f"Cookie '{name}' set without Secure on HTTPS", "asset": url,
                            "state": "POTENTIAL", "confidence": "high", "detection_method": "Set-Cookie attribute parsing",
                            "evidence": [{"type": "set_cookie_attributes", "cookie": name, "secure": False}],
                            "limitations": "Impact depends on whether the cookie carries session or sensitive state.",
                            "remediation": "Add the Secure attribute (and HttpOnly/SameSite where appropriate)."})
