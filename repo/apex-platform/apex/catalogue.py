"""The test catalogue. Implemented tests carry verification policies; planned tests are
registered with implemented=False so coverage reports show them as gaps rather than hiding them."""
from __future__ import annotations
from .core.registry import REGISTRY, T
from .core.findings import VerificationPolicy as P
from .core.scope import Mode

_loaded = False
DET = P(can_confirm=True, deterministic=True, confirm_criteria="directly observable in a single response and repeatable")
CORR = P(can_confirm=True, min_independent_evidence=2, confirm_criteria="two independent observations agree")
STATIC = P(can_confirm=False, static_only=True, confirm_criteria="static analysis alone never confirms; requires lab verification")
HEUR = P(can_confirm=False, confirm_criteria="heuristic indicator; requires manual or lab verification")

W = "OWASP-WSTG"


def _impl(id, name, domain, category, *, cwe=(), owasp=(), mode=Mode.SAFE_ACTIVE, policy=DET, detect="", evid="",
          fp="", sev="", conf="", rem="", lim="", assets=("webapp",), pre="", ver=""):
    T(id=id, name=name, domain=domain, category=category, cwe=list(cwe), owasp=list(owasp), mode=mode, policy=policy,
      detection_method=detect, evidence_requirements=evid or "Raw observation with source URL/file", verification_criteria=ver or policy.confirm_criteria,
      false_positive_prevention=fp, severity_methodology=sev or "Impact if the weakness is real; independent of confidence",
      confidence_methodology=conf or "Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only",
      remediation=rem, limitations=lim, asset_types=list(assets), preconditions=pre)


def _plan(id, name, domain, category, *, cwe=(), owasp=(), mode=Mode.SAFE_ACTIVE, lab=False, manual=False, lim=""):
    T(id=id, name=name, domain=domain, category=category, cwe=list(cwe), owasp=list(owasp), mode=mode, implemented=False,
      lab_only=lab, manual_review=manual, limitations=lim or "Registered but not implemented; no adapter yet. Shown as a coverage gap.")


def load() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    _load_all()
    _enrich()
    _mark_tested()


def _load_all() -> None:
    # ---------------- DNS / network ----------------
    _impl("DNS-001", "SPF/DMARC email authentication records", "dns", "email-auth", cwe=["CWE-358"], owasp=["WSTG-INFO"], mode=Mode.PASSIVE,
          policy=DET, detect="Resolve TXT for SPF and _dmarc; parse policy", fp="Only flags absent/permissive policy on domains with MX or explicit SPF",
          rem="Publish SPF ending in -all/~all and DMARC with p=quarantine or reject", assets=("domain",), lim="Cannot see DKIM selectors without a known selector")
    _impl("DNS-002", "Dangling CNAME / takeover indicator", "dns", "takeover", cwe=["CWE-284"], mode=Mode.PASSIVE, policy=HEUR,
          detect="CNAME target fails to resolve (NXDOMAIN) and/or provider unclaimed-resource signature", fp="Pointing at an external provider alone is never reported; requires NXDOMAIN target or fingerprint",
          rem="Remove the stale DNS record or reclaim the resource", assets=("subdomain",), lim="Never confirmed automatically: claiming the resource is out of bounds")
    _impl("DNS-003", "DNSSEC not enabled", "dns", "dns-config", mode=Mode.PASSIVE, policy=DET, detect="Query DNSKEY/DS for the zone", assets=("domain",),
          rem="Consider enabling DNSSEC if registrar and DNS host support it", lim="Informational; absence is not itself a vulnerability")
    _impl("NET-TLS-001", "TLS certificate validity", "network", "tls", cwe=["CWE-295"], owasp=["WSTG-CRYP-01"], mode=Mode.READ_ONLY, policy=DET,
          detect="Handshake and parse leaf certificate: expiry, hostname match, chain verification", rem="Renew or replace certificate with a correct trusted chain", assets=("service",))
    _impl("NET-TLS-002", "Deprecated TLS protocol accepted", "network", "tls", cwe=["CWE-327"], owasp=["WSTG-CRYP-01"], mode=Mode.SAFE_ACTIVE, policy=DET,
          detect="Attempt a handshake restricted to TLS 1.0/1.1", fp="A local OpenSSL build that cannot speak the protocol marks the test blocked, not passed",
          rem="Disable TLS 1.0/1.1; require TLS 1.2+", assets=("service",))
    _impl("NET-SVC-001", "TCP service inventory", "network", "exposure", owasp=["WSTG-INFO-02"], mode=Mode.SAFE_ACTIVE, policy=P(can_confirm=False),
          detect="Bounded TCP connect to a configured port list on in-scope hosts, with banner capture", assets=("ip", "domain"),
          rem="Close or firewall services that need not be internet-facing", lim="Connect scan of a small list only; no UDP, no full port range")
    # ---------------- web ----------------
    _impl("WEB-HDR-001", "Missing security response headers", "web", "headers", cwe=["CWE-693", "CWE-1021"], owasp=["WSTG-CONF-07", "WSTG-CLNT-09"],
          detect="Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy", fp="HSTS only expected over HTTPS; frame-ancestors counts as clickjacking protection",
          rem="Add the missing headers at the application or reverse proxy", lim="Headers set only on some routes may be missed")
    _impl("WEB-CSP-001", "Weak Content-Security-Policy", "web", "headers", cwe=["CWE-693"], owasp=["WSTG-CONF-12"], detect="Parse CSP for unsafe-inline/unsafe-eval/wildcard sources",
          rem="Remove unsafe-* and wildcard sources; use nonces/hashes", lim="Cannot judge policy effectiveness against real injection points")
    _impl("WEB-COOKIE-001", "Cookie attribute weakness", "web", "session", cwe=["CWE-614", "CWE-1004", "CWE-1275"], owasp=["WSTG-SESS-02"],
          detect="Parse Set-Cookie for Secure (https), HttpOnly, SameSite", fp="HttpOnly only flagged for cookies whose name suggests a session/auth token",
          rem="Set Secure; HttpOnly; SameSite=Lax/Strict on session cookies", lim="Judging whether a cookie is a session cookie is name-heuristic")
    _impl("WEB-CORS-001", "Permissive CORS with credentials", "web", "cors", cwe=["CWE-942"], owasp=["WSTG-CLNT-07"], policy=CORR,
          detect="Send two distinct unrelated Origin values; flag reflection with Access-Control-Allow-Credentials: true",
          fp="Requires reflection of two different arbitrary origins plus credentials=true; wildcard without credentials is informational only",
          rem="Use a strict origin allowlist; never reflect arbitrary origins with credentials")
    _impl("WEB-METH-001", "Risky HTTP methods advertised", "web", "methods", cwe=["CWE-749"], owasp=["WSTG-CONF-06"], policy=HEUR, detect="OPTIONS and read Allow header for TRACE/PUT/DELETE/CONNECT",
          rem="Disable unneeded methods", lim="Allow header may differ from actual enforcement; we do not send state-changing methods")
    _impl("WEB-INFO-001", "Server/technology version disclosure", "web", "info-disclosure", cwe=["CWE-200"], owasp=["WSTG-INFO-02"], detect="Server/X-Powered-By headers containing versions", policy=DET,
          rem="Suppress version banners", lim="Disclosure is low risk by itself")
    _impl("WEB-HTTPS-001", "HTTP does not redirect to HTTPS", "web", "transport", cwe=["CWE-319"], owasp=["WSTG-CRYP-03"], detect="Request http:// root and inspect redirect", policy=DET,
          rem="Redirect all HTTP to HTTPS and enable HSTS", lim="Only tested if both schemes are in scope")
    _impl("WEB-EXPOSE-001", "Sensitive file exposure", "web", "exposure", cwe=["CWE-538", "CWE-200"], owasp=["WSTG-CONF-04"], policy=CORR,
          detect="HEAD (metadata only) for a short fixed list; compare with random-path soft-404 baseline; content-type and length sanity", evid="Status, content-type, length only; content is never downloaded",
          fp="Soft-404 baseline; HTML responses for non-HTML artefacts are rejected", rem="Remove the file from the web root and block via server config",
          lim="Existence is established from metadata, not content; verify manually")
    _impl("WEB-XSS-001", "Unencoded reflection of input (XSS/HTML injection indicator)", "web", "injection", cwe=["CWE-79", "CWE-80"], owasp=["WSTG-INPV-01"], policy=CORR,
          detect="Send benign alphanumeric canaries with HTML metacharacters; flag unencoded reflection in text/html",
          fp="HTML-encoded reflection and non-HTML content types are ignored", rem="Context-aware output encoding; CSP as defence in depth",
          lim="Proves HTML injection; script execution depends on context and CSP and is not demonstrated")
    _impl("WEB-SQLI-001", "SQL error message indicator", "web", "injection", cwe=["CWE-89"], owasp=["WSTG-INPV-05"], policy=HEUR,
          detect="Append a single quote to a parameter; flag DB error signatures that are absent from the baseline", fp="Baseline comparison; signature must be new",
          rem="Use parameterized queries", lim="Error-based only; never confirmed on production; no data extraction")
    _impl("WEB-REDIR-001", "Open redirect indicator", "web", "redirect", cwe=["CWE-601"], owasp=["WSTG-CLNT-04"], policy=DET,
          detect="Supply a reserved .invalid URL in redirect-style parameters; flag Location echo (redirect is not followed)", fp="Must be a 3xx with exact Location match",
          rem="Allowlist redirect targets")
    _impl("PATH-CHAIN-001", "Attack-path composition over recorded findings", "web", "attack-path", mode=Mode.PASSIVE, policy=P(can_confirm=False),
          detect="Compose recorded findings with declared chain templates; each path inherits the weakest link state",
          evid="Finding ids, states and evidence references for every link",
          fp="Every template rule must match on the same host; only CONFIRMED and POTENTIAL findings may link",
          rem="Review each link and validate it manually in an authorized environment",
          ver="Passive analysis over recorded findings; never stronger than the weakest link",
          lim="No step is exercised; a path is a composition hypothesis, not an exploit demonstration", assets=("webapp", "api"),
          conf="Ordinal; the path can never be stronger than its weakest link")
    _impl("WEB-JS-001", "Dangerous DOM sink in client script", "web", "client-side", cwe=["CWE-79"], owasp=["WSTG-CLNT-01"], policy=HEUR, mode=Mode.READ_ONLY,
          detect="Static scan of same-origin JS for innerHTML/document.write/eval fed by location/URL sources", rem="Use textContent / safe sinks; sanitize", lim="Pattern hypothesis only")
    _impl("WEB-JS-002", "Secret-like value in client script", "web", "secrets", cwe=["CWE-798", "CWE-540"], owasp=["WSTG-CONF-05"], policy=HEUR, mode=Mode.READ_ONLY,
          detect="Regex for private-key blocks, AWS key ids, bearer tokens; values are redacted and never used", rem="Rotate and remove secret", lim="Pattern match; may be a public identifier")
    _impl("WEB-JS-003", "Source map exposed", "web", "info-disclosure", cwe=["CWE-540"], policy=DET, mode=Mode.READ_ONLY, detect="sourceMappingURL reference resolves with HEAD 200", rem="Do not deploy .map files publicly")
    # ---------------- API ----------------
    _impl("API-DOC-001", "API documentation publicly exposed", "api", "inventory", cwe=["CWE-200"], owasp=["API9:2023"], policy=DET, mode=Mode.READ_ONLY,
          detect="Fetch well-known OpenAPI/Swagger paths and parse", rem="Restrict docs to authenticated users if the API is not public", assets=("api",))
    _impl("API-GQL-001", "GraphQL introspection enabled", "api", "graphql", cwe=["CWE-200"], owasp=["API9:2023"], policy=DET,
          detect="POST minimal __typename and introspection query to discovered /graphql", rem="Disable introspection in production", assets=("api",))
    _impl("API-JWT-001", "JWT weakness (offline analysis)", "api", "jwt", cwe=["CWE-347"], owasp=["API2:2023"], mode=Mode.PASSIVE, policy=DET,
          detect="Decode operator-supplied JWT: alg none, missing exp, long lifetime", rem="Use asymmetric signing/strong HS secrets, set exp", assets=("api",), lim="Signature is never brute-forced")
    # ---------------- WordPress ----------------
    _impl("WP-DET-001", "WordPress installation detected", "wordpress", "detection", mode=Mode.READ_ONLY, policy=P(can_confirm=False), detect="Multiple independent signals required", assets=("cms",), lim="Informational inventory item")
    _impl("WP-CORE-001", "WordPress core version vulnerable or outdated", "wordpress", "core", cwe=["CWE-1104"], mode=Mode.READ_ONLY, policy=CORR,
          detect="Version evidence from multiple sources matched to advisory ranges", fp="Version must be exact/inferred; unknown versions yield no claim", rem="Update WordPress core", assets=("cms",), lim="Vendor backports are not visible remotely")
    _impl("WP-PLG-001", "Plugin with known vulnerability", "wordpress", "plugin", cwe=["CWE-1104"], mode=Mode.READ_ONLY, policy=CORR,
          detect="Plugin identified with >=2 references or readme, version matched to advisory ranges", fp="Single-reference plugins are reported as 'referenced'; unknown versions yield 'potential'",
          rem="Update or remove the plugin", assets=("plugin",), lim="Asset ?ver= may differ from plugin version; readme.txt is the stronger signal")
    _impl("WP-THM-001", "Theme with known vulnerability", "wordpress", "theme", cwe=["CWE-1104"], mode=Mode.READ_ONLY, policy=CORR, detect="style.css header version matched to advisory ranges",
          rem="Update or replace the theme", assets=("theme",))
    _impl("WP-CFG-001", "XML-RPC endpoint reachable", "wordpress", "config", cwe=["CWE-1188"], mode=Mode.READ_ONLY, policy=P(can_confirm=False), detect="GET xmlrpc.php and match canonical response",
          rem="Disable XML-RPC if not required by the site (Jetpack, mobile apps)", lim="Availability alone is not a vulnerability; no authentication is attempted", assets=("cms",))
    _impl("WP-CFG-002", "WordPress debug log exposure indicator", "wordpress", "config", cwe=["CWE-532", "CWE-538"], mode=Mode.READ_ONLY, policy=CORR, detect="HEAD wp-content/debug.log with soft-404 baseline", rem="Disable WP_DEBUG_LOG or move log outside web root", assets=("cms",))
    _impl("WP-CFG-003", "Configuration backup / database export exposure indicator", "wordpress", "config", cwe=["CWE-538"], mode=Mode.READ_ONLY, policy=CORR,
          detect="HEAD for fixed backup names of wp-config and common exports", rem="Remove backups from web root", lim="Never downloaded or read", assets=("cms",))
    _impl("WP-CFG-004", "Directory listing enabled", "wordpress", "config", cwe=["CWE-548"], mode=Mode.READ_ONLY, policy=DET, detect="GET wp-content/uploads/ and match index signature", rem="Disable autoindex", assets=("cms",))
    _impl("WP-CFG-005", "Default files expose version (readme.html)", "wordpress", "config", cwe=["CWE-200"], mode=Mode.READ_ONLY, policy=DET, detect="GET readme.html and parse", rem="Remove readme.html", assets=("cms",))
    _impl("WP-REST-001", "REST API route inventory / custom namespaces", "wordpress", "rest", owasp=["API9:2023"], mode=Mode.READ_ONLY, policy=P(can_confirm=False),
          detect="GET /wp-json/ and parse namespaces/routes; no user enumeration", rem="Review permission_callback on custom routes", assets=("api",), lim="Cannot determine permission checks remotely")
    _impl("WP-WOO-001", "WooCommerce detected / version / REST namespaces", "wordpress", "woocommerce", mode=Mode.READ_ONLY, policy=P(can_confirm=False),
          detect="Plugin discovery plus wc/ REST namespaces", rem="Keep WooCommerce and extensions updated", assets=("plugin",), lim="Checkout, order-boundary and payment tests need an authorized sandbox store")
    _impl("WP-MS-001", "Multisite indicators", "wordpress", "multisite", mode=Mode.READ_ONLY, policy=P(can_confirm=False),
          detect="wp-signup.php / wp-activate.php responses and sites REST namespace", assets=("cms",), lim="Role-boundary tests require authenticated audit")
    for cid, nm, cwe, rem in [
        ("WP-PHP-SQLI", "Unprepared SQL built from request input", "CWE-89", "Use $wpdb->prepare() with placeholders"),
        ("WP-PHP-XSS", "Request input echoed without escaping", "CWE-79", "Escape with esc_html/esc_attr/esc_url/wp_kses at output"),
        ("WP-PHP-CAP", "AJAX/REST/admin handler without capability check", "CWE-862", "Call current_user_can() with the minimal capability"),
        ("WP-PHP-NONCE", "State-changing handler without nonce verification", "CWE-352", "Use check_ajax_referer/wp_verify_nonce in addition to capability checks"),
        ("WP-PHP-REST", "REST route with missing or permissive permission_callback", "CWE-862", "Provide a real permission_callback"),
        ("WP-PHP-INCL", "Dynamic file inclusion from request input", "CWE-98", "Use an allowlist of includable files"),
        ("WP-PHP-DESER", "unserialize() on request-controlled data", "CWE-502", "Use JSON; never unserialize untrusted data"),
        ("WP-PHP-EXEC", "Command/code execution function with request input", "CWE-78", "Avoid shell execution; escapeshellarg + allowlist if unavoidable"),
        ("WP-PHP-UPLOAD", "File upload handling without validation", "CWE-434", "Use wp_handle_upload with mimes allowlist and capability check"),
        ("WP-PHP-SECRET", "Hardcoded credential in source", "CWE-798", "Move secrets to environment/config outside the web root"),
    ]:
        _impl(cid, nm, "wordpress", "php-static", cwe=[cwe], mode=Mode.READ_ONLY, policy=STATIC, detect="Function-scoped source-to-sink taint tracking with WordPress sanitizer/escaper awareness",
              fp="Sanitizers, casts, prepare() and capability/nonce checks suppress findings; result is a hypothesis", rem=rem, assets=("source_file",), lim="Regex/lexical analysis; no inter-procedural or class-property taint; can miss and can over-report")
    # ---------------- source / IaC / cloud ----------------
    for cid, nm, cwe in [("SRC-PY-001", "eval/exec on dynamic input", "CWE-95"), ("SRC-PY-002", "subprocess with shell=True", "CWE-78"),
                         ("SRC-PY-003", "pickle/yaml.load unsafe deserialization", "CWE-502"), ("SRC-PY-004", "Weak hash (md5/sha1) in security context", "CWE-328"),
                         ("SRC-PY-005", "TLS verification disabled", "CWE-295"), ("SRC-PY-006", "SQL built with string formatting", "CWE-89"),
                         ("SRC-PY-007", "Hardcoded secret assignment", "CWE-798")]:
        _impl(cid, nm, "source", "sast-python", cwe=[cwe], mode=Mode.READ_ONLY, policy=STATIC, detect="Python AST visitor", assets=("source_file",),
              rem="See CWE guidance", lim="Intra-file AST pattern; no data-flow across functions")
    source_fps = {
        "SRC-BUG-001": "Only literal mutable defaults are reported; a default produced by a call other than list/dict/set is not evaluated",
        "SRC-BUG-002": "Only statements in the same block after a terminating statement are reported; conditional reachability and generated code are not inferred",
        "SRC-BUG-003": "A handler containing any statement other than pass or ellipsis is not reported",
        "SRC-SEC-002": "Only asserts whose test names an authorization or authentication decision are reported; unrelated asserts are ignored",
        "SRC-SEC-003": "Only direct mktemp calls are reported; a separate safe temporary-file implementation is not inferred",
    }
    for cid, nm, cwe, sev, detect, rem, lim in [
        ("SRC-BUG-001", "Mutable default argument", "CWE-665", "low",
         "Python AST: list/dict/set literal or list()/dict()/set() call used as a function default",
         "Use None as the default and create the mutable object inside the function",
         "Static correctness observation; it is only a security issue when the shared state crosses a trust boundary"),
        ("SRC-BUG-002", "Unreachable statement", "CWE-561", "low",
         "Python AST: a statement follows return/raise/break/continue in the same block",
         "Remove the dead statement or correct the preceding control flow",
         "Static reachability of one block only; decorators, tracing and generated code are not evaluated"),
        ("SRC-BUG-003", "Exception swallowed without action", "CWE-390", "low",
         "Python AST: a bare/Exception/BaseException handler whose entire body is pass or ellipsis",
         "Handle, log and propagate the error with enough context; never discard it silently",
         "Static shape only; intentional best-effort cleanup may be benign"),
    ]:
        _impl(cid, nm, "source", "source-correctness", cwe=[cwe], mode=Mode.READ_ONLY, policy=STATIC,
              detect=detect, fp=source_fps[cid], rem=rem, assets=("source_file",), lim=lim)
    for cid, nm, cwe, sev, detect, rem, lim in [
        ("SRC-SEC-002", "Security decision enforced with assert", "CWE-617", "medium",
         "Python AST: assert whose test names an authorization, role, admin, permission or authentication decision",
         "Perform the check unconditionally and fail closed; asserts are removed under python -O",
         "Static name-shape match; a separate unconditional check may also exist"),
        ("SRC-SEC-003", "Insecure temporary file name", "CWE-377", "medium",
         "Python AST: tempfile.mktemp() or mktemp() call",
         "Use tempfile.NamedTemporaryFile or mkstemp and operate on the returned descriptor",
         "Static call match; the surrounding race is not executed"),
    ]:
        _impl(cid, nm, "source", "source-security", cwe=[cwe], mode=Mode.READ_ONLY, policy=STATIC,
              detect=detect, fp=source_fps[cid], rem=rem, assets=("source_file",), lim=lim)
    _impl("SRC-SEC-001", "Secret detection in files", "source", "secrets", cwe=["CWE-798"], mode=Mode.READ_ONLY, policy=STATIC, detect="High-signal patterns (private keys, AWS ids, tokens); values redacted",
          rem="Rotate the credential and purge from history", assets=("source_file",), lim="Patterns only; no entropy tuning; secrets are never used or validated")
    _impl("IAC-DOCKER-001", "Dockerfile hardening issues", "container", "dockerfile", cwe=["CWE-250"], mode=Mode.READ_ONLY, policy=DET, detect="Parse Dockerfile: root user, :latest, ADD remote, secrets in ENV, curl|sh",
          rem="Pin versions, drop root, avoid secrets in image", assets=("source_file",))
    _impl("IAC-K8S-001", "Kubernetes workload hardening issues", "container", "kubernetes", cwe=["CWE-250"], mode=Mode.READ_ONLY, policy=DET, detect="Parse manifests: privileged, hostNetwork/PID, hostPath, privilege escalation, no limits",
          rem="Apply Pod Security Standards 'restricted'", assets=("source_file",))
    _impl("IAC-TF-001", "Terraform insecure defaults", "cloud", "terraform", cwe=["CWE-284"], mode=Mode.READ_ONLY, policy=DET, detect="Pattern review of HCL for open ingress, public ACL, unencrypted storage",
          rem="Restrict CIDRs; enable encryption; block public access", assets=("source_file",), lim="Lexical HCL review; no module/variable resolution")
    _impl("CI-GHA-001", "GitHub Actions workflow risks", "cicd", "github-actions", cwe=["CWE-829", "CWE-94"], mode=Mode.READ_ONLY, policy=DET,
          detect="Parse workflow YAML: pull_request_target + head checkout, unpinned third-party actions, write-all permissions, ${{ }} injection in run", rem="Least-privilege permissions; pin SHAs; pass untrusted data via env", assets=("source_file",))
    _impl("CLOUD-IAM-001", "Overly permissive IAM policy document", "cloud", "iam", cwe=["CWE-269"], mode=Mode.READ_ONLY, policy=DET, detect="Parse AWS IAM/bucket policy JSON: Action * + Resource *, Principal *",
          rem="Grant least privilege", assets=("source_file",), lim="Evaluates the supplied document, not a live account")
    _impl("SCA-DEP-001", "Dependency with known vulnerability (OSV)", "source", "sca", cwe=["CWE-1104"], mode=Mode.READ_ONLY, policy=CORR, detect="Parse requirements.txt/package-lock.json/composer.lock; query OSV by exact version",
          rem="Upgrade to fixed version", assets=("source_file",), lim="Requires network to OSV; offline runs mark the test blocked")

    # ---------------- edge-case research (Module 25, native probes) ----------------
    _impl("EDGE-STATE-001", "Single-use state transition replay (lab only)", "edge", "EDGE_CASE_RESEARCH",
          cwe=["CWE-837"], mode=Mode.LAB_ONLY, policy=DET,
          detect="Redeem a synthetic single-use coupon twice sequentially and compare both responses with the documented one-redemption property",
          fp="Only a second successful redemption with an incremented redemption count is reported; a rejected second attempt is not a finding",
          rem="Enforce the state transition atomically and reject a replay of the same single-use token",
          assets=("webapp",), lim="Runs only against the loopback synthetic lab; real business rules require a separate authorized assessment")
    _impl("EDGE-AUTHZ-001", "Invalid credential reached protected function (lab only)", "edge", "EDGE_CASE_RESEARCH",
          cwe=["CWE-636"], mode=Mode.LAB_ONLY, policy=DET,
          detect="Request a synthetic admin area with an invalid bearer credential and observe whether the response is authenticated",
          fp="A 401/403 response is not reported; only a success response from the protected function counts",
          rem="Fail closed: reject absent, malformed and invalid credentials before dispatch",
          assets=("webapp",), lim="One synthetic credential shape; real authentication flows are not exercised")
    _impl("EDGE-PARSE-001", "Conflicting parser input changed effective role (lab only)", "edge", "EDGE_CASE_RESEARCH",
          cwe=["CWE-863"], mode=Mode.LAB_ONLY, policy=DET,
          detect="As a synthetic unprivileged identity, add a role query parameter and observe whether the effective role changes",
          fp="A response that retains the authenticated role is not reported; reflection of the parameter alone is ignored",
          rem="Derive authorization attributes only from the authenticated identity; reject client-supplied role fields",
          assets=("webapp",), lim="Synthetic lab identity only; no real account or privilege was used")
    _impl("EDGE-RACE-001", "Concurrent check/use exceeded synthetic balance (lab only)", "edge", "EDGE_CASE_RESEARCH",
          cwe=["CWE-362"], mode=Mode.LAB_ONLY, policy=DET,
          detect="Issue four concurrent withdrawals of 80 against a synthetic balance of 100 and count successful responses",
          fp="Fewer than two successes is not reported; the starting balance and request count are recorded",
          rem="Make the balance check and debit atomic with a transaction, row lock or compare-and-swap",
          assets=("webapp",), lim="Synthetic balance only; the demonstrated impact does not extend to real funds")
    _impl("EDGE-CACHE-001", "Cache key omitted a varying tenant parameter", "edge", "EDGE_CASE_RESEARCH",
          cwe=["CWE-524"], mode=Mode.LAB_ONLY, policy=HEUR,
          detect="Request a synthetic banner for tenant a, then tenant b, and observe whether the first tenant value is served for the second",
          fp="A response carrying the requested tenant value is not reported; this is recorded as an anomaly, never a confirmed vulnerability",
          rem="Include every response-varying input in the cache key and separate tenant caches",
          assets=("webapp",), lim="Correctness anomaly only; no cross-tenant private data was requested or read")

    # ---------------- vulnerability research ----------------
    _impl("RES-SEM-001", "Static source-to-sink flow (research hypothesis)", "research", "semantic", cwe=["CWE-693"], mode=Mode.READ_ONLY,
          policy=STATIC, detect="Interprocedural taint simulation over a language IR: request source -> transforms/calls -> dangerous sink, with sanitizer and trust-boundary modelling",
          fp="Sanitizers and casts remove the affected context; unreachable flows are labelled; every result is a RESEARCH_CANDIDATE, never a confirmed finding",
          rem="Validate the flow in an isolated build, then apply context-appropriate neutralisation and add a regression test",
          assets=("source_file",), ver="A sanitizer-free source-to-sink flow reproduced in an isolated build and reviewed independently; static evidence alone never confirms", lim="Approximate parsers for several languages; no reflection, dynamic dispatch, class-property taint or framework runtime configuration")
    _impl("RES-WP-001", "WordPress vulnerability research hypothesis", "research", "wordpress-semantic", cwe=["CWE-862"], mode=Mode.READ_ONLY,
          policy=STATIC, detect="Correlate WordPress hooks, AJAX/admin-post handlers, REST permission callbacks, capability/nonce checks, multisite switches and WooCommerce object access",
          fp="Nonce presence is never treated as authorization; unreachable handlers are labelled; static evidence cannot confirm",
          rem="Reproduce against an authorized local WordPress build with synthetic users and content; then fix the missing control",
          assets=("source_file", "plugin"), ver="Missing authorization reproduced against a local WordPress build with synthetic users and reviewed independently", lim="Requires plugin/theme source; no runtime hook discovery; cross-file callback resolution is partial")
    _impl("RES-FUZZ-001", "Fuzzing crash triage (not a vulnerability)", "research", "fuzzing", cwe=["CWE-693"], mode=Mode.READ_ONLY,
          policy=P(can_confirm=False), detect="Run an installed fuzzer against an authorized local harness under CPU/memory/time limits; deduplicate and triage crash artifacts",
          fp="A crash alone is never a security vulnerability: classification reports likely memory-safety, assertion, timeout or unknown; independent review is required",
          rem="Reproduce the crash, identify the root cause, fix it and keep the generated regression test",
          assets=("source_file",), ver="A crash is never confirmation; a reproducible root cause tied to a security-relevant memory-safety defect must be reviewed independently", lim="Only local targets; adapter must be installed; coverage and crash classification depend on sanitizer output")
    _impl("RES-PROP-001", "Property-based invariant failure", "research", "property-testing", cwe=["CWE-693"], mode=Mode.READ_ONLY,
          policy=HEUR, detect="Execute declared properties against a local function with generated inputs; a falsifying example is recorded with its seed",
          fp="A falsified property is a specification/robustness signal, not automatically a security vulnerability",
          rem="Review the falsifying input, decide whether a security property is violated, then fix and keep the example as a regression",
          assets=("source_file",), ver="A falsifying input is reviewed to establish a violated security property in an isolated environment", lim="Only properties supplied by the operator; no automatic oracle for security impact")
    _impl("RES-DIFF-001", "Differential behaviour between implementations", "research", "differential", cwe=["CWE-693"], mode=Mode.READ_ONLY,
          policy=HEUR, detect="Run the same generated inputs through two local implementations or configurations and compare observable results",
          fp="Differences may be intended; each difference is reported as an observation requiring review",
          rem="Decide which behaviour is correct, then align implementations and add a regression",
          assets=("source_file",), ver="A behavioural difference is an observation only; a reviewer must establish that one behaviour is a security defect", lim="Requires two runnable local targets; comparison is limited to declared observable outputs")
    _impl("RES-CLASS-001", "Research candidate classification", "research", "classification", cwe=["CWE-693"], mode=Mode.READ_ONLY,
          policy=P(can_confirm=False), detect="Map hypothesis evidence to an outcome: ordinary bug, potential weakness, reproducible vulnerability, known or potential novel vulnerability",
          fp="Novelty requires an advisory correlation and independent review; unassessed is the default", rem="Complete reproduction and review before any disclosure",
          assets=("source_file",), ver="Classification summarises evidence only; candidate outcomes stay unconfirmed until independent reproduction", lim="Outcome reflects available evidence only; it is not a severity or exploitability score")
    _impl("RES-DISC-001", "Responsible disclosure workflow", "research", "disclosure", cwe=["CWE-693"], mode=Mode.READ_ONLY,
          policy=P(can_confirm=False), detect="Track disclosure records with vendor contact, timelines, embargo state and approval gates",
          fp="Nothing is sent automatically; a record cannot leave draft without an explicit human approval", rem="Follow the vendor's security policy and coordinated disclosure norms",
          assets=("source_file",), ver="A disclosure record requires reproduced evidence, assessed novelty and explicit human approval at each gate", lim="APEX records and drafts; it does not contact vendors or publish findings")
    _impl("RES-CVE-001", "CVE request record (identifier only after assignment)", "research", "cve", cwe=["CWE-693"], mode=Mode.READ_ONLY,
          policy=P(can_confirm=False), detect="Record CVE identifiers only when supplied from an authoritative assignment; track request state separately",
          fp="No identifier is generated or guessed; an unassigned request is stored as REQUESTED with no CVE id", rem="Submit through an authorized CNA or the CVE Program",
          assets=("source_file",), ver="An identifier is accepted only from an authoritative CNA assignment with recorded evidence; APEX never assigns IDs", lim="APEX does not assign CVE IDs and does not submit requests on your behalf")
    _impl("RES-METRIC-001", "Research quality metrics", "research", "metrics", cwe=["CWE-693"], mode=Mode.READ_ONLY,
          policy=P(can_confirm=False), detect="Count candidates by outcome, reachability, reproduction and disclosure state from stored records",
          fp="Candidate counts are never labelled confirmed vulnerabilities; the dashboard reports both separately", rem="Use metrics to prioritise review, not as proof of impact",
          assets=("source_file",), ver="Metrics describe stored APEX records only and never verify any candidate", lim="Metrics describe APEX's own records, not the security of the target")

    # ---------------- Vulnerability Pattern Intelligence ----------------
    _impl("VPI-CASE-001", "VPI active-rule evaluation on bounded observation bundles", "vpi", "pattern-intelligence",
          cwe=["CWE-693"], mode=Mode.READ_ONLY, policy=P(can_confirm=False),
          detect="Evaluate active, human-approved versioned VPI rules against safe observation bundles supplied by the scan or by api_authz observations",
          fp="A match needs analyst review: the observation bundle may be stale or a compensating control may exist outside it",
          rem="Review the linked VPI pattern and rule version, confirm the observation context, and apply the rule remediation",
          assets=("webapp",), ver="Matches stay POTENTIAL through the central verification gate; rule review is separate from finding verification",
          lim="Rules only evaluate supplied observations. VPI does not send its own network requests or run denial-of-service tests")

    from .catalogue_ext import load_ext
    load_ext()


def _mark_tested() -> None:
    from .quality import rules_with_pos_neg
    from .core.registry import REGISTRY
    for rid in rules_with_pos_neg():
        if rid in REGISTRY.tests and REGISTRY.tests[rid].implemented:
            REGISTRY.tests[rid].has_positive_negative_tests = True


# Documentation fields completed after registration (kept separate so the registration lines stay readable).
_FP = {
    "DNS-003": "Reports absence of DNSKEY/DS only as INFORMATIONAL; resolver failures are reported as unavailable, not as 'DNSSEC disabled'.",
    "NET-TLS-001": "Certificate dates are parsed from the handshake actually performed; a failed handshake is reported as blocked/failed, not as an expired certificate.",
    "NET-SVC-001": "Only ports from an operator-supplied expected list are compared; connect-only probing, banner is identification evidence, not proof of product version.",
    "WEB-CSP-001": "Directive analysis is parsed from the actual header; report-only policies are labelled as such, absent policies are handled by WEB-HDR-001.",
    "WEB-METH-001": "OPTIONS/Allow advertises capability only; findings stay POTENTIAL because the server may still reject the method. Dangerous methods are never invoked.",
    "WEB-INFO-001": "Only version-bearing banners are flagged; the header text is reported as evidence, never combined into an unverified vulnerability claim.",
    "WEB-HTTPS-001": "Applies only if a TCP listener answers on port 443; otherwise recorded as not applicable instead of finding a missing redirect.",
    "WEB-JS-001": "Sink-near-source heuristic on fetched scripts; always POTENTIAL because data flow is not proven and no browser executes the code.",
    "WEB-JS-002": "Format-match only (e.g. AKIA key id pattern); value redacted, never used against any service; always POTENTIAL.",
    "WEB-JS-003": "Source map is fetched and parsed as JSON before being reported; soft-404 HTML is rejected.",
    "API-DOC-001": "A document must parse as OpenAPI/Swagger JSON or YAML with a paths object; HTML soft-404 pages do not qualify.",
    "API-GQL-001": "Requires a GraphQL-shaped data.__schema answer to a fixed introspection query; error pages do not qualify.",
    "API-JWT-001": "Offline analysis of a token supplied by the operator; no signature forging, no key guessing.",
    "WP-DET-001": "Requires at least two independent signals (generator/asset paths/REST index/login form); a single mention is not enough.",
    "WP-THM-001": "A theme is only reported as installed when two independent signals exist (asset path and style.css or equivalent).",
    "WP-CFG-001": "XML-RPC being reachable is INFORMATIONAL only; it is not treated as a vulnerability.",
    "WP-CFG-002": "debug.log must return text/plain with log-like content, not an HTML soft-404; contents are never stored.",
    "WP-CFG-003": "Existence checked with HEAD plus a one-byte range request; body content is never downloaded or stored. Soft-404 baseline compared.",
    "WP-CFG-004": "Requires an 'Index of' directory-listing signature in the response, not just HTTP 200.",
    "WP-CFG-005": "readme.html must contain a WordPress version string; reported as information disclosure only.",
    "WP-REST-001": "Routes come from the site's own REST index; only route metadata is listed, no route is invoked with state-changing methods.",
    "WP-WOO-001": "WooCommerce is only reported present with plugin-path evidence; no store or order endpoints are queried.",
    "WP-MS-001": "Multisite is only reported with explicit indicators; subsites are not enumerated beyond what the target publishes.",
    "SRC-PY-001": "AST-based: eval/exec on literal constants is ignored. Always POTENTIAL (static).",
    "SRC-PY-002": "AST-based: flags shell=True with non-literal command text only.",
    "SRC-PY-003": "AST-based: flags pickle/unsafe yaml loaders; yaml.safe_load and SafeLoader are not flagged.",
    "SRC-PY-004": "Weak hashes are flagged only when used without usedforsecurity=False; label notes checksums may be acceptable.",
    "SRC-PY-005": "AST-based: verify=False literal only.",
    "SRC-PY-006": "AST-based: SQL keywords combined with formatting/concatenation; parameterised queries are not flagged.",
    "SRC-PY-007": "Only names that look like secrets assigned string constants; placeholder values are ignored.",
    "SRC-SEC-001": "Pattern matches with placeholder filtering; values are redacted; no credential is ever tested.",
    "IAC-DOCKER-001": "Parsed instruction-by-instruction; commented lines are ignored; always based on file text, not on a built image.",
    "IAC-K8S-001": "Parsed from YAML documents; only fields that are explicitly set insecurely or absent in a Pod spec are flagged.",
    "IAC-TF-001": "Pattern review of resource attributes; modules and variables are not resolved, which may cause misses (not false positives).",
    "CI-GHA-001": "Workflow YAML parsed; flags unpinned third-party actions, broad permissions and risky triggers only when present in the file.",
    "CLOUD-IAM-001": "IAM policy JSON parsed; flags wildcard Action/Resource combinations with Allow effect, Deny statements and conditions are respected.",
    "SCA-DEP-001": "Matches package name+version against OSV; lookup failures are counted as unavailable and mark the result incomplete, never clean.",
}
_VC = {
    "NET-SVC-001": "Observed open TCP port not in the expected list",
    "WP-DET-001": "At least two independent WordPress signals observed",
    "WP-CFG-001": "XML-RPC canonical response observed (INFORMATIONAL only)",
    "WP-REST-001": "Route listed in the site's own REST index",
    "WP-WOO-001": "Plugin-path evidence for WooCommerce observed",
    "WP-MS-001": "Explicit multisite indicators observed",
}
_REM = {"WP-DET-001": "Keep WordPress core, plugins and themes updated; no remediation is required for being detected.",
        "WP-MS-001": "Review multisite network administration and super-admin accounts."}


def _enrich() -> None:
    from .core.registry import REGISTRY
    for tid, t in REGISTRY.tests.items():
        if tid in _FP and not t.false_positive_prevention:
            t.false_positive_prevention = _FP[tid]
        if tid in _VC and not t.verification_criteria:
            t.verification_criteria = _VC[tid]
        if tid in _REM and not t.remediation:
            t.remediation = _REM[tid]
