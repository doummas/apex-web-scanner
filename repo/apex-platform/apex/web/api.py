"""API inventory: OpenAPI/Swagger parsing, GraphQL introspection check, offline JWT analysis."""
from __future__ import annotations
import base64, json, time
from urllib.parse import urlsplit
from ..core.client import TargetThrottled
from ..core.context import ScanContext
from ..core.findings import Finding, Evidence, Severity, State, Confidence

DOC_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/api/openapi.json", "/api-docs"]
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}


def _schema_fields(schema: dict | None) -> list[str]:
    if not isinstance(schema, dict):
        return []
    props = schema.get("properties")
    return sorted(props) if isinstance(props, dict) else []


def parse_openapi(doc: dict) -> list[dict]:
    out = []
    sec_global = bool(doc.get("security"))
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for m, op in item.items():
            if m.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            raw_params = [p for p in (op.get("parameters") or item.get("parameters") or []) if isinstance(p, dict)]
            parameters = [{"name": p.get("name"), "location": p.get("in") or "unknown",
                           "required": bool(p.get("required")), "schema_type": ((p.get("schema") or {}).get("type")
                           if isinstance(p.get("schema"), dict) else None)} for p in raw_params if p.get("name")]
            body = op.get("requestBody") if isinstance(op.get("requestBody"), dict) else {}
            content = body.get("content") if isinstance(body.get("content"), dict) else {}
            body_fields: list[str] = []
            for ctype, media in content.items():
                if isinstance(media, dict):
                    body_fields.extend(_schema_fields(media.get("schema")))
                    for f in _schema_fields(media.get("schema")):
                        parameters.append({"name": f, "location": "body", "required": False,
                                           "schema_type": ctype})
            # Swagger 2 represents a JSON body as a parameter in "body".
            for p in raw_params:
                if (p.get("in") or "").lower() == "body":
                    for f in _schema_fields(p.get("schema")):
                        parameters.append({"name": f, "location": "body", "required": bool(p.get("required")),
                                           "schema_type": "application/json"})
            paths = [p.get("name") for p in parameters if p.get("name")]
            out.append({"path": path, "method": m.upper(), "params": sorted(set(paths)),
                        "parameters": parameters,
                        "request_content_types": sorted(content.keys()) or (["application/json"] if body_fields else []),
                        "auth": bool(op.get("security", doc.get("security"))) or sec_global,
                        "summary": op.get("summary", "")})
    return out


async def run(ctx: ScanContext, base: str) -> dict:
    sp = urlsplit(base)
    root = f"{sp.scheme}://{sp.netloc}"
    inv: list[dict] = []
    found_doc = None
    documents: list[dict] = []
    if ctx.test_allowed("API-DOC-001"):
        n = 0
        max_ops = int(ctx.options.get("max_api_operations", 500))
        for p in DOC_PATHS:
            try:
                r = await ctx.client.get(root + p)
            except TargetThrottled as e:
                ctx.note_throttle(str(e))
                break
            if r.status == 200 and "json" in r.content_type.lower():
                try:
                    doc = json.loads(r.text)
                except ValueError:
                    continue
                if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc):
                    continue
                found_doc = root + p
                observed_at = time.time()
                parsed = parse_openapi(doc)
                total_ops = len(parsed)
                inv = parsed[:max_ops]
                for e in inv:
                    e["observed_at"] = observed_at
                    e["document"] = found_doc
                documents.append({"url": found_doc, "observed_at": observed_at,
                                  "operation_count": len(inv), "operations_documented": total_ops,
                                  "operations_retained": len(inv),
                                  "truncated_by_config": total_ops > len(inv)})
                api = ctx.graph.upsert("api", found_doc, source="openapi", title=(doc.get("info") or {}).get("title"), version=(doc.get("info") or {}).get("version"))
                for e in inv:
                    ctx.graph.upsert("endpoint", f"{e['method']} {root}{e['path']}", source="openapi", parent=api.id, params=e["params"], auth_required=e["auth"], kind="api")
                ctx.report(Finding(rule_id="API-DOC-001", title="OpenAPI specification publicly accessible", asset=root, component=p, category="inventory",
                                   observation=f"{len(inv)} operations documented; {sum(1 for e in inv if not e['auth'])} declare no security requirement",
                                   evidence=[Evidence(kind="http_exchange", summary=f"GET {p} returned a valid OpenAPI document", source=root + p)],
                                   state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.LOW))
                n += 1
                break
        ctx.mark("API-DOC-001", "executed", "", n)
    ctx.shared["api_inventory"] = inv
    ctx.shared["api_documents"] = documents
    if ctx.test_allowed("API-GQL-001"):
        n = 0
        candidates = {root + "/graphql"} | {root + e for e in ctx.shared.get("js_endpoints", []) if "graphql" in e}
        probed = 0
        for g in sorted(candidates):
            probed += 1
            r = await ctx.client.request("POST", g, headers={"Content-Type": "application/json"}, content=json.dumps({"query": "{ __schema { queryType { name } } }"}))
            if r.status == 200 and "json" in r.content_type.lower() and '"__schema"' in r.text:
                ctx.graph.upsert("api", g, source="graphql", kind="graphql")
                ctx.report(Finding(rule_id="API-GQL-001", title="GraphQL introspection enabled", asset=root, component=urlsplit(g).path, category="graphql",
                                   observation="Introspection query succeeded without authentication", evidence=[Evidence(kind="http_exchange", summary="__schema query returned schema data", source=g)],
                                   state=State.CONFIRMED, confidence=Confidence.HIGH, severity=Severity.LOW))
                n += 1
        ctx.mark("API-GQL-001", "executed", "", n)
    return {"doc": found_doc, "operations": len(inv)}


def analyze_jwt(token: str) -> list[dict]:
    """Offline analysis of an operator-supplied JWT (no signature attack)."""
    def b64(s: str) -> dict:
        return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT")
    h, p = b64(parts[0]), b64(parts[1])
    issues = []
    alg = str(h.get("alg", ""))
    if alg.lower() == "none" or not parts[2]:
        issues.append({"issue": "alg=none / unsigned token", "severity": "high"})
    if alg.upper().startswith("HS"):
        issues.append({"issue": "HMAC-signed JWT: verify the secret is long and random", "severity": "info"})
    if "exp" not in p:
        issues.append({"issue": "no exp claim", "severity": "medium"})
    elif "iat" in p and p["exp"] - p["iat"] > 30 * 86400:
        issues.append({"issue": "lifetime longer than 30 days", "severity": "low"})
    elif p["exp"] < time.time():
        issues.append({"issue": "token expired", "severity": "info"})
    return issues
