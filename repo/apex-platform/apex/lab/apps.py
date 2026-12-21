"""Local security laboratory: intentionally vulnerable and clean comparison apps.
All content is synthetic. Servers bind to 127.0.0.1 only."""
from __future__ import annotations
import base64, html, json, posixpath, re, secrets, threading, time
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

OPENAPI = {"openapi": "3.0.0", "info": {"title": "Lab API", "version": "1.0"}, "paths": {
    "/api/v1/users": {"get": {"summary": "list users", "security": [{"bearer": []}]},
                      "post": {"summary": "create user", "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {
                          "name": {"type": "string"}, "email": {"type": "string"}, "role": {"type": "string"}, "isAdmin": {"type": "boolean"}, "id": {"type": "string", "readOnly": True}}}}}}}},
    "/api/v1/items/{id}": {"get": {"parameters": [{"name": "id"}]}, "delete": {}}}}


MAP_OPENAPI_BAD = {"openapi": "3.0.0", "info": {"title": "Map Lab API", "version": "1.0"}, "paths": {
    "/api/items": {"get": {"summary": "list items"}},
    "/api/items/{id}": {"get": {"summary": "read item", "parameters": [{"name": "id"}]}}}}
MAP_OPENAPI_GOOD = {"openapi": "3.0.0", "info": {"title": "Map Lab API", "version": "1.0"},
                    "security": [{"bearer": []}], "paths": {
    "/api/items": {"get": {"summary": "list items"}},
    "/api/items/{id}": {"get": {"summary": "read item", "parameters": [{"name": "id"}]}}}}


def _map_page(title: str, body: str, extra_head: str = "") -> bytes:
    return (f"<!doctype html><html><head><title>{html.escape(title)}</title>"
            f"<link rel='stylesheet' href='/assets/site.css'>"
            f"<script src='/assets/app.js'></script><script src='https://cdn.example.invalid/vendor.js'></script>{extra_head}"
            f"</head><body><nav><a href='/'>Home</a> <a href='/about'>About</a> <a href='/services'>Services</a> "
            f"<a href='/blog'>Blog</a> <a href='/docs'>Docs</a> <a href='/account/login'>Sign in</a></nav>"
            f"<main><h1>{html.escape(title)}</h1>{body}</main></body></html>").encode()

SEC_HEADERS = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
               "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"}


def _wp_index(vuln: bool) -> dict:
    ns = ["oembed/1.0", "wp/v2", "wp-site-health/v1"] + (["apex-gallery/v1"])
    routes = {"/wp/v2/posts": {"namespace": "wp/v2", "endpoints": [{"methods": ["GET", "POST"]}]},
              "/apex-gallery/v1/items": {"namespace": "apex-gallery/v1", "endpoints": [{"methods": ["POST"]}]},
              "/apex-gallery/v1/export": {"namespace": "apex-gallery/v1", "endpoints": [{"methods": ["GET"]}]}}
    return {"name": "Lab WP", "namespaces": ns, "routes": routes}


FILES = {"docs/readme.txt": b"synthetic readme\n", "docs/robots.txt": b"synthetic docs file\n"}
OIDC_BAD = {"issuer": "http://idp.lab.invalid", "authorization_endpoint": "http://idp.lab.invalid/auth", "token_endpoint": "http://idp.lab.invalid/token",
            "jwks_uri": "http://idp.lab.invalid/jwks", "grant_types_supported": ["authorization_code", "implicit", "password"],
            "id_token_signing_alg_values_supported": ["RS256", "none"], "code_challenge_methods_supported": ["plain"]}
OIDC_GOOD = {"issuer": "https://idp.lab.invalid", "authorization_endpoint": "https://idp.lab.invalid/auth", "token_endpoint": "https://idp.lab.invalid/token",
             "jwks_uri": "https://idp.lab.invalid/jwks", "grant_types_supported": ["authorization_code", "refresh_token"],
             "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"]}
SAML_BAD = (b"<EntityDescriptor xmlns='urn:oasis:names:tc:SAML:2.0:metadata' entityID='https://sp.lab.invalid'><SPSSODescriptor WantAssertionsSigned='false' AuthnRequestsSigned='false'>"
            b"<AssertionConsumerService Binding='urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST' Location='http://sp.lab.invalid/acs' index='0'/>"
            b"<SigningMethod xmlns='urn:oasis:names:tc:SAML:metadata:algsupport' Algorithm='http://www.w3.org/2000/09/xmldsig#rsa-sha1'/></SPSSODescriptor></EntityDescriptor>")
STORE: dict[str, list[str]] = {}


class Handler(BaseHTTPRequestHandler):
    kind = "vuln"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # silence
        pass

    def version_string(self) -> str:
        return "Apache/2.4.49 (Unix) PHP/7.4.3" if self.kind in ("vuln", "wp-vuln") else "lab"

    # ----- routing -----
    def _respond(self, head: bool):
        if self.kind == "clean" and self.headers.get("Content-Length") and self.headers.get("Transfer-Encoding"):
            self.send_response(400); self.send_header("Content-Length", "0"); self.send_header("Connection", "close"); self.end_headers()
            return
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        k = self.kind
        status, ctype, body, extra = 404, "text/html; charset=utf-8", b"<h1>Not Found</h1>", {}
        origin = self.headers.get("Origin")
        wp = k.startswith("wp-")
        vuln = k in ("vuln", "wp-vuln")
        if k in ("map", "map-clean") and u.path != "/robots.txt":
            r = self._map(u, q, k == "map-clean")
            if r:
                status, ctype, body, extra = r
        elif k == "deep":
            r = self._deep(u, q)
            if r:
                status, ctype, body, extra = r
        elif k == "soft404":
            status, body = 200, b"<html><body>Welcome. This site returns 200 for everything.</body></html>"
        elif u.path == "/robots.txt":
            status, ctype, body = 200, "text/plain", b"User-agent: *\nDisallow: /private/\n"
        elif u.path == "/" and not wp:
            body = (b"<html><head><title>Lab</title><script src='/app.js'></script></head><body><h1>Lab</h1>"
                    b"<a href='/search?q=test'>search</a> <a href='/item?id=1'>item</a> <a href='/redir?url=/'>go</a>"
                    b"<a href='/lookup?u=1&dn=a&name=b'>lookup</a> <a href='/greet?name=x'>greet</a> <a href='/file?name=readme.txt'>file</a> <a href='/merge?a=1'>merge</a>"
                    b"<a href='/profile'>profile</a> <a href='/reset'>reset</a> <a href='/comments'>comments</a> <a href='/upload'>upload</a> <a href='/dom'>dom</a> <a href='/fetch?url=http://example.invalid/'>fetch</a> <a href='/ping?host=127.0.0.1'>ping</a>"
                    b"<a href='/product?id=1'>product</a> <a href='/delay?id=1'>delay</a>"
                    b"<form action='/search' method='get'><input name='q'></form></body></html>")
            status = 200
        elif u.path == "/search" and not wp:
            qv = q.get("q", "")
            status, body = 200, (b"<html><body>Results for " + (qv if vuln else html.escape(qv)).encode() + b"</body></html>")
        elif u.path == "/item" and not wp:
            iv = q.get("id", "1")
            if vuln and "'" in iv:
                status, body = 500, b"<pre>You have an error in your SQL syntax; check the manual near ''' at line 1</pre>"
            else:
                status, body = 200, f"<html><body>Item {html.escape(iv)}</body></html>".encode()
        elif u.path == "/product" and not wp:
            iv = q.get("id", "1")
            if vuln and re.search(r"'\s*AND\s*'1'\s*=\s*'2", iv):
                status, body = 200, b"<html><body>Product not found</body></html>"
            elif vuln and re.search(r"'\s*AND\s*'1'\s*=\s*'1", iv):
                status, body = 200, f"<html><body>Product {html.escape(iv.split(chr(39))[0])}</body></html>".encode()
            else:
                status, body = 200, f"<html><body>Product {html.escape(iv)}</body></html>".encode()
        elif u.path == "/delay" and not wp:
            iv = q.get("id", "1")
            if vuln:
                m = re.search(r"SLEEP\((\d+(?:\.\d+)?)\)", iv)
                if m:
                    time.sleep(min(float(m.group(1)), 1.0))
            status, body = 200, f"<html><body>Item {html.escape(iv.split(chr(39))[0])}</body></html>".encode()
        elif u.path == "/redir" and not wp:
            target = q.get("url", "/")
            if not vuln:
                target = re.sub(r"[\r\n]", "", target)      # clean app strips line breaks
            safe_relative = (target.startswith("/") and not target.startswith("//") and "\\" not in target)
            if vuln or safe_relative:
                status, body, extra = 302, b"", {"Location": target}
            else:
                status, body = 400, b"bad target"
        elif u.path == "/app.js" and not wp:
            js = ("var API='/api/v1/users';fetch(API);\n" + ("document.getElementById('x').innerHTML = location.hash;\nvar awsKey='AKIAIOSFODNN7EXAMPLE';\n//# sourceMappingURL=app.js.map\n"
                  if vuln else "document.getElementById('x').textContent = 'hello';\n")).encode()
            status, ctype, body = 200, "application/javascript", js
        elif u.path == "/app.js.map" and vuln and not wp:
            status, ctype, body = 200, "application/json", b'{"version":3}'
        elif u.path == "/.git/HEAD" and vuln and not wp:
            status, ctype, body = 200, "text/plain", b"ref: refs/heads/main\n"
        elif u.path == "/openapi.json" and vuln and not wp:
            status, ctype, body = 200, "application/json", json.dumps(OPENAPI).encode()
        elif u.path == "/graphql" and vuln and not wp and self.command == "POST":
            status, ctype, body = 200, "application/json", b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}'
        elif wp:
            status, ctype, body, extra = self._wp(u, vuln)
        elif k != "soft404":
            r = self._extra(u, q, vuln)
            if r:
                status, ctype, body, extra = r
        # ---- common headers ----
        hdrs = dict(extra)
        if k in ("vuln", "wp-vuln"):
            hdrs["X-Powered-By"] = "PHP/7.4.3"
            if u.path in ("/", "/search") or wp:
                hdrs["Set-Cookie"] = "sessionid=lab123; Path=/"
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Credentials"] = "true"
        else:
            hdrs.update(SEC_HEADERS)
            if u.path in ("/", "/search") or wp:
                hdrs["Set-Cookie"] = "sessionid=lab123; Path=/; HttpOnly; SameSite=Lax"
        if self.command == "OPTIONS":
            status, body = 204, b""
            hdrs["Allow"] = "GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE" if vuln else "GET, POST, HEAD, OPTIONS"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for hk, hv in hdrs.items():
            self.send_header(hk, hv)
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def _extra(self, u, q, vuln: bool):
        p = u.path
        R = lambda st, ct, b, ex=None: (st, ct, b if isinstance(b, bytes) else b.encode(), ex or {})
        keys = " ".join(q)
        body_in = getattr(self, "_body", b"")
        if p == "/lookup":
            if re.search(r"\[\$", keys) and vuln:
                return R(500, "text/plain", "MongoServerError: unknown operator: $apex")
            if q.get("dn", "").count("(") != q.get("dn", "").count(")") and vuln:
                return R(500, "text/plain", "javax.naming.directory.InvalidSearchFilterException: Unbalanced parenthesis")
            if "'" in q.get("name", "") and vuln:
                return R(500, "text/plain", "XPathException: Invalid expression near '")
            return R(200, "text/html", "<html><body>no result</body></html>")
        if p == "/greet":
            v = q.get("name", "")
            if vuln:
                v = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}|\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}", lambda m: str(int(m.group(1) or m.group(3)) * int(m.group(2) or m.group(4))), v)
                return R(200, "text/html", f"<html><body>Hello {v}</body></html>")
            return R(200, "text/html", f"<html><body>Hello {html.escape(v)}</body></html>")
        if p == "/file":
            name = q.get("name", "")
            if not vuln and (".." in name or "/" in name or "\\" in name):
                return R(400, "text/plain", "bad name")
            path = posixpath.normpath("docs/" + name) if vuln else "docs/" + name
            if path in FILES:
                return R(200, "text/plain", FILES[path])
            return R(404, "text/plain", "no such file")
        if p == "/merge":
            out = {"ok": True}
            for kk, vv in q.items():
                m = re.match(r"(?:__proto__|constructor\[prototype\])\[(\w+)\]$", kk)
                if m and vuln:
                    out[m.group(1)] = vv
                elif not m:
                    out[kk] = vv
            return R(200, "application/json", json.dumps(out))
        if p == "/xml" and self.command == "POST":
            txt = body_in.decode("utf-8", "replace")
            if "<!DOCTYPE" in txt and not vuln:
                return R(400, "text/plain", "DTD not allowed")
            try:
                root = ET.fromstring(txt)
                return R(200, "application/xml", "<r>" + html.escape("".join(root.itertext())) + "</r>")
            except ET.ParseError:
                return R(400, "text/plain", "parse error")
        if p == "/ping":
            host = q.get("host", "")
            if vuln and re.search(r"[;|&]", host):
                m = re.search(r"echo\s+\$\(\(\s*(\d+)\s*\*\s*(\d+)\s*\)\)", host)    # lab emulation of a shell evaluating arithmetic; no process is spawned
                out = str(int(m.group(1)) * int(m.group(2))) if m else ""
                return R(200, "text/plain", "PING 127.0.0.1 ok\n" + out + "\n")
            return R(200, "text/plain", "PING ok\n")
        if p == "/reset":
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")
            if vuln:
                return R(200, "text/html", f"<html><body><a href='http://{host}/reset?token=synthetic'>reset link</a></body></html>")
            return R(200, "text/html", "<html><body>reset link sent</body></html>")
        if p == "/profile":
            ck = base64.b64encode(b'O:7:"Profile":1:{s:4:"name";s:3:"lab";}').decode()
            return R(200, "text/html", "<html><body>profile</body></html>", {"Set-Cookie": f"profile={ck}; Path=/"} if vuln else {"Set-Cookie": "profile=opaque123; Path=/; HttpOnly; SameSite=Lax"})
        if p == "/comments":
            items = STORE.setdefault(self.kind, [])
            if self.command == "POST":
                form = {a: b[0] for a, b in parse_qs(body_in.decode()).items()}
                items.append(form.get("text", ""))
            shown = "".join(f"<li>{(t if vuln else html.escape(t))}</li>" for t in items)
            return R(200, "text/html", f"<html><body><form method='post' action='/comments'><input name='text'></form><ul>{shown}</ul></body></html>")
        if p == "/upload":
            if vuln:
                return R(200, "text/html", "<html><body><form method='post' action='http://127.0.0.1/upload' enctype='multipart/form-data'><input type='file' name='f'></form></body></html>")
            return R(200, "text/html", "<html><body><form method='post' action='/upload' enctype='multipart/form-data'><input type='hidden' name='csrf_token' value='x'><input type='file' name='f' accept='.png,.jpg'></form></body></html>")
        if p == "/dom":
            if vuln:
                return R(200, "text/html", "<html><body><div id=o></div><script>document.getElementById('o').innerHTML = location.hash.slice(1);\nwindow.addEventListener('message', function(e){ eval(e.data); });var ws = new WebSocket('/ws');</script></body></html>")
            return R(200, "text/html", "<html><body><script>window.addEventListener('message', function(e){ if (e.origin !== 'https://app.lab.invalid') return; });var ws = new WebSocket('/ws');</script></body></html>")
        if p == "/fetch":
            if vuln:
                target = q.get("url", "")
                # Synthetic SSRF emulation for the loopback lab only: fetch an
                # explicitly loopback callback URL so OAST correlation can be
                # exercised locally. No other address is ever contacted.
                if re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?/", target):
                    try:
                        from urllib.request import urlopen
                        with urlopen(target, timeout=2) as resp:
                            resp.read(1024)
                    except Exception:
                        pass
            return R(200, "text/html", "<html><body>fetched</body></html>")
        if p == "/ws":
            if self.headers.get("Upgrade", "").lower() == "websocket":
                if vuln or self.headers.get("Origin", "") in ("", f"http://{self.headers.get('Host', '')}"):
                    return R(101, "text/plain", b"", {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Accept": "lab"})
                return R(403, "text/plain", "origin not allowed")
            return R(426, "text/plain", "upgrade required")
        if p == "/.well-known/openid-configuration":
            return R(200, "application/json", json.dumps(OIDC_BAD if vuln else OIDC_GOOD))
        if p == "/saml/metadata.xml" and vuln:
            return R(200, "application/xml", SAML_BAD)
        if p == "/login" and self.command == "GET" and self.kind in ("vuln", "clean"):
            m = re.search(r"sessionid=user-([a-z]+)", self.headers.get("Cookie", ""))
            if m:
                return R(200, "text/html", f"<html><body>Signed in as {m.group(1)} <a href='/logout'>Logout</a></body></html>")
            tok = secrets.token_hex(8)
            page = ("<html><body><form method='post' action='/login'>"
                    f"<input type='hidden' name='csrf_token' value='{tok}'>"
                    "<input name='username'><input name='password' type='password'></form></body></html>")
            return R(200, "text/html", page, {"Set-Cookie": f"csrf={tok}; Path=/; HttpOnly; SameSite=Lax"})
        if p == "/login" and self.command == "POST" and self.kind in ("vuln", "clean"):
            form = {a: b[0] for a, b in parse_qs(body_in.decode()).items()}
            cookies = dict(x.split("=", 1) for x in self.headers.get("Cookie", "").split("; ") if "=" in x)
            creds = {"alice": "pw-alice", "bob": "pw-bob"}
            user = form.get("username", "")
            csrf_ok = bool(form.get("csrf_token")) and form.get("csrf_token") == cookies.get("csrf")
            if user in creds and form.get("password") == creds[user] and csrf_ok:
                return R(302, "text/html", "", {"Location": "/account",
                                                  "Set-Cookie": f"sessionid=user-{user}; Path=/; HttpOnly; SameSite=Lax"})
            return R(200, "text/html", "<html><body>Login failed: invalid credentials</body></html>")
        if p == "/account" and self.kind in ("vuln", "clean"):
            m = re.search(r"sessionid=user-([a-z]+)", self.headers.get("Cookie", ""))
            if m:
                return R(200, "text/html", f"<html><body>Signed in as {m.group(1)} <a href='/logout'>Logout</a></body></html>")
            return R(302, "text/html", "", {"Location": "/login"})
        if p == "/whoami":
            m = re.search(r"sessionid=user-([a-z]+)", self.headers.get("Cookie", "")) if self.kind in ("vuln", "clean") else None
            if m:
                return R(200, "text/plain", f"user:{m.group(1)}")
            return R(401, "text/plain", "not authenticated")
        if p == "/api/v1/me":
            who = self._who()
            if not who:
                return R(401, "application/json", '{"error":"auth"}')
            return R(200, "application/json", json.dumps({"id": who, "name": "User " + who, "password_hash": "synthetic-not-a-real-hash", "email": who + "@example.invalid"}))
        if p.startswith("/api/v1/orders/"):
            oid = p.rsplit("/", 1)[1]
            owner = {"100": "a", "200": "b"}.get(oid)
            who = self._who()
            if not who:
                return R(401, "application/json", '{"error":"auth"}')
            if owner is None:
                return R(404, "application/json", '{"error":"not found"}')
            if vuln or who in (owner, "admin"):
                return R(200, "application/json", json.dumps({"id": oid, "owner": owner}))
            return R(403, "application/json", '{"error":"forbidden"}')
        if p == "/api/v1/admin/stats":
            who = self._who()
            if vuln and who or (who == "admin"):
                return R(200, "application/json", '{"users": 3}')
            return R(401 if not who else 403, "application/json", '{"error":"denied"}')
        return None

    def _who(self) -> str | None:
        who = {"Bearer tok-a": "a", "Bearer tok-b": "b", "Bearer tok-admin": "admin"}.get(
            self.headers.get("Authorization", ""))
        if not who and self.kind in ("vuln", "clean"):
            m = re.search(r"sessionid=user-([a-z]+)", self.headers.get("Cookie", ""))
            if m:
                who = {"alice": "a", "bob": "b", "admin": "admin"}.get(m.group(1))
        return who

    def _deep(self, u, q):
        """Synthetic deep-discovery fixture with recursive sitemaps and edge cases."""
        p = u.path
        host = self.headers.get("Host", "127.0.0.1")
        base = f"http://{host}"
        R = lambda st, ct, b, ex=None: (st, ct, b if isinstance(b, bytes) else b.encode(), ex or {})

        def page(title: str, body: str, head: str = "") -> bytes:
            return (f"<!doctype html><html><head><title>{html.escape(title)}</title>"
                    f"<link rel='stylesheet' href='/assets/deep.css'>{head}</head>"
                    f"<body><nav><a href='/'>Home</a> <a href='/list?page=1'>List</a></nav>"
                    f"<main>{body}</main></body></html>").encode()

        if p == "/robots.txt":
            return R(200, "text/plain", "User-agent: *\nDisallow: /private/\n")
        if p == "/":
            body = ("<h1>Deep lab</h1><p><a href='relative'>Base-relative link</a></p>"
                    "<p><a href='/pages/p-0000'>First generated page</a> "
                    "<a href='/duplicates/a'>Duplicate A</a> "
                    "<a href='https://external.invalid/not-fetched'>External</a></p>"
                    "<img srcset='/img/small.png 1x, /img/large.png 2x' data-src='/img/lazy.png' alt='synthetic'>"
                    "<form action='/search' method='get'><input name='q'></form>")
            head = "<base href='/base/'><link rel='next' href='/list?page=2'>"
            return R(200, "text/html", page("Deep home", body, head))
        if p == "/base/relative":
            return R(200, "text/html", page("Base relative", "<p>Resolved through the document base element.</p>"))
        if p == "/list":
            n = max(1, min(3, int(q.get("page", "1") or "1")))
            nxt = f"<link rel='next' href='/list?page={n+1}'>" if n < 3 else ""
            return R(200, "text/html", page(f"List page {n}", f"<p>Page {n} of the synthetic paginated list.</p>", nxt))
        if p.startswith("/pages/p-"):
            try:
                n = int(p.rsplit("-", 1)[1])
            except ValueError:
                return None
            if 0 <= n < 260:
                return R(200, "text/html", page(f"Generated {n}", f"<p>Synthetic generated page {n}.</p>"
                                                  f"<p><a href='/pages/p-{(n+1) % 260:04d}'>Next generated page</a></p>"))
        if p in ("/duplicates/a", "/duplicates/b"):
            return R(200, "text/html", page("Identical synthetic page", "<p>This body is byte-identical.</p>"))
        if p == "/orphan-deep":
            return R(200, "text/html", page("Orphan deep", "<p>Only the sitemap declares this page.</p>"))
        if p == "/private/secret":
            return R(200, "text/html", page("Private", "<p>Robots-disallowed synthetic page.</p>"))
        if p == "/old":
            return R(302, "text/html", b"", {"Location": "/pages/p-0002"})
        if p == "/search":
            return R(200, "text/html", page("Search", f"<p>Results for {html.escape(q.get('q', ''))}</p>"))
        if p == "/api/deep-data":
            return R(200, "application/json", json.dumps({"synthetic": True, "items": []}))
        if p == "/assets/deep.css":
            return R(200, "text/css", "body{font-family:sans-serif}")
        if p == "/assets/deep.js":
            return R(200, "application/javascript", "fetch('/api/deep-data').then(r => r.json()).then(console.log);")
        if p == "/img/small.png" or p == "/img/large.png" or p == "/img/lazy.png":
            return R(200, "image/png", b"\x89PNG\r\n\x1a\nsynthetic")
        if p == "/sitemap.xml":
            sets = "".join(f"<sitemap><loc>{base}/sitemaps/set-{i}.xml</loc></sitemap>" for i in range(5))
            return R(200, "application/xml", f"<?xml version='1.0'?><sitemapindex>{sets}</sitemapindex>")
        if p.startswith("/sitemaps/set-") and p.endswith(".xml"):
            try:
                i = int(p.rsplit("-", 1)[1].split(".", 1)[0])
            except ValueError:
                return None
            if not 0 <= i < 5:
                return None
            locs = [f"{base}/pages/p-{n:04d}" for n in range(i * 52, min((i + 1) * 52, 260))]
            if i == 0:
                locs += [f"{base}/orphan-deep", f"{base}/duplicates/a", f"{base}/duplicates/b",
                         f"{base}/old", f"{base}/private/secret"]
            xml = "<?xml version='1.0'?><urlset>" + "".join(f"<url><loc>{x}</loc></url>" for x in locs) + "</urlset>"
            return R(200, "application/xml", xml)
        return None

    def _map(self, u, q, secure: bool):
        p = u.path
        R = lambda st, ct, b, ex=None: (st, ct, b if isinstance(b, bytes) else b.encode(), ex or {})
        if p == "/":
            body = ("<p>Synthetic application map fixture.</p><form action='/search' method='get'><input name='q' type='search' required></form>"
                    "<p><a href='/services/consulting'>Consulting</a> <a href='/blog/post-1'>Release notes</a> "
                    "<a href='/docs/manual.pdf'>Manual (PDF)</a></p><img src='/assets/logo.png' alt='logo'>")
            return R(200, "text/html", _map_page("Map Home", body))
        if p == "/about":
            return R(200, "text/html", _map_page("Map About", "<p>About this synthetic app.</p><p><a href='/services'>Services</a></p>"))
        if p == "/services":
            return R(200, "text/html", _map_page("Map Services", "<p><a href='/services/consulting'>Consulting</a></p>"))
        if p == "/services/consulting":
            return R(200, "text/html", _map_page("Map Consulting", "<p>Consulting details.</p><p><a href='/blog/post-1'>Case note</a></p>"))
        if p in ("/services/cloud", "/orphan-page"):
            return R(200, "text/html", _map_page("Map Cloud" if "cloud" in p else "Map Orphan", "<p>Discovered through the sitemap.</p>"))
        if p == "/blog":
            return R(200, "text/html", _map_page("Map Blog", "<p><a href='/blog/post-1'>Post one</a></p>"))
        if p == "/blog/post-1":
            return R(200, "text/html", _map_page("Map Post", "<p>Post body.</p><p><a href='/docs'>Docs</a></p>"))
        if p == "/docs":
            return R(200, "text/html", _map_page("Map Docs", "<p><a href='/docs/manual.pdf'>Manual</a></p>"))
        if p == "/account/login" and self.command == "POST":
            return R(200, "text/html", _map_page("Map Signed In", "<p>Synthetic sign-in acknowledgement. No session was created.</p>"))
        if p == "/account/login":
            csrf = "<input type='hidden' name='csrf_token' value='synthetic-token'>" if secure else ""
            return R(200, "text/html", _map_page("Map Sign In", f"<form action='/account/login' method='post'>{csrf}<input name='username' autocomplete='username'><input name='password' type='password' autocomplete='current-password'><button type='submit'>Sign in</button></form>"))
        if p == "/search":
            return R(200, "text/html", _map_page("Map Search", f"<p>Results for {html.escape(q.get('q', ''))}</p>"))
        if p == "/sitemap.xml":
            locs = ["/", "/about", "/services", "/services/consulting", "/services/cloud", "/blog", "/blog/post-1",
                    "/docs", "/account/login", "/orphan-page", "/private/note"]
            xml = "<?xml version='1.0'?><urlset>" + "".join(f"<url><loc>{self.headers.get('Host', '127.0.0.1')}{x}</loc></url>" for x in locs) + "</urlset>"
            # The loc values need a scheme for urljoin; return absolute URLs.
            host = self.headers.get("Host", "127.0.0.1")
            xml = "<?xml version='1.0'?><urlset>" + "".join(f"<url><loc>http://{host}{x}</loc></url>" for x in locs) + "</urlset>"
            return R(200, "application/xml", xml)
        if p == "/openapi.json":
            return R(200, "application/json", json.dumps(MAP_OPENAPI_GOOD if secure else MAP_OPENAPI_BAD))
        if p in ("/api/items", "/api/items/1"):
            return R(200, "application/json", json.dumps({"items": [{"id": "1", "name": "synthetic"}]}))
        if p == "/assets/site.css":
            return R(200, "text/css", "body{font-family:sans-serif}")
        if p == "/assets/app.js":
            return R(200, "application/javascript", "fetch('/api/items').then(r => r.json()).then(console.log);")
        if p == "/assets/logo.png":
            return R(200, "image/png", b"\x89PNG\r\n\x1a\nsynthetic")
        if p == "/assets/font.woff2":
            return R(200, "font/woff2", b"synthetic-font")
        if p == "/docs/manual.pdf":
            return R(200, "application/pdf", b"%PDF-1.4 synthetic")
        return None

    def _wp(self, u, vuln: bool):
        p = u.path
        core = "6.0.1" if vuln else "6.5.0"
        plug = "1.2.0" if vuln else "2.0.0"
        def r(status, ctype, body, extra=None):
            return status, ctype, body if isinstance(body, bytes) else body.encode(), extra or {}
        if p == "/":
            page = (f"<html><head><meta name='generator' content='WordPress {core}'>"
                    f"<link rel='https://api.w.org/' href='/wp-json/'>"
                    f"<link rel='stylesheet' href='/wp-includes/css/dist/block-library/style.min.css?ver={core}'>"
                    f"<link rel='stylesheet' href='/wp-content/themes/apex-lab-theme/style.css?ver=1.0.0'>"
                    f"<link rel='stylesheet' href='/wp-content/plugins/apex-demo-gallery/assets/gallery.css?ver={plug}'>"
                    f"<script src='/wp-includes/js/wp-embed.min.js?ver={core}'></script>"
                    f"<script src='/wp-includes/js/wp-util.min.js?ver={core}'></script>"
                    f"<script src='/wp-content/plugins/apex-demo-gallery/assets/gallery.js?ver={plug}'></script>"
                    f"<script src='/wp-content/plugins/stray-plugin/one.js'></script>"
                    "</head><body><h1>Lab WP</h1></body></html>")
            return r(200, "text/html; charset=utf-8", page)
        if p == "/wp-json/" or p == "/wp-json":
            return r(200, "application/json", json.dumps(_wp_index(vuln)))
        if p == "/wp-login.php":
            return r(200, "text/html", "<form name='loginform'><input id='user_login' name='log'><input name='pwd'></form>")
        if p == "/feed/":
            return r(200, "application/rss+xml", f"<rss><channel><generator>https://wordpress.org/?v={core}</generator></channel></rss>")
        if p == "/readme.html" and vuln:
            return r(200, "text/html", f"<html><body><h1>WordPress</h1><p>Version {core}</p></body></html>")
        if p == "/xmlrpc.php" and vuln:
            return r(405, "text/plain", "XML-RPC server accepts POST requests only.")
        if p == "/wp-content/plugins/apex-demo-gallery/readme.txt":
            return r(200, "text/plain", f"=== APEX Demo Gallery ===\nStable tag: {plug}\n")
        if p == "/wp-content/themes/apex-lab-theme/style.css":
            return r(200, "text/css", "/*\nTheme Name: APEX Lab Theme\nVersion: 1.0.0\n*/")
        if p == "/wp-content/debug.log" and vuln:
            return r(200, "text/plain", "[19-Dec-2026] PHP Notice: synthetic\n")
        if p == "/wp-config.php.bak" and vuln:
            return r(200, "application/octet-stream", "<?php // synthetic lab backup, no real secrets")
        if p == "/wp-content/uploads/" and vuln:
            return r(200, "text/html", "<html><head><title>Index of /wp-content/uploads</title></head><body><h1>Index of /wp-content/uploads</h1></body></html>")
        return r(404, "text/html", "<h1>Not Found</h1>")

    def do_GET(self):
        self._respond(False)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._body = self.rfile.read(n) if n else b""
        self._respond(False)

    def do_HEAD(self):
        self._respond(True)

    def do_OPTIONS(self):
        self._respond(False)


class LabServer:
    def __init__(self, kind: str, host: str = "127.0.0.1", port: int = 0) -> None:
        h = type(f"H_{kind}", (Handler,), {"kind": kind})
        self.httpd = ThreadingHTTPServer((host, port), h)
        self.kind = kind
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        h, p = self.httpd.server_address[:2]
        return f"http://{h}:{p}"

    def start(self) -> "LabServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()


KINDS = ["vuln", "clean", "wp-vuln", "wp-clean", "soft404", "map", "map-clean", "deep", "edge-vuln", "edge-clean"]
