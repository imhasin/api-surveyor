"""Loopback-only mock servers that reproduce the recon surface of well-known
HTB/OSCP-style boxes and intentionally-vulnerable labs (BackendTwo, Help,
Craft, Interface, TwoMillion, Spring/Swagger-UI stacks, ...). Each scenario is
a function (method, path, headers, body) -> (status, headers, body) served on
127.0.0.1 only. No real target, credential or exploit is involved; the
"secrets" in here are inert placeholders.

    with MockLab("craft") as url: ...
"""
import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

J = {"Content-Type": "application/json"}
H = {"Content-Type": "text/html"}

def spec3(paths, title="t", extra=None):
    d = {"openapi": "3.0.1", "info": {"title": title, "version": "1"}, "paths": paths}
    d.update(extra or {})
    return json.dumps(d)

def op(summary="", params=(), body=None, sec=None):
    o = {"summary": summary, "responses": {"200": {"description": "ok"}}}
    if params: o["parameters"] = [{"name": n, "in": i, "required": r, "schema": {"type": "string"}} for n, i, r in params]
    if body: o["requestBody"] = {"content": {"application/json": {"schema": {"type": "object", "properties": {k: {"type": "string"} for k in body}}}}}
    if sec: o["security"] = [{s: []} for s in sec]
    return o

def gql_schema():
    t = lambda n, k="SCALAR": {"kind": k, "name": n, "ofType": None}
    return {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": None, "subscriptionType": None, "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [{"name": "user", "description": "", "isDeprecated": False, "args": []}], "inputFields": None},
        {"name": "User", "kind": "OBJECT", "fields": [{"name": "username", "description": "", "isDeprecated": False, "args": []}, {"name": "password", "description": "", "isDeprecated": False, "args": []}], "inputFields": None}]}}}

SC = {}
def scenario(f): SC[f.__name__] = f; return f

# each scenario returns handler(method, path, headers, body) -> (status, headers, body)
@scenario
def help_graphql(m, p, h, b):  # HTB Help: node/express-graphql on :3000, root JSON hint, /graphql
    if p == "/": return 200, J, json.dumps({"message": "Hi Shiv, To get access please find the credentials with given query"})
    if p.split("?")[0] == "/graphql":
        q = b.decode(errors="ignore") + p
        if m == "GET" and "query=" not in p: return 400, J, json.dumps({"errors": [{"message": "Must provide query string."}]})
        if "__schema" in q: return 200, J, json.dumps(gql_schema())
        if "__typename" in q: return 200, J, json.dumps({"data": {"__typename": "Query"}})
        return 200, J, json.dumps({"data": {"user": {"username": "x", "password": "y"}}})
    return 404, H, "Cannot GET " + p

def _noint(m, p, h, b, paths=("/graphql",)):
    if p in paths:
        if m == "GET": return 400, J, json.dumps({"errors": [{"message": "GET query missing."}]})
        q = b.decode(errors="ignore")
        if "__schema" in q: return 400, J, json.dumps({"errors": [{"message": "GraphQL introspection is not allowed by Apollo Server, but the query contained __schema or __type."}]})
        if "__typename" in q: return 200, J, json.dumps({"data": {"__typename": "Query"}})
        return 400, J, json.dumps({"errors": [{"message": "Cannot query field \"usr\" on type \"Query\". Did you mean \"user\" or \"users\"?"}]})
    return 404, H, "nf"
@scenario
def graphql_noint(m, p, h, b): return _noint(m, p, h, b)
@scenario
def graphql_noint_api(m, p, h, b): return _noint(m, p, h, b, ("/api/graphql", "/v2/graphql", "/graphql/v1", "/query"))

@scenario
def graphql_ide(m, p, h, b):  # GET-only IDE pages + graphql on /graphql
    if p in ("/graphiql", "/altair", "/playground", "/graphql/playground", "/voyager"): return 200, H, "<html><title>GraphiQL</title>graphiql</html>"
    return _noint(m, p, h, b)

@scenario
def spring(m, p, h, b):
    sp = {"swagger": "2.0", "info": {"title": "spring", "version": "1"}, "basePath": "/", "paths": {"/api/users": {"get": {"summary": "list"}}, "/api/users/{id}": {"delete": {"summary": "del", "parameters": [{"name": "id", "in": "path", "required": True, "type": "string"}]}}}}
    if p == "/v2/api-docs": return 200, J, json.dumps(sp)
    if p in ("/swagger-ui.html", "/swagger-ui/index.html", "/swagger-ui/"): return 200, H, "<title>Swagger UI</title>"
    if p == "/swagger-resources": return 200, J, json.dumps([{"name": "default", "url": "/v2/api-docs", "swaggerVersion": "2.0", "location": "/v2/api-docs"}])
    if p == "/actuator": return 200, {"Content-Type": "application/vnd.spring-boot.actuator.v3+json"}, json.dumps({"_links": {"self": {"href": "http://x/actuator"}, "env": {"href": "x"}, "heapdump": {"href": "x"}, "mappings": {"href": "x"}}})
    if p in ("/actuator/env", "/actuator/mappings", "/actuator/heapdump", "/env", "/mappings", "/health"): return 200, J, "{}"
    return 404, J, json.dumps({"timestamp": "t", "status": 404, "error": "Not Found", "path": p})

@scenario
def spring3(m, p, h, b):
    if p == "/v3/api-docs": return 200, J, spec3({"/api/items": {"get": op("items")}})
    if p == "/v3/api-docs/swagger-config": return 200, J, json.dumps({"configUrl": "/v3/api-docs/swagger-config", "urls": [{"url": "/v3/api-docs/public", "name": "public"}, {"url": "/v3/api-docs/admin", "name": "admin"}]})
    if p == "/v3/api-docs/admin": return 200, J, spec3({"/admin/secret": {"get": op("admin")}})
    if p == "/v3/api-docs/public": return 200, J, spec3({"/api/items": {"get": op("items")}})
    return 404, J, "{}"

@scenario
def swaggerui_html(m, p, h, b):  # Juice-like: /api-docs is HTML UI (301 from no-slash), spec at odd path
    if p == "/api-docs": return 301, {"Location": "/api-docs/"}, ""
    if p == "/api-docs/": return 200, H, "<html><title>Swagger UI</title><script>SwaggerUIBundle({url:'/static/spec-9f3a.json'})</script></html>"
    if p == "/static/spec-9f3a.json": return 200, J, spec3({"/b2b/v2/orders": {"post": op("order", body=["cid", "orderLinesData"])}})
    return 404, H, "nf"

@scenario
def swaggerui_offhost(m, p, h, b):  # docs page whose spec lives on another host (e.g. the Swagger UI default petstore)
    if p == "/docs": return 200, H, "<html><title>Swagger UI</title><script>SwaggerUIBundle({url: 'http://203.0.113.9/v2/swagger.json'})</script></html>"
    return 404, H, "nf"

@scenario
def redirect_spec(m, p, h, b):
    if p == "/swagger.json": return 301, {"Location": "/api/v1/swagger.json"}, ""
    if p == "/openapi.json": return 307, {"Location": "/openapi.json/"}, ""
    if p == "/openapi.json/": return 200, J, spec3({"/r": {"get": op()}})
    if p == "/api/v1/swagger.json": return 200, J, spec3({"/r2": {"get": op()}})
    return 404, H, "nf"

@scenario
def craft(m, p, h, b):  # flask-restplus swagger at /api/swagger.json, apiKey header
    sp = {"swagger": "2.0", "info": {"title": "Craft API", "version": "1.0"}, "basePath": "/api",
      "securityDefinitions": {"apikey": {"type": "apiKey", "in": "header", "name": "X-CRAFT-API-TOKEN"}},
      "paths": {"/auth/login": {"get": {"security": [{"Basic Auth": []}], "summary": "login"}}, "/auth/check": {"get": {"security": [{"apikey": []}]}},
        "/brew/": {"get": {"security": [{"apikey": []}], "parameters": [{"name": "page", "in": "query", "type": "integer"}, {"name": "per_page", "in": "query", "type": "integer"}]},
                   "post": {"security": [{"apikey": []}], "parameters": [{"name": "payload", "in": "body", "schema": {"type": "object", "properties": {"id": {"type": "integer"}, "brewer": {"type": "string"}, "name": {"type": "string"}, "style": {"type": "string"}, "abv": {"type": "string"}}}}]}}}}
    if p == "/api/swagger.json": return 200, J, json.dumps(sp)
    if p == "/api/": return 200, H, "<title>Swagger UI</title>"
    if p == "/api/auth/check": return 401, J, json.dumps({"message": "Invalid token or no token found."})
    return 404, H, "nf"

@scenario
def basepath(m, p, h, b):  # swagger2 basePath + openapi3 servers prefix; app lives under /app/
    sp = {"swagger": "2.0", "info": {"title": "x", "version": "1"}, "basePath": "/api/v1", "paths": {"/users": {"get": {}}}}
    if p == "/app/openapi.json" or p == "/app/swagger.json": return 200, J, json.dumps(sp)
    if p == "/openapi.json": return 200, J, json.dumps(sp)
    return 404, H, "nf"

@scenario
def spec_at_target_prefix(m, p, h, b):  # API mounted at /backend/, spec at /backend/openapi.json only
    if p == "/backend/openapi.json": return 200, J, spec3({"/ping": {"get": op()}})
    if p == "/backend/docs": return 200, H, "<title>Swagger UI</title>"
    return 404, H, "nf"

@scenario
def interface(m, p, h, b):  # HTB Interface: POST-only route; GET -> 404 route not defined
    if p == "/": return 404, H, "File not found."
    if p == "/api": return 404, J, json.dumps({"status": "404", "status_text": "route not defined"})
    if p == "/api/html2pdf":
        if m == "POST":
            try: d = json.loads(b or b"{}")
            except Exception: d = {}
            if "html" in d: return 200, {"Content-Type": "application/pdf"}, "%PDF-"
            return 422, J, json.dumps({"status": "422", "status_text": "missing parameters"})
        return 404, J, json.dumps({"status": "404", "status_text": "route not defined"})
    if p.startswith("/vendor/"): return 403, H, "Forbidden"
    return 404, J, json.dumps({"status": "404", "status_text": "route not defined"})

@scenario
def method405(m, p, h, b):  # classic 404-vs-405 / verb tampering
    if p == "/api/v1/login":
        if m == "POST": return 400, J, json.dumps({"error": "missing username"})
        return 405, {"Allow": "POST, OPTIONS", "Content-Type": "application/json"}, json.dumps({"error": "method not allowed"})
    if p == "/api/v1/users": return (200 if m == "GET" else 405), {"Allow": "GET, PUT, DELETE", "Content-Type": "application/json"}, "[]"
    return 404, J, json.dumps({"error": "not found"})

@scenario
def catchall_spa(m, p, h, b):  # every path 200 HTML (SPA)
    if p == "/openapi.json": return 404, H, "nf"
    return 200, H, "<html><title>App</title><div id=root></div></html>"

@scenario
def catchall_401(m, p, h, b):  # everything 401 (auth gateway) except real paths
    if p == "/api/real": return 401, J, "{}"
    return 401, J, json.dumps({"message": "Unauthorized"})

@scenario
def authspec(m, p, h, b):
    if p in ("/openapi.json", "/docs") and h.get("Authorization") != "Bearer tok123": return 401, J, json.dumps({"detail": "Not authenticated"})
    if p == "/openapi.json": return 200, J, spec3({"/api/v1/user/{user_id}/edit": {"put": op("Edit Profile", [("user_id", "path", True)], body=["profile"], sec=["bearer"])}}, extra={"components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}}})
    if p == "/docs": return 200, H, "<title>Swagger UI</title>"
    return 404, J, "{}"

@scenario
def routes_index(m, p, h, b):  # TwoMillion: /api/v1 returns {"v1": {...routes}} not a spec (needs cookie)
    if p in ("/api/v1", "/api/v1/"):
        if "PHPSESSID" not in h.get("Cookie", ""): return 401, J, "{}"
        return 200, J, json.dumps({"v1": {"user": {"GET": {"/api/v1": "Route List", "/api/v1/invite/how/to/generate": "Instructions"}, "POST": {"/api/v1/invite/generate": "Generate invite code", "/api/v1/user/login": "Login"}}, "admin": {"GET": {"/api/v1/admin/auth": "Check if user is admin"}, "POST": {"/api/v1/admin/vpn/generate": "Generate VPN for specific user"}, "PUT": {"/api/v1/admin/settings/update": "Update user settings"}}}})
    if p == "/api": return 200, H, "x"
    return 404, H, "nf"

_HUGE = '{"openapi":"3.0.0","paths":{' + ",".join('"/p%d":{"get":{}}' % i for i in range(300000)) + "}}"
@scenario
def huge(m, p, h, b): return 200, J, _HUGE
@scenario
def malformed(m, p, h, b):
    if p in ("/openapi.json", "/swagger.json"): return 200, J, '{"openapi": "3.0.0", "paths": {"/a": {"get": {"parameters": [{"$ref": "#/components/parameters/loop"}]}}}, "components": {"parameters": {"loop": {"$ref": "#/components/parameters/loop"}}}}'
    if p == "/openapi.yaml": return 200, {"Content-Type": "text/yaml"}, "openapi: 3.0.0\npaths:\n  /y:\n    get: {}\n  /z: [1,2\n"
    if p == "/graphql": return 200, J, '{"data": {"__schema": null}}'
    return 404, H, "x"

@scenario
def specpath(m, p, h, b):
    sp = MockLab.current_specpath
    if p == sp: return 200, J, spec3({"/hidden/ep": {"get": op("found")}})
    return 404, H, "nf"

@scenario
def redirect_offhost(m, p, h, b):  # spec location redirecting to a different host:port (SSRF-by-redirect)
    if p in ("/openapi.json", "/swagger.json"): return 302, {"Location": MockLab.offhost_url}, ""
    return 404, H, "nf"

@scenario
def tarpit(m, p, h, b):
    time.sleep(MockLab.tarpit_seconds); return 200, J, "{}"

class Hd(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        hs = {k: v for k, v in self.headers.items()}
        self.server.hits.append((self.command, self.path))
        st, hd, out = SC[self.server.sc](self.command, self.path.split("?")[0] if "graphql" not in self.path else self.path, hs, body)
        out = out.encode() if isinstance(out, str) else out
        try:
            self.send_response(st)
            for k, v in hd.items(): self.send_header(k, v)
            self.send_header("Content-Length", str(len(out))); self.end_headers()
            if self.command != "HEAD": self.wfile.write(out)
        except (BrokenPipeError, ConnectionResetError):
            pass
    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = handle_any


class _Server(ThreadingHTTPServer):
    daemon_threads = True


class MockLab:
    current_specpath = "/x"
    offhost_url = ""
    tarpit_seconds = 2.0

    def __init__(self, name, specpath=None):
        self.name = name
        if specpath:
            MockLab.current_specpath = specpath

    def __enter__(self):
        self.server = _Server(("127.0.0.1", 0), Hd)
        self.server.sc = self.name
        self.server.hits = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.hits = self.server.hits
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
