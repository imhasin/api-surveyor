"""
Deterministic, in-process fake API host used by both the integration tests
and the benchmark harness.

A "site" is a plain JSON-serialisable dict (see benchmark/corpus/v1/sites/*.json):

    {
      "id": "site-001",
      "category": "openapi3-json-standard",
      "static":   {"/openapi.json": {"status": 200, "content_type": "...", "body": "..."}},
      "graphql":  {"/graphql": "introspection" | "no-introspection" | "errors-shaped-rest"},
      "graphql_schema": {...introspection body...} | null,
      "live_paths": ["/v1/users", ...],     # concrete routes answering 200/401
      "soft404": false,                     # true -> every unknown path is 200 text/html
      "truth": {...}                        # ground truth, ignored by the server
    }

The server binds to 127.0.0.1 on an ephemeral port only - never to a public
interface - and does no filesystem access: everything it serves comes from
the site dict.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

MAX_POST_BODY = 64 * 1024

_SOFT404_HTML = b"<html><head><title>Welcome</title></head><body>Not much here.</body></html>"


def _make_handler(site: dict):
    static = site.get("static") or {}
    graphql = site.get("graphql") or {}
    schema = site.get("graphql_schema")
    live = set(site.get("live_paths") or [])
    soft404 = bool(site.get("soft404"))
    server_header = site.get("server_header", "fakeapi/1.0")

    class Handler(BaseHTTPRequestHandler):
        server_version = server_header
        sys_version = ""

        def log_message(self, fmt, *args):  # keep test/benchmark output quiet
            pass

        def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _path(self) -> str:
            return self.path.split("?", 1)[0].split("#", 1)[0]

        def do_HEAD(self):  # noqa: N802
            self.do_GET()

        def do_GET(self):  # noqa: N802
            path = self._path()
            if path in static:
                entry = static[path]
                self._send(int(entry.get("status", 200)), entry.get("body", "").encode(), entry.get("content_type", "text/plain"))
                return
            if path in live:
                # realistic, path-dependent body (identical bodies everywhere
                # would look like a wildcard host to length-based heuristics)
                self._send(200, json.dumps({"resource": path, "items": [], "count": len(path) * 7}).encode())
                return
            if path in graphql:
                self._send(405, b'{"errors": [{"message": "GET not supported"}]}')
                return
            if path == "/":
                self._send(200, b"<html><head><title>API host</title></head><body></body></html>", "text/html")
                return
            if soft404:
                self._send(200, _SOFT404_HTML, "text/html")
                return
            self._send(404, b'{"error": "not found"}')

        def do_POST(self):  # noqa: N802
            path = self._path()
            try:
                length = min(int(self.headers.get("Content-Length") or 0), MAX_POST_BODY)
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            mode = graphql.get(path)
            if mode is None:
                if soft404:
                    self._send(200, _SOFT404_HTML, "text/html")
                else:
                    self._send(404, b'{"error": "not found"}')
                return
            if mode == "errors-shaped-rest":
                # a plain REST endpoint whose error envelope happens to look
                # GraphQL-ish - a deliberate hard negative
                self._send(400, b'{"errors": [{"message": "invalid request body"}]}')
                return
            try:
                query = json.loads(raw or b"{}").get("query", "")
            except (ValueError, AttributeError):
                self._send(400, b'{"errors": [{"message": "bad json"}]}')
                return
            if "__schema" in str(query):
                if mode == "introspection" and schema is not None:
                    self._send(200, json.dumps(schema).encode())
                else:
                    self._send(200, b'{"errors": [{"message": "GraphQL introspection is not allowed"}]}')
                return
            self._send(200, b'{"data": {"__typename": "Query"}}')

        do_PUT = do_POST  # noqa: N815
        do_DELETE = do_POST  # noqa: N815

    return Handler


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # scanners hang up early; that's not an error here
        pass


class FakeApiServer:
    """Context manager: `with FakeApiServer(site) as base_url: ...`"""

    def __init__(self, site: dict) -> None:
        self.site = site
        self._httpd: Optional[_QuietServer] = None
        self._thread: Optional[threading.Thread] = None

    def __enter__(self) -> str:
        self._httpd = _QuietServer(("127.0.0.1", 0), _make_handler(self.site))
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}/"

    def __exit__(self, *exc) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
