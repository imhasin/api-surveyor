"""
Spec discovery: probe a fixed list of common OpenAPI/Swagger/GraphQL
locations relative to the target (and, when the target URL carries a path,
also at the host root), recognise Swagger UI / ReDoc / GraphiQL pages and
follow the spec URLs they name, and note locations that exist but are gated
(401/403/405). Intentionally bounded and on-by-default (it's the "where do
you usually find a spec" list, not a brute force) - the much longer, opt-in
path list lives in wordlist.py and is only touched when the user passes
--wordlist.

Security notes: candidate paths are fixed constants, URLs extracted from
pages/specs are only fetched when they stay on the target's host and port
(same_host), and every response is already size-capped by the HTTP client.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from . import ui
from .calibrate import Baseline, join_path
from .graphql import harvest_suggestions, introspect, probe_graphql_endpoint
from .httpclient import ThrottledClient, same_host
from .models import Endpoint, SpecSource
from .specparse import detect_spec_kind, parse_spec_text

OPENAPI_CANDIDATE_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.json",
    "/swagger.yaml",
    "/swagger.yml",
    "/api-docs",
    "/api-docs.json",
    "/api-docs/swagger.json",
    "/api-docs/v1/swagger.json",
    "/api-docs/default",
    "/v1/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/api-docs",
    "/api/v1/api-docs",
    "/api/v2/api-docs",
    "/api/v3/api-docs",
    "/api/openapi.json",
    "/api/openapi.yaml",
    "/api/swagger.json",
    "/api/swagger.yaml",
    "/api/v1/openapi.json",
    "/api/v1/swagger.json",
    "/api/v2/openapi.json",
    "/api/v2/swagger.json",
    "/api/v3/openapi.json",
    "/v1/openapi.json",
    "/v1/swagger.json",
    "/v2/openapi.json",
    "/v2/swagger.json",
    "/v3/openapi.json",
    "/swagger/v1/swagger.json",
    "/swagger/v2/swagger.json",
    "/swagger/doc.json",
    "/swagger/docs/v1",
    "/swagger/swagger.json",
    "/swagger/openapi.json",
    "/swagger-ui/swagger.json",
    "/swagger-ui/openapi.json",
    "/api/swagger/docs/v1",
    "/api/swagger/v1/swagger.json",
    "/docs/openapi.json",
    "/docs/swagger.json",
    "/docs/v1/swagger.json",
    "/docs/api-docs",
    "/api/docs/swagger.json",
    "/api/docs/openapi.json",
    "/apidocs/swagger.json",
    "/apispec_1.json",
    "/apispec.json",
    "/doc.json",
    "/docs.json",
    "/spec",
    "/spec.json",
    "/api/spec",
    "/api/schema/",
    "/api/schema.json",
    "/api/openapi",
    "/api-json",
    "/api-yaml",
    "/openapi/v1.json",
    "/openapi",
    "/rest/api-docs",
    "/rest/openapi.json",
    "/rest/v1/openapi.json",
    "/restapi/swagger.json",
    "/service/openapi.json",
    "/schema.json",
    "/_openapi",
    "/.well-known/openapi.json",
    "/.well-known/openapi.yaml",
)

GRAPHQL_CANDIDATE_PATHS = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/v2/graphql",
    "/api/v1/graphql",
    "/api/v2/graphql",
    "/graphql/v1",
    "/graphql/api",
    "/graphql/console",
    "/graphql.php",
    "/gql",
    "/query",
    "/api/query",
)

# Spring Boot Actuator index; its _links name the exposed management routes.
ACTUATOR_PATHS = ("/actuator", "/management", "/actuator/")

# Unauthenticated JSON "route list" style indexes (TwoMillion-style /api/v1).
ROUTE_INDEX_PATHS = ("/api", "/api/", "/api/v1", "/api/v1/", "/api/v2", "/v1", "/v2")

MAX_LINKED_SPECS = 12
MAX_ROUTE_INDEX_PATHS = 200


@dataclass
class Observation:
    """A non-spec signal worth reporting: a gated / odd-method / oversized
    spec location, an external URL we deliberately did not fetch, a UI page."""

    kind: str  # "auth-gated" | "method-not-allowed" | "oversized" | "external-spec-url"
    url: str
    status: int = 0
    detail: str = ""


@dataclass
class UiPage:
    url: str
    kind: str
    html: str


@dataclass
class DiscoveryContext:
    observations: list[Observation] = field(default_factory=list)
    ui_pages: list[UiPage] = field(default_factory=list)
    seen_urls: set = field(default_factory=set)


def probe_bases(base_url: str) -> list[tuple[str, str]]:
    """[(base, scope)]: the target itself, plus the host root when the target
    URL carries a path (so a spec above the mount point is still found, but
    labelled as host-root rather than passed off as the target's own)."""
    parts = urlsplit(base_url)
    bases = [(base_url, "target")]
    if parts.path.strip("/"):
        root = f"{parts.scheme}://{parts.netloc}/"
        bases.append((root, "host-root"))
    return bases


def _is_json_like(resp) -> bool:
    ctype = next((str(v) for k, v in resp.headers.items() if k.lower() == "content-type"), "").lower()
    return "json" in ctype or "yaml" in ctype or resp.text.lstrip()[:1] in ("{", "[")


def _allow(resp) -> str:
    return next((str(v) for k, v in resp.headers.items() if k.lower() == "allow"), "")[:200]


def _note_gate(ctx: DiscoveryContext, baseline, resp, url: str, path: str) -> None:
    if resp.status_code in (401, 403):
        if baseline is not None and (baseline.status_is_default(resp.status_code) or baseline.matches(resp, path)):
            return  # a gateway that 401s/403s everything says nothing about this path
        ctx.observations.append(Observation("auth-gated", url, resp.status_code))
    elif resp.status_code == 405:
        ctx.observations.append(Observation("method-not-allowed", url, 405, _allow(resp)))


def fetch_spec(client: ThrottledClient, url: str, ctx: DiscoveryContext | None = None, baseline: Baseline | None = None,
               path: str = "", scope: str = "target"):
    """GET one URL and return (SpecSource, doc) when it is an OpenAPI/Swagger
    document, else None. Oversized bodies are noted, never parsed."""
    resp = client.get(url)
    if resp is None:
        return None
    if ctx is not None and resp.status_code != 200:
        _note_gate(ctx, baseline, resp, resp.url, path or urlsplit(url).path)
    if resp.status_code != 200:
        return None
    if resp.truncated:
        if ctx is not None and _is_json_like(resp):
            ctx.observations.append(Observation("oversized", resp.url, 200, "body exceeds the size cap and was not parsed"))
        return None
    doc = parse_spec_text(resp.text)
    if doc is None:
        return None
    kind = detect_spec_kind(doc)
    if kind not in ("openapi", "swagger"):
        return None
    if ctx is not None:
        if resp.url in ctx.seen_urls:
            return None
        ctx.seen_urls.add(resp.url)
    return SpecSource(url=resp.url, kind=kind, status=resp.status_code, scope=scope), doc


def discover_openapi_specs(
    client: ThrottledClient,
    base_url: str,
    ctx: DiscoveryContext | None = None,
    baseline: Baseline | None = None,
    scope: str = "target",
) -> list[tuple[SpecSource, dict]]:
    """Returns [(SpecSource, parsed_doc), ...] for every candidate path that
    answered with a parseable OpenAPI/Swagger document. Candidates are
    joined onto ``base_url`` keeping its own path."""
    ctx = ctx if ctx is not None else DiscoveryContext()
    found: list[tuple[SpecSource, dict]] = []
    for path in OPENAPI_CANDIDATE_PATHS:
        hit = fetch_spec(client, join_path(base_url, path), ctx, baseline, path, scope)
        if hit:
            found.append(hit)
    return found


def discover_ui_pages(client: ThrottledClient, base_url: str, ctx: DiscoveryContext, baseline: Baseline | None = None) -> None:
    """Find Swagger UI / ReDoc / GraphiQL pages. A page only counts when its
    body carries the product's markers, so a catch-all 200 is ignored."""
    seen_bodies: set = set()
    for path in ui.UI_PATHS:
        resp = client.get(join_path(base_url, path))
        if resp is None or resp.status_code != 200 or resp.truncated:
            continue
        if baseline is not None and baseline.matches(resp, path):
            continue
        kind = ui.classify_ui(resp.text)
        if kind is None or resp.url in ctx.seen_urls:
            continue
        digest = hash(resp.text[:4000])
        if digest in seen_bodies:  # /swagger and /swagger/ redirecting to the same page
            continue
        seen_bodies.add(digest)
        ctx.seen_urls.add(resp.url)
        ctx.ui_pages.append(UiPage(resp.url, kind, resp.text))


def _on_target(base_url: str, url: str) -> bool:
    return same_host(base_url, url)


def discover_linked_specs(
    client: ThrottledClient, base_url: str, ctx: DiscoveryContext, baseline: Baseline | None = None, scope: str = "target"
) -> list[tuple[SpecSource, dict]]:
    """Fetch specs that UI pages / Spring group indexes point at. Off-host
    URLs (e.g. the Swagger UI default petstore) are recorded, never fetched."""
    candidates: list[str] = []

    def add(raw: str, relative_to: str) -> None:
        if not isinstance(raw, str) or not raw or len(raw) > 400:
            return
        absolute = urljoin(relative_to, raw)
        if urlsplit(absolute).scheme not in ("http", "https"):
            return
        if not _on_target(base_url, absolute):
            ctx.observations.append(Observation("external-spec-url", absolute, 0, "named by a docs page; not fetched (off-host)"))
            return
        if absolute not in candidates and absolute not in ctx.seen_urls:
            candidates.append(absolute)

    for page in ctx.ui_pages:
        if page.kind == "graphiql":
            continue
        for u in ui.extract_spec_urls(page.html):
            add(u, page.url)
        for script in ui.extract_init_scripts(page.html)[:2]:
            script_url = urljoin(page.url, script)
            if not _on_target(base_url, script_url):
                continue
            js = client.get(script_url)
            if js is not None and js.status_code == 200 and not js.truncated:
                for u in ui.extract_spec_urls(js.text):
                    add(u, page.url)

    for gpath in ui.GROUP_INDEX_PATHS:
        gurl = join_path(base_url, gpath)
        resp = client.get(gurl)
        if resp is None or resp.status_code != 200 or resp.truncated:
            continue
        if baseline is not None and baseline.matches(resp, gpath):
            continue
        try:
            body = json.loads(resp.text)
        except (ValueError, RecursionError):
            continue
        entries = body if isinstance(body, list) else (body.get("urls") if isinstance(body, dict) else None)
        if isinstance(body, dict) and isinstance(body.get("url"), str):
            add(body["url"], gurl)
        if isinstance(entries, list):
            for entry in entries[:MAX_LINKED_SPECS]:
                if isinstance(entry, dict):
                    add(entry.get("url") or entry.get("location") or "", gurl)

    found: list[tuple[SpecSource, dict]] = []
    for url in candidates[:MAX_LINKED_SPECS]:
        hit = fetch_spec(client, url, ctx, baseline, urlsplit(url).path, scope)
        if hit:
            found.append(hit)
    return found


def discover_graphql_endpoints(
    client: ThrottledClient, base_url: str, do_introspect: bool, ctx: DiscoveryContext | None = None, scope: str = "target"
) -> list[tuple[SpecSource, dict | None, list[Endpoint]]]:
    """Returns [(SpecSource, introspection_body_or_None, suggested_endpoints)]
    for every candidate path that looks like a live GraphQL endpoint. When
    introspection is refused, root fields are recovered from "Did you mean"
    validation errors where the server leaks them."""
    found: list[tuple[SpecSource, dict | None, list[Endpoint]]] = []
    seen: set[str] = set()
    paths = list(GRAPHQL_CANDIDATE_PATHS)
    if ctx is not None:  # endpoints named by a GraphiQL/Altair/Playground page
        for page in ctx.ui_pages:
            if page.kind == "graphiql":
                for ep in ui.extract_graphql_endpoints(page.html)[:3]:
                    if ep.startswith("/") or _on_target(base_url, ep):
                        paths.append(urlsplit(ep).path if "://" in ep else ep)
    for path in paths:
        url = join_path(base_url, path)
        if url in seen:
            continue
        seen.add(url)
        probe = probe_graphql_endpoint(client, url)
        if probe is None:
            continue
        schema = introspect(client, url) if do_introspect else None
        suggested: list[Endpoint] = []
        if schema:
            kind = "graphql-introspection"
        else:
            suggested = harvest_suggestions(client, url) if do_introspect else []
            kind = "graphql-suggestions" if suggested else "graphql-detected"
        conf = 1.0 if schema else (0.8 if suggested else 0.7)
        found.append((SpecSource(url=url, kind=kind, status=200, confidence=conf, scope=scope), schema, suggested))
    return found


def _harvest_paths(node, method: str, out: list, depth: int = 0) -> None:
    """Collect '/path' strings (as keys or values) from a JSON route index,
    attributing the nearest enclosing HTTP-method key."""
    if depth > 6 or len(out) >= MAX_ROUTE_INDEX_PATHS:
        return
    verbs = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                continue
            nm = k.upper() if k.upper() in verbs else method
            if k.startswith("/") and 1 < len(k) <= 200 and " " not in k:
                out.append((method, k))
            _harvest_paths(v, nm, out, depth + 1)
    elif isinstance(node, list):
        for v in node[:MAX_ROUTE_INDEX_PATHS]:
            _harvest_paths(v, method, out, depth + 1)
    elif isinstance(node, str) and node.startswith("/") and 1 < len(node) <= 200 and " " not in node:
        out.append((method, node))


def discover_route_indexes(client: ThrottledClient, base_url: str, baseline: Baseline | None = None) -> tuple[list[SpecSource], list[Endpoint]]:
    """JSON documents at /api, /api/v1, ... that list routes (not a spec)."""
    sources: list[SpecSource] = []
    endpoints: list[Endpoint] = []
    seen_final: set[str] = set()
    for path in ROUTE_INDEX_PATHS:
        resp = client.get(join_path(base_url, path))
        if resp is None or resp.status_code != 200 or resp.truncated or resp.url.rstrip('/') in seen_final:
            continue
        if baseline is not None and baseline.matches(resp, path):
            continue
        try:
            body = json.loads(resp.text)
        except (ValueError, RecursionError):
            continue
        if not isinstance(body, (dict, list)) or detect_spec_kind(body if isinstance(body, dict) else {}):
            continue
        hits: list[tuple[str, str]] = []
        _harvest_paths(body, "GET", hits)
        hits = list(dict.fromkeys(hits))
        if not hits:
            continue
        seen_final.add(resp.url.rstrip('/'))
        sources.append(SpecSource(url=resp.url, kind="route-index", status=200, confidence=0.6))
        self_path = urlsplit(resp.url).path.rstrip("/")
        for method, p in hits:
            if p.rstrip("/") == self_path:
                continue
            endpoints.append(Endpoint(method=method, path=p, source="route-index", tags=["route-index"]))
    return sources, endpoints


def discover_actuator(client: ThrottledClient, base_url: str, baseline: Baseline | None = None) -> tuple[list[SpecSource], list[Endpoint]]:
    """Spring Boot Actuator index: report which management endpoints are exposed."""
    sources: list[SpecSource] = []
    endpoints: list[Endpoint] = []
    for path in ACTUATOR_PATHS:
        resp = client.get(join_path(base_url, path))
        if resp is None or resp.status_code != 200 or resp.truncated:
            continue
        if baseline is not None and baseline.matches(resp, path):
            continue
        try:
            body = json.loads(resp.text)
        except (ValueError, RecursionError):
            continue
        links = body.get("_links") if isinstance(body, dict) else None
        if not isinstance(links, dict) or "self" not in links:
            continue
        sources.append(SpecSource(url=resp.url, kind="actuator", status=200, confidence=0.9))
        base_path = urlsplit(resp.url).path.rstrip("/")
        for name, link in list(links.items())[:60]:
            if name == "self" or not isinstance(name, str) or not isinstance(link, dict):
                continue
            safe = "".join(ch for ch in name if ch.isalnum() or ch in "-_")[:60]
            if safe:
                endpoints.append(Endpoint(method="GET", path=f"{base_path}/{safe}", source="actuator", tags=["actuator"]))
        break
    return sources, endpoints
