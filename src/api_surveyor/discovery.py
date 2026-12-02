"""
Spec discovery: probe a short, fixed list of common OpenAPI/Swagger/GraphQL
locations under the target's base URL. This is intentionally small and
on-by-default (it's the "where do you usually find a spec" list, not a
brute force) - the much longer, opt-in path list lives in wordlist.py and
is only touched when the user passes --wordlist.
"""

from __future__ import annotations

from urllib.parse import urljoin

from .graphql import introspect, probe_graphql_endpoint
from .httpclient import ThrottledClient
from .models import SpecSource
from .specparse import detect_spec_kind, parse_spec_text

OPENAPI_CANDIDATE_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.json",
    "/swagger.yaml",
    "/api-docs",
    "/api-docs.json",
    "/v1/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/api/v1/openapi.json",
    "/api/v1/swagger.json",
    "/swagger/v1/swagger.json",
    "/docs/openapi.json",
    "/.well-known/openapi.json",
)

GRAPHQL_CANDIDATE_PATHS = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphql/console",
    "/gql",
    "/query",
)


def discover_openapi_specs(client: ThrottledClient, base_url: str) -> list[tuple[SpecSource, dict]]:
    """Returns [(SpecSource, parsed_doc), ...] for every candidate path that
    answered with a parseable OpenAPI/Swagger document."""
    found: list[tuple[SpecSource, dict]] = []
    for path in OPENAPI_CANDIDATE_PATHS:
        url = urljoin(base_url, path)
        resp = client.get(url)
        if resp is None or resp.status_code != 200:
            continue
        doc = parse_spec_text(resp.text)
        if doc is None:
            continue
        kind = detect_spec_kind(doc)
        if kind not in ("openapi", "swagger"):
            continue
        found.append((SpecSource(url=resp.url, kind=kind, status=resp.status_code), doc))
    return found


def discover_graphql_endpoints(
    client: ThrottledClient, base_url: str, do_introspect: bool
) -> list[tuple[SpecSource, dict | None]]:
    """Returns [(SpecSource, introspection_body_or_None), ...] for every
    candidate path that looks like a live GraphQL endpoint."""
    found: list[tuple[SpecSource, dict | None]] = []
    for path in GRAPHQL_CANDIDATE_PATHS:
        url = urljoin(base_url, path)
        probe = probe_graphql_endpoint(client, url)
        if probe is None:
            continue
        schema = introspect(client, url) if do_introspect else None
        kind = "graphql-introspection" if schema else "graphql-detected"
        found.append((SpecSource(url=url, kind=kind, status=200, confidence=1.0 if schema else 0.7), schema))
    return found
