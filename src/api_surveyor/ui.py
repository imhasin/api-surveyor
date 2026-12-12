"""
Documentation/IDE page detection and spec-URL extraction.

Swagger UI, ReDoc and GraphiQL pages are HTML: the spec they render is only
named inside the page (or its initializer script). This module recognises
those pages and pulls out candidate spec / GraphQL endpoint URLs so the
caller can fetch them.

Everything here runs over an already size-capped response body, and every
regular expression is a single bounded-quantifier scan with no nested or
overlapping repetition (linear time, no ReDoS). URLs are only *extracted*
here; the caller decides whether to fetch them and refuses off-host ones.
"""

from __future__ import annotations

import re
from typing import Optional

MAX_SCAN_CHARS = 200_000
MAX_URLS = 20

# (path, kind) probed with one GET each; kind is only trusted after the body
# markers confirm it, so a catch-all 200 never produces a UI finding.
UI_PATHS = (
    "/docs",
    "/redoc",
    "/swagger",
    "/swagger/",
    "/swagger/index.html",
    "/swagger-ui.html",
    "/swagger-ui/",
    "/swagger-ui/index.html",
    "/api-docs/",
    "/api/docs",
    "/api/swagger-ui.html",
    "/documentation",
    "/graphiql",
    "/altair",
    "/playground",
    "/graphql/playground",
    "/voyager",
)

# Spring Boot / springdoc style indexes that name group specs.
GROUP_INDEX_PATHS = ("/swagger-resources", "/v3/api-docs/swagger-config", "/swagger-config")

_URL_ATTR = re.compile(
    r"""(?:\burl|\bspec-url|\bdata-url|\bconfigUrl|\bspecUrl|\bopenapi-url|\bopenapiUrl)\s*[:=]\s*["']([^"'<>\s]{1,300})["']""",
    re.IGNORECASE,
)
_SCRIPT_SRC = re.compile(r"""<script\b[^>]{0,300}?\bsrc\s*=\s*["']([^"'<>\s]{1,200})["']""", re.IGNORECASE)
_GQL_ENDPOINT = re.compile(r"""["']((?:https?://[^"'<>\s/]{1,100})?/[\w./~-]{0,80}(?:graphql|gql|query)[\w./~-]{0,40})["']""", re.IGNORECASE)
_SPECISH = re.compile(r"(?:\.(?:json|ya?ml)(?:$|\?)|api-docs|openapi|swagger|/spec(?:$|[/?])|schema)", re.IGNORECASE)


def classify_ui(html: str) -> Optional[str]:
    """"swagger-ui" | "redoc" | "rapidoc" | "graphiql" | None, from body markers."""
    low = (html or "")[:MAX_SCAN_CHARS].lower()
    if "swagger-ui" in low or "swaggeruibundle" in low or "swagger ui" in low:
        return "swagger-ui"
    if "<redoc" in low or "redoc.standalone" in low or "redoc.init" in low or "redoc-container" in low:
        return "redoc"
    if "<rapi-doc" in low or "rapidoc" in low:
        return "rapidoc"
    if "graphiql" in low or "graphql playground" in low or "graphql-playground" in low or ("altair" in low and "graphql" in low) or "graphql-voyager" in low:
        return "graphiql"
    return None


def extract_spec_urls(html: str) -> list[str]:
    seen: list[str] = []
    for m in _URL_ATTR.finditer((html or "")[:MAX_SCAN_CHARS]):
        u = m.group(1)
        if _SPECISH.search(u) and u not in seen:
            seen.append(u)
        if len(seen) >= MAX_URLS:
            break
    return seen


def extract_init_scripts(html: str) -> list[str]:
    """Same-page script URLs that plausibly hold the Swagger UI config
    (swagger-initializer.js and friends)."""
    out: list[str] = []
    for m in _SCRIPT_SRC.finditer((html or "")[:MAX_SCAN_CHARS]):
        u = m.group(1)
        low = u.lower()
        if ("init" in low or "swagger" in low or "redoc" in low) and u not in out:
            out.append(u)
        if len(out) >= 4:
            break
    return out


def extract_graphql_endpoints(html: str) -> list[str]:
    out: list[str] = []
    for m in _GQL_ENDPOINT.finditer((html or "")[:MAX_SCAN_CHARS]):
        u = m.group(1)
        if u not in out:
            out.append(u)
        if len(out) >= 6:
            break
    return out
