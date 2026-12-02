"""
Orchestration: wires discovery, GraphQL, wordlist and fingerprint modules
into one SurveyResult. Kept separate from cli.py so it's directly testable
without going through argparse/subprocess.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from typing import Optional

from . import __version__
from .discovery import discover_graphql_endpoints, discover_openapi_specs
from .fingerprint import fingerprint_host
from .graphql import endpoints_from_introspection
from .httpclient import ThrottledClient, UnsafeUrlError, validate_url
from .models import SurveyResult
from .report import build_report
from .specparse import parse_openapi
from .wordlist import check_reachability, load_wordlist


@dataclass
class SurveyOptions:
    throttle: float = 0.5
    timeout: float = 10.0
    max_requests: int = 500
    verify_tls: bool = True
    headers: Optional[dict] = None
    allow_cross_host_redirects: bool = False
    probe_specs: bool = True
    probe_graphql: bool = True
    introspect_graphql: bool = True
    fingerprint: bool = True
    use_httpx: bool = True
    wordlist_path: Optional[str] = None
    max_wordlist_paths: int = 2000


def normalize_target(target: str) -> str:
    if "://" not in target:
        target = f"https://{target}"
    if not target.endswith("/"):
        target += "/"
    return validate_url(target)


def run_survey(target: str, options: SurveyOptions) -> SurveyResult:
    try:
        base_url = normalize_target(target)
    except UnsafeUrlError as exc:
        raise ValueError(f"invalid target: {exc}") from exc

    started_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
    client = ThrottledClient(
        throttle=options.throttle,
        timeout=(min(options.timeout, 10), options.timeout),
        max_requests=options.max_requests,
        verify_tls=options.verify_tls,
        headers=options.headers,
        allow_cross_host_redirects=options.allow_cross_host_redirects,
    )

    result = SurveyResult(
        target=base_url,
        started_at=started_at,
        finished_at="",
        throttle=options.throttle,
        tool_version=__version__,
    )

    if options.probe_specs:
        for spec_source, doc in discover_openapi_specs(client, base_url):
            result.spec_sources.append(spec_source)
            result.endpoints.extend(parse_openapi(doc, source_url=spec_source.url))

    if options.probe_graphql:
        for spec_source, schema in discover_graphql_endpoints(client, base_url, options.introspect_graphql):
            result.spec_sources.append(spec_source)
            if schema:
                result.endpoints.extend(endpoints_from_introspection(schema, url=spec_source.url))

    wordlist_count = 0
    if options.wordlist_path:
        candidates = load_wordlist(options.wordlist_path)
        wordlist_count = len(candidates)
        result.endpoints.extend(check_reachability(client, base_url, candidates, options.max_wordlist_paths))

    if options.fingerprint:
        result.fingerprint = fingerprint_host(client, base_url, use_httpx=options.use_httpx)

    result.meta.update(
        {
            "wordlist_used": bool(options.wordlist_path),
            "wordlist_count": wordlist_count,
            "requests_made": client.request_count,
            "max_requests": options.max_requests,
        }
    )
    result.finished_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
    return build_report(result)
