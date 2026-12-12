"""
Orchestration: wires discovery, GraphQL, wordlist and fingerprint modules
into one SurveyResult. Kept separate from cli.py so it's directly testable
without going through argparse/subprocess.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from typing import Optional

from . import __version__, calibrate
from .discovery import (
    DiscoveryContext,
    Observation,
    discover_actuator,
    discover_graphql_endpoints,
    discover_linked_specs,
    discover_openapi_specs,
    discover_route_indexes,
    discover_ui_pages,
    probe_bases,
)
from .fingerprint import fingerprint_host
from .graphql import endpoints_from_introspection
from .httpclient import ThrottledClient, UnsafeUrlError, validate_url
from .models import Finding, SpecSource, SurveyResult
from .report import build_report
from .specparse import parse_openapi
from .wordlist import load_wordlist, sweep


@dataclass
class SurveyOptions:
    throttle: float = 0.5
    timeout: float = 10.0
    max_requests: int = 500
    max_runtime: Optional[float] = 300.0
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
    probe_methods: bool = False


def normalize_target(target: str) -> str:
    if "://" not in target:
        target = f"https://{target}"
    if not target.endswith("/"):
        target += "/"
    return validate_url(target)


MAX_GATED_FINDINGS = 6  # more than this on one host looks like a gateway, not specific specs

_OBS_TEXT = {
    "auth-gated": (
        "Docs/spec location exists but is auth-gated",
        "low",
        "{url} answered HTTP {status} while unknown paths did not, so something real is here behind authentication "
        "(e.g. FastAPI /docs and /openapi.json with a bearer token).",
        "Re-run with credentials: -H 'Authorization: Bearer <token>' (or -H 'Cookie: ...', --header-env).",
    ),
    "method-not-allowed": (
        "Docs/spec location answers 405 Method Not Allowed",
        "info",
        "{url} exists but rejects GET (Allow: {detail}). A POST-only or verb-restricted route is still a route.",
        "Try the methods named in Allow by hand; the survey itself stays read-only.",
    ),
    "oversized": (
        "Spec location exceeds the response size cap",
        "info",
        "{url} returned a JSON/YAML body larger than the client's size cap; it was not parsed.",
        "Fetch it with curl and review it directly.",
    ),
    "external-spec-url": (
        "Docs page names an off-host spec URL (not fetched)",
        "info",
        "{url} was referenced by a docs page but is on a different host/port than the target, so it was not requested.",
        "If it is in scope, run api-surveyor against that host directly.",
    ),
}


def _observation_findings(observations: list[Observation]) -> list[Finding]:
    findings: list[Finding] = []
    by_kind: dict[str, list[Observation]] = {}
    seen: set[tuple[str, str]] = set()
    for o in observations:
        if (o.kind, o.url) in seen:
            continue
        seen.add((o.kind, o.url))
        by_kind.setdefault(o.kind, []).append(o)
    for kind, obs in by_kind.items():
        title, sev, detail, rec = _OBS_TEXT[kind]
        if len(obs) > MAX_GATED_FINDINGS:
            findings.append(Finding(
                id=f"{kind}:many", title=f"{title} ({len(obs)} locations)", severity="info",
                detail=f"{len(obs)} different locations behave this way; that looks like a host-wide behaviour (an auth wall, "
                       "a catch-all or a size-hungry proxy) rather than specific specs, so they are summarised in one finding.",
                category="spec-discovery", noise="low", confidence=0.5,
                evidence=", ".join(o.url for o in obs[:8]), recommendation=rec))
            continue
        for o in obs:
            findings.append(Finding(
                id=f"{kind}:{o.url}", title=title, severity=sev, detail=detail.format(url=o.url, status=o.status, detail=o.detail or "n/a"),
                category="spec-discovery", noise="low", confidence=0.8 if kind == "auth-gated" else 0.7,
                evidence=f"HTTP {o.status} GET {o.url}" if o.status else o.url, recommendation=rec))
    return findings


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
        max_runtime=options.max_runtime,
    )

    result = SurveyResult(
        target=base_url,
        started_at=started_at,
        finished_at="",
        throttle=options.throttle,
        tool_version=__version__,
    )
    ctx = DiscoveryContext()
    seen_sources: set[str] = set()

    def add_source(src: SpecSource) -> bool:
        if src.url in seen_sources:
            return False
        seen_sources.add(src.url)
        result.spec_sources.append(src)
        return True

    bases = probe_bases(base_url)
    for base, scope in bases:
        if not (options.probe_specs or options.probe_graphql):
            break
        baseline = calibrate.learn(client, base)
        if client.aborted_reason:
            break
        if options.probe_specs:
            specs = discover_openapi_specs(client, base, ctx, baseline, scope)
            discover_ui_pages(client, base, ctx, baseline)
            specs += discover_linked_specs(client, base, ctx, baseline, scope)
            for spec_source, doc in specs:
                if add_source(spec_source):
                    eps = parse_openapi(doc, source_url=spec_source.url)
                    for e in eps:
                        e.scope = scope
                    result.endpoints.extend(eps)
            for page in ctx.ui_pages:
                add_source(SpecSource(url=page.url, kind=page.kind, status=200, confidence=0.9,
                                      scope=scope))
            for discover in (discover_actuator, discover_route_indexes) if scope == "target" else ():
                srcs, eps = discover(client, base, baseline)
                for src in srcs:
                    add_source(src)
                for e in eps:
                    e.scope = scope
                result.endpoints.extend(eps)
        if options.probe_graphql and scope == "target":
            for spec_source, schema, suggested in discover_graphql_endpoints(client, base, options.introspect_graphql, ctx, scope):
                if not add_source(spec_source):
                    continue
                if schema:
                    result.endpoints.extend(endpoints_from_introspection(schema, url=spec_source.url))
                result.endpoints.extend(suggested)

    sweep_stats = None
    if options.wordlist_path and not client.aborted_reason:
        candidates = load_wordlist(options.wordlist_path)
        sweep_stats = sweep(client, base_url, candidates, options.max_wordlist_paths, options.probe_methods)
        result.endpoints.extend(sweep_stats.endpoints)

    if options.fingerprint and not client.aborted_reason:
        result.fingerprint = fingerprint_host(client, base_url, use_httpx=options.use_httpx)

    result.findings.extend(_observation_findings(ctx.observations))
    result.meta.update(
        {
            "wordlist_used": bool(options.wordlist_path),
            "wordlist_count": sweep_stats.available if sweep_stats else 0,
            "requests_made": client.request_count,
            "auth_supplied": bool(options.headers),
            "max_requests": options.max_requests,
            "responses_received": client.responses_received,
            "aborted": client.aborted_reason or "",
            "bases_probed": [b for b, _ in bases],
        }
    )
    if sweep_stats is not None:
        result.meta["wordlist"] = {
            "available": sweep_stats.available,
            "requested": sweep_stats.requested,
            "suppressed_as_not_found": sweep_stats.suppressed,
            "catch_all_detected": sweep_stats.catch_all,
            "capped_by": sweep_stats.capped_by,
            "baseline_probes": sweep_stats.baseline_probes,
        }
    if client.responses_received == 0:
        result.findings.append(Finding(
            id="target-unreachable", title="Target did not respond", severity="medium", category="connectivity",
            detail=f"No HTTP response was received from {base_url} ({client.aborted_reason or 'no reply'}). "
                   "An empty inventory here means nothing was surveyed, not that the host is clean.",
            noise="low", confidence=1.0, evidence=f"{client.request_count} request(s) sent, 0 answered",
            recommendation="Check the URL, scheme (http/https), port, VPN/route and --insecure for self-signed TLS."))
    elif client.aborted_reason:
        result.findings.append(Finding(
            id="survey-aborted", title=f"Survey stopped early: {client.aborted_reason}", severity="low", category="connectivity",
            detail="The survey stopped before finishing its probes, so the inventory may be incomplete.",
            noise="low", confidence=1.0, evidence=f"{client.request_count} request(s) sent, {client.responses_received} answered"))
    result.finished_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
    return build_report(result)
