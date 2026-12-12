"""
Merge/dedupe the raw discovery output into one SurveyResult, derive the
"so what" findings from it, and render --json / --report (Markdown).
"""

from __future__ import annotations

import json
import os
import re
from typing import Iterable

from .models import Endpoint, Finding, SurveyResult, sev_rank
from .ranking import rank

_SEV_MD_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")


def _md_flat(value) -> str:
    """Flatten a target-controlled string onto one line and drop terminal control
    characters (ESC etc.): the report goes to a terminal by default, and the
    string comes from the target's spec/headers/pages."""
    flat = " ".join(str(value).replace("\r", "\n").split("\n"))
    return _CONTROL.sub("", flat)


def _md_line(value) -> str:
    """Single-line value that can't start a new Markdown block (heading, list
    item, fake finding) or inject raw HTML into a rendered report."""
    return _md_flat(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _md_cell(value) -> str:
    """Single-line value that also can't add or close table columns."""
    return _md_line(value).replace("|", "\\|")


def _md_code(value) -> str:
    """Single-line value for inside `inline code` - backticks can't close it."""
    return _md_flat(value).replace("`", "'")


def _auth_text(e: Endpoint) -> str:
    detail = {d.get("scheme"): d for d in e.auth_details if isinstance(d, dict)}
    out = []
    for name in e.auth:
        d = detail.get(name)
        if not d:
            out.append(name)
            continue
        bits = [d.get("type", "")]
        if d.get("in") or d.get("name"):
            bits.append(f"{d.get('in', '')} {d.get('name', '')}".strip())
        if d.get("http_scheme"):
            bits.append(d["http_scheme"])
        out.append(f"{name} ({', '.join(b for b in bits if b)})")
    return ", ".join(out)


def dedupe_endpoints(endpoints: Iterable[Endpoint]) -> list[Endpoint]:
    """Merge endpoints that share (method, path) across sources - a route
    seen in both the OpenAPI spec and the wordlist sweep should appear once,
    with the richer metadata kept."""
    merged: dict[tuple[str, str], Endpoint] = {}
    for ep in endpoints:
        key = ep.key()
        if key not in merged:
            merged[key] = ep
            continue
        existing = merged[key]
        if len(ep.parameters) > len(existing.parameters):
            existing.parameters = ep.parameters
        if ep.auth and not existing.auth:
            existing.auth = ep.auth
            existing.auth_details = ep.auth_details
        if ep.summary and not existing.summary:
            existing.summary = ep.summary
        if ep.status is not None and existing.status is None:
            existing.status = ep.status
        for tag in ep.tags:
            if tag not in existing.tags:
                existing.tags.append(tag)
        if ep.source != existing.source and f"also:{ep.source}" not in existing.tags:
            existing.tags.append(f"also:{ep.source}")
    return rank(list(merged.values()))


def derive_findings(result: SurveyResult) -> list[Finding]:
    """Turn the raw inventory/fingerprint into ranked observations. These
    are discovery/documentation notes, not confirmed vulnerabilities -
    severity reflects how worth a human look each one is."""
    findings: list[Finding] = list(result.findings)

    authed = bool(result.meta.get("auth_supplied"))
    for src in result.spec_sources:
        if src.kind in ("openapi", "swagger"):
            findings.append(
                Finding(
                    id=f"spec-exposed:{src.url}",
                    title="API spec reachable" if authed else "API spec publicly reachable",
                    detail=(f"A {src.kind} document is served at {src.url} (read with the credentials you supplied; it may "
                            "not be public)." if authed else
                            f"A {src.kind} document is served at {src.url} with no authentication required to read it.")
                    + (" It sits above the target's path (host root)." if src.scope == "host-root" else ""),
                    severity="low",
                    noise="passive",
                    confidence=1.0,
                    category="spec-discovery",
                    evidence=f"HTTP {src.status} GET {src.url}",
                    recommendation="Expected for a public API; for an internal/partner API, confirm this exposure is intended.",
                )
            )
        elif src.kind == "graphql-introspection":
            findings.append(
                Finding(
                    id=f"graphql-introspection:{src.url}",
                    title="GraphQL introspection is enabled",
                    detail=f"{src.url} answers the standard __schema introspection query, revealing the full "
                    "query/mutation/subscription surface including fields not otherwise documented.",
                    severity="medium",
                    noise="low",
                    confidence=1.0,
                    category="spec-discovery",
                    evidence=f"GET/POST {src.url}",
                    recommendation="Disable introspection in production, or confirm it's intentionally left on for this environment.",
                )
            )
        elif src.kind in ("swagger-ui", "redoc", "rapidoc", "graphiql"):
            label = {"swagger-ui": "Swagger UI", "redoc": "ReDoc", "rapidoc": "RapiDoc", "graphiql": "GraphQL IDE (GraphiQL/Altair/Playground)"}[src.kind]
            findings.append(
                Finding(
                    id=f"docs-ui:{src.url}",
                    title=f"{label} exposed",
                    detail=f"An interactive API documentation page is served at {src.url}; it lets a visitor browse (and for "
                    "Swagger UI/GraphiQL, call) every operation the backend declares.",
                    severity="low",
                    noise="low",
                    confidence=0.9,
                    category="spec-discovery",
                    evidence=f"HTTP {src.status} GET {src.url}",
                    recommendation="Read the page's spec URL / schema; expected in dev, worth confirming in production.",
                )
            )
        elif src.kind == "actuator":
            findings.append(
                Finding(
                    id=f"actuator:{src.url}",
                    title="Spring Boot Actuator index exposed",
                    detail=f"{src.url} lists management endpoints; env, mappings, heapdump or jolokia, if present, can disclose "
                    "configuration, the full route table or memory contents.",
                    severity="medium",
                    noise="low",
                    confidence=0.9,
                    category="spec-discovery",
                    evidence=f"HTTP {src.status} GET {src.url}",
                    recommendation="Review the exposed links manually; restrict management endpoints in production.",
                )
            )
        elif src.kind == "route-index":
            findings.append(
                Finding(
                    id=f"route-index:{src.url}",
                    title="JSON route index exposed",
                    detail=f"{src.url} returns a JSON document listing API routes (not an OpenAPI spec); the paths it names were "
                    "added to the inventory (source=route-index, methods as the document groups them).",
                    severity="low",
                    noise="low",
                    confidence=0.6,
                    category="spec-discovery",
                    evidence=f"HTTP {src.status} GET {src.url}",
                )
            )
        elif src.kind == "graphql-suggestions":
            findings.append(
                Finding(
                    id=f"graphql-suggestions:{src.url}",
                    title="GraphQL introspection disabled but field names leak via suggestions",
                    detail=f"{src.url} refuses introspection yet answers misspelled fields with 'Did you mean ...', which "
                    "reveals real root field names. They were added to the inventory (arguments unknown).",
                    severity="medium",
                    noise="low",
                    confidence=0.8,
                    category="spec-discovery",
                    evidence=f"POST {src.url}",
                    recommendation="Disable field suggestions in production (e.g. a no-suggestions validation rule).",
                )
            )
        elif src.kind == "graphql-detected":
            findings.append(
                Finding(
                    id=f"graphql-detected:{src.url}",
                    title="GraphQL endpoint found (introspection not confirmed)",
                    detail=f"{src.url} responds in a GraphQL-shaped way but introspection wasn't run or didn't return a schema.",
                    severity="info",
                    noise="low",
                    confidence=0.7,
                    category="spec-discovery",
                    evidence=f"POST {src.url}",
                )
            )

    # only OpenAPI/Swagger carries auth metadata; GraphQL introspection and
    # suggestions say nothing about auth, so counting them would be noise
    unauthenticated = [e for e in result.endpoints if e.source == "openapi" and not e.auth]
    total_spec_eps = [e for e in result.endpoints if e.source == "openapi"]
    if unauthenticated and total_spec_eps:
        findings.append(
            Finding(
                id="unauthenticated-endpoints",
                title=f"{len(unauthenticated)} of {len(total_spec_eps)} declared endpoints have no auth requirement",
                detail="These operations don't list a security requirement in the spec (either globally or per-operation). "
                "That can be intentional (public endpoints) or a gap worth confirming manually.",
                severity="medium" if len(unauthenticated) > len(total_spec_eps) / 2 else "low",
                noise="passive",
                confidence=0.6,
                category="endpoint-inventory",
                evidence=", ".join(f"{e.method} {e.path}" for e in unauthenticated),
            )
        )

    fp = result.fingerprint
    if fp:
        if fp.server:
            findings.append(
                Finding(
                    id="server-header-disclosure",
                    title=f"Server header discloses: {fp.server}",
                    detail="The Server response header reveals the web server/version in use.",
                    severity="info",
                    noise="passive",
                    confidence=1.0,
                    category="fingerprint",
                    evidence=f"Server: {fp.server}",
                )
            )
        if fp.powered_by:
            findings.append(
                Finding(
                    id="powered-by-disclosure",
                    title=f"X-Powered-By discloses: {fp.powered_by}",
                    detail="The X-Powered-By response header reveals backend framework/version information.",
                    severity="info",
                    noise="passive",
                    confidence=1.0,
                    category="fingerprint",
                    evidence=f"X-Powered-By: {fp.powered_by}",
                )
            )

    for e in result.endpoints:
        if e.source != "wordlist" or e.status is None:
            continue
        if e.status == 500:
            findings.append(
                Finding(
                    id=f"wordlist-500:{e.path}",
                    title=f"{e.path} returned HTTP 500",
                    detail="An unhandled server error on a bare reachability check can indicate unvalidated input "
                    "or a path worth exploring manually (with caution, and in-scope).",
                    severity="low",
                    noise="low",
                    confidence=0.5,
                    category="endpoint-inventory",
                    evidence=f"GET {e.path} -> HTTP 500",
                )
            )

    wl = result.meta.get("wordlist")
    if isinstance(wl, dict):
        if wl.get("catch_all_detected") or wl.get("suppressed_as_not_found"):
            findings.append(
                Finding(
                    id="wordlist-catch-all",
                    title=f"Target answers unknown paths with a catch-all; {wl.get('suppressed_as_not_found', 0)} wordlist hits suppressed",
                    detail="Random non-existent paths did not return a plain 404 (SPA index, framework error page or gateway). "
                    "Wordlist hits identical to that answer were dropped as not-found; what remains differs from the catch-all.",
                    severity="info", noise="low", confidence=0.9, category="wordlist",
                    evidence=f"{wl.get('baseline_probes', 0)} baseline probe(s)",
                )
            )
        if wl.get("capped_by"):
            findings.append(
                Finding(
                    id="wordlist-capped",
                    title=f"Wordlist sweep incomplete: {wl.get('requested', 0)} of {wl.get('available', 0)} entries requested",
                    detail=f"The sweep stopped early ({wl.get('capped_by')}). Raise --max-requests / --max-wordlist-paths, or "
                    "split the wordlist, if the remainder matters.",
                    severity="low", noise="low", confidence=1.0, category="wordlist",
                    evidence=f"capped_by={wl.get('capped_by')}",
                )
            )

    top = [e for e in result.endpoints if e.interest >= 40][:10]
    if top:
        findings.append(
            Finding(
                id="high-interest-endpoints",
                title=f"{len(top)} endpoint(s) worth a first look",
                detail="Ranked by name/parameter heuristics (admin, debug, command, file, credential, privilege fields...). "
                "A triage aid, not a vulnerability claim. Top reasons: "
                + "; ".join(f"{e.method} {e.path} ({', '.join(e.interest_reasons[:2])})" for e in top[:5]),
                severity="low", noise="passive", confidence=0.5, category="endpoint-inventory",
                evidence=", ".join(f"{e.method} {e.path}" for e in top),
            )
        )

    unique: dict[str, Finding] = {}
    for f in findings:
        unique.setdefault(f.id, f)
    findings = list(unique.values())
    findings.sort(key=lambda f: (-sev_rank(f.severity), f.id))
    return findings


def build_report(result: SurveyResult) -> SurveyResult:
    """Dedupe endpoints and (re-)derive findings in place, returning the
    same SurveyResult ready to render."""
    result.endpoints = dedupe_endpoints(result.endpoints)
    result.findings = derive_findings(result)
    return result


def to_json(result: SurveyResult) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=False)


def render_markdown(result: SurveyResult) -> str:
    lines: list[str] = []
    lines.append(f"# API surface report: {_md_line(result.target)}")
    lines.append("")
    lines.append(f"- Scanned: {result.started_at} -> {result.finished_at}")
    lines.append(f"- Throttle: {result.throttle}s between requests")
    lines.append(f"- Tool: api-surveyor {result.tool_version}")
    lines.append("")

    lines.append("## Methodology / OpSec summary")
    lines.append("")
    lines.append("What was probed, and how noisy each step was:")
    lines.append("")
    lines.append("| Step | Noise |")
    lines.append("|---|---|")
    lines.append("| Common OpenAPI/Swagger path probing | low (fixed candidate list, one request each) |")
    lines.append("| Common GraphQL path probing + optional introspection | low |")
    lines.append("| Wildcard calibration (2 random absent paths per base) | low |")
    lines.append("| Docs UI pages (Swagger UI / ReDoc / GraphiQL) and the spec URLs they name | low |")
    lines.append("| Host fingerprint (headers / optional httpx) | passive |")
    if result.meta.get("wordlist_used"):
        lines.append(f"| Wordlist reachability sweep ({result.meta.get('wordlist_count', 0)} paths) | user-controlled (opt-in) |")
    lines.append("")

    lines.append("## Spec sources")
    lines.append("")
    if result.spec_sources:
        lines.append("| URL | Kind | Status |")
        lines.append("|---|---|---|")
        for s in result.spec_sources:
            lines.append(f"| {_md_cell(s.url)} | {_md_cell(s.kind)} | {s.status} |")
    else:
        lines.append("_No OpenAPI/Swagger/GraphQL spec found at the probed locations._")
    lines.append("")

    lines.append("## Endpoint inventory")
    lines.append("")
    if result.endpoints:
        lines.append(f"{len(result.endpoints)} unique method+path combinations.")
        lines.append("")
        lines.append("Most interesting first (score = triage heuristic, see Findings).")
        lines.append("")
        lines.append("| Score | Method | Path | Source | Auth | Status | Why |")
        lines.append("|---|---|---|---|---|---|---|")
        for e in result.endpoints:
            auth = _md_cell(_auth_text(e)) if e.auth else "-"
            status = e.status if e.status is not None else "-"
            why = _md_cell("; ".join(e.interest_reasons[:3])) if e.interest_reasons else ""
            scope = " (host root)" if e.scope == "host-root" else ""
            lines.append(f"| {e.interest} | {_md_cell(e.method)} | {_md_cell(e.path)}{scope} | {_md_cell(e.source)} | {auth} | {status} | {why} |")
    else:
        lines.append("_No endpoints enumerated._")
    lines.append("")

    lines.append("## Fingerprint")
    lines.append("")
    fp = result.fingerprint
    if fp:
        lines.append(f"- Method: {fp.via}")
        lines.append(f"- Server: {_md_line(fp.server or '(not disclosed)')}")
        lines.append(f"- X-Powered-By: {_md_line(fp.powered_by or '(not disclosed)')}")
        lines.append(f"- Title: {_md_line(fp.title or '(none)')}")
        lines.append(f"- Technologies: {_md_line(', '.join(fp.technologies)) if fp.technologies else '(none identified)'}")
    else:
        lines.append("_Fingerprint skipped or failed._")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if result.findings:
        for f in result.findings:
            lines.append(f"### [{_SEV_MD_LABEL.get(f.severity, f.severity.upper())}] {_md_line(f.title)}")
            lines.append("")
            lines.append(_md_line(f.detail))
            lines.append("")
            lines.append(f"- Category: {f.category}")
            lines.append(f"- Noise: {f.noise}  |  Confidence: {f.confidence:.1f}")
            if f.evidence:
                lines.append(f"- Evidence: `{_md_code(f.evidence)}`")
            if f.recommendation:
                lines.append(f"- Next step: {_md_line(f.recommendation)}")
            lines.append("")
    else:
        lines.append("_No findings._")
    lines.append("")

    return "\n".join(lines)
