import json

from api_surveyor.models import Endpoint, FingerprintResult, Parameter, SpecSource, SurveyResult
from api_surveyor.report import build_report, dedupe_endpoints, derive_findings, render_markdown, to_json


def _result(**overrides) -> SurveyResult:
    base = dict(
        target="https://target.example/",
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:00:05+00:00",
        throttle=0.5,
        tool_version="0.1.0",
    )
    base.update(overrides)
    return SurveyResult(**base)


def test_dedupe_endpoints_merges_same_method_and_path():
    a = Endpoint(method="get", path="/users", source="openapi", auth=["bearerAuth"])
    b = Endpoint(method="GET", path="/users", source="wordlist", status=200)
    merged = dedupe_endpoints([a, b])
    assert len(merged) == 1
    ep = merged[0]
    assert ep.auth == ["bearerAuth"]
    assert ep.status == 200
    assert "also:wordlist" in ep.tags


def test_dedupe_endpoints_keeps_distinct_paths_separate():
    a = Endpoint(method="GET", path="/users", source="openapi")
    b = Endpoint(method="POST", path="/users", source="openapi")
    c = Endpoint(method="GET", path="/orders", source="openapi")
    merged = dedupe_endpoints([a, b, c])
    assert len(merged) == 3


def test_derive_findings_flags_public_spec_and_introspection():
    result = _result(
        spec_sources=[
            SpecSource(url="https://target.example/openapi.json", kind="openapi", status=200),
            SpecSource(url="https://target.example/graphql", kind="graphql-introspection", status=200),
        ]
    )
    findings = derive_findings(result)
    titles = [f.title for f in findings]
    assert any("publicly reachable" in t for t in titles)
    assert any("introspection is enabled" in t for t in titles)
    # findings must be ranked by severity, highest first
    ranks = [f.severity for f in findings]
    from api_surveyor.models import sev_rank

    assert ranks == sorted(ranks, key=sev_rank, reverse=True)


def test_derive_findings_flags_unauthenticated_endpoints():
    result = _result(
        endpoints=[
            Endpoint(method="GET", path="/public", source="openapi", auth=[]),
            Endpoint(method="GET", path="/private", source="openapi", auth=["bearerAuth"]),
        ]
    )
    findings = derive_findings(result)
    assert any("no auth requirement" in f.title for f in findings)


def test_derive_findings_flags_server_header_disclosure():
    result = _result(fingerprint=FingerprintResult(via="headers", server="nginx/1.18.0"))
    findings = derive_findings(result)
    assert any("Server header discloses" in f.title for f in findings)


def test_derive_findings_handles_empty_result():
    result = _result()
    assert derive_findings(result) == []


def test_build_report_is_idempotent_on_dedupe():
    result = _result(
        endpoints=[
            Endpoint(method="GET", path="/users", source="openapi"),
            Endpoint(method="GET", path="/users", source="wordlist", status=200),
        ]
    )
    built = build_report(result)
    assert len(built.endpoints) == 1


def test_to_json_round_trips_through_json_module():
    result = _result(endpoints=[Endpoint(method="GET", path="/users", source="openapi", parameters=[Parameter(name="id")])])
    text = to_json(result)
    data = json.loads(text)
    assert data["target"] == "https://target.example/"
    assert data["endpoints"][0]["path"] == "/users"
    assert data["endpoints"][0]["parameters"][0]["name"] == "id"


def test_render_markdown_contains_core_sections():
    result = _result(
        endpoints=[Endpoint(method="GET", path="/users", source="openapi")],
        spec_sources=[SpecSource(url="https://target.example/openapi.json", kind="openapi", status=200)],
        fingerprint=FingerprintResult(via="headers", server="nginx"),
    )
    md = render_markdown(build_report(result))
    assert "# API surface report" in md
    assert "## Spec sources" in md
    assert "## Endpoint inventory" in md
    assert "## Fingerprint" in md
    assert "## Findings" in md
    assert "/users" in md


def test_markdown_strips_terminal_escapes_and_html():
    res = _result(target="https://t.example/\x1b]0;x\x07<img src=x onerror=alert(1)>")
    res.fingerprint = FingerprintResult(server="nginx\x1b[2J", via="headers")
    md = render_markdown(build_report(res))
    assert "\x1b" not in md and "\x07" not in md
    assert "<img" not in md
