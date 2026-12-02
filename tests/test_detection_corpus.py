"""
Table-driven detection tests over a labelled corpus of positives AND
negatives. Each row carries its expected label plus, where the code assigns
one, the expected severity/confidence - asserting on the score, not just on
"found / not found".
"""

from __future__ import annotations

import pytest
import responses

from api_surveyor.fingerprint import _tech_from_headers
from api_surveyor.graphql import probe_graphql_endpoint
from api_surveyor.models import Endpoint, FingerprintResult, SpecSource, SurveyResult
from api_surveyor.report import derive_findings
from api_surveyor.specparse import detect_spec_kind, parse_spec_text

# --------------------------------------------------------------- spec detection
SPEC_CORPUS = [
    # (label, body, expected kind)
    ("oas3-json", '{"openapi": "3.1.0", "paths": {}}', "openapi"),
    ("oas3-yaml", "openapi: 3.0.0\npaths:\n  /a: {get: {}}\n", "openapi"),
    ("swagger2-json", '{"swagger": "2.0", "paths": {"/x": {}}}', "swagger"),
    ("swagger2-yaml", "swagger: '2.0'\npaths: {}\n", "swagger"),
    ("introspection-body", '{"data": {"__schema": {"types": []}}}', "graphql-introspection"),
    # negatives
    ("json-status-ok", '{"status": "ok"}', None),
    ("oas-without-paths", '{"openapi": "3.0.0"}', None),
    ("oas-paths-string", '{"openapi": "3.0.0", "paths": "see docs"}', None),
    ("swagger-ui-html", "<html><title>Swagger UI</title></html>", None),
    ("plain-text", "API docs coming soon", None),
    ("json-list", '[{"openapi": "3.0.0", "paths": {}}]', None),
    ("empty", "", None),
    ("yaml-scalar", "openapi", None),
    ("data-without-schema", '{"data": {"users": []}}', None),
]


@pytest.mark.parametrize("label,body,expected", SPEC_CORPUS, ids=[r[0] for r in SPEC_CORPUS])
def test_spec_kind_corpus(label, body, expected):
    doc = parse_spec_text(body)
    kind = detect_spec_kind(doc) if doc is not None else None
    assert kind == expected


def test_spec_corpus_is_balanced():
    pos = sum(1 for r in SPEC_CORPUS if r[2])
    neg = len(SPEC_CORPUS) - pos
    assert pos >= 5 and neg >= 5


# ------------------------------------------------------------- GraphQL probing
GQL_URL = "https://target.example/graphql"
GQL_CORPUS = [
    # (label, status, content-type, body, detected?)
    ("data-typename-200", 200, "application/json", '{"data": {"__typename": "Query"}}', True),
    ("errors-200", 200, "application/json", '{"errors": [{"message": "Cannot query field"}]}', True),
    ("data-null-with-errors-400", 400, "application/json", '{"data": null, "errors": [{"message": "x"}]}', True),
    ("errors-graphql-media-type-400", 400, "application/graphql-response+json", '{"errors": [{"message": "x"}]}', True),
    # negatives
    ("rest-errors-envelope-400", 400, "application/json", '{"errors": [{"message": "invalid request body"}]}', False),
    ("rest-errors-envelope-422", 422, "application/json", '{"errors": ["name is required"]}', False),
    ("errors-not-a-list-200", 200, "application/json", '{"errors": "nope"}', False),
    ("html-404", 404, "text/html", "<html>not found</html>", False),
    ("json-ok", 200, "application/json", '{"ok": true}', False),
    ("json-array", 200, "application/json", '[{"data": 1}]', False),
    ("empty-200", 200, "application/json", "", False),
]


@pytest.mark.parametrize("label,status,ctype,body,detected", GQL_CORPUS, ids=[r[0] for r in GQL_CORPUS])
@responses.activate
def test_graphql_probe_corpus(client, label, status, ctype, body, detected):
    responses.add(responses.POST, GQL_URL, body=body, status=status, content_type=ctype)
    assert (probe_graphql_endpoint(client, GQL_URL) is not None) is detected


# --------------------------------------------------------- header fingerprinting
TECH_CORPUS = [
    ("nginx", {"Server": "nginx/1.25.3"}, ["nginx"]),
    ("openresty-is-not-nginx-alone", {"Server": "openresty/1.21"}, ["OpenResty"]),
    ("kestrel+aspnet", {"Server": "Kestrel", "X-AspNet-Version": "4.0"}, ["ASP.NET", "Kestrel/.NET"]),
    ("express-powered", {"X-Powered-By": "Express"}, ["Express (Node.js)"]),
    ("php-powered", {"X-Powered-By": "PHP/8.2.1"}, ["PHP"]),
    ("cloudflare-ray", {"Server": "cloudflare", "CF-Ray": "abc"}, ["Cloudflare"]),
    ("aws-amzn", {"x-amzn-RequestId": "1"}, ["AWS"]),
    ("rate-limit-gw", {"X-RateLimit-Limit": "100"}, ["API gateway / rate limiting"]),
    # negatives
    ("no-headers", {}, []),
    ("unknown-server", {"Server": "fakeapi/1.0"}, []),
    ("misleading-header-name", {"X-Server-Hint": "nginx"}, []),
]


@pytest.mark.parametrize("label,headers,expected", TECH_CORPUS, ids=[r[0] for r in TECH_CORPUS])
def test_tech_fingerprint_corpus(label, headers, expected):
    assert _tech_from_headers(headers) == sorted(expected)


# ------------------------------------------------- finding severity / confidence
def _result(**kw) -> SurveyResult:
    base = dict(target="https://t/", started_at="", finished_at="", throttle=0.0, tool_version="t")
    base.update(kw)
    return SurveyResult(**base)


def _ep(path, auth=None, source="openapi", status=None):
    return Endpoint(method="GET", path=path, source=source, auth=auth or [], status=status)


FINDING_CORPUS = [
    # (label, result, finding id prefix, severity, confidence) ; severity None == must NOT appear
    ("introspection-enabled", _result(spec_sources=[SpecSource("https://t/graphql", "graphql-introspection", 200)]),
     "graphql-introspection:", "medium", 1.0),
    ("graphql-detected-only", _result(spec_sources=[SpecSource("https://t/graphql", "graphql-detected", 200, 0.7)]),
     "graphql-detected:", "info", 0.7),
    ("spec-exposed", _result(spec_sources=[SpecSource("https://t/openapi.json", "openapi", 200)]),
     "spec-exposed:", "low", 1.0),
    ("mostly-unauth", _result(endpoints=[_ep("/a"), _ep("/b"), _ep("/c", ["bearer"])]),
     "unauthenticated-endpoints", "medium", 0.6),
    ("minority-unauth", _result(endpoints=[_ep("/a"), _ep("/b", ["k"]), _ep("/c", ["k"])]),
     "unauthenticated-endpoints", "low", 0.6),
    ("exactly-half-unauth-is-low", _result(endpoints=[_ep("/a"), _ep("/b", ["k"])]),
     "unauthenticated-endpoints", "low", 0.6),
    ("all-authed", _result(endpoints=[_ep("/a", ["k"])]), "unauthenticated-endpoints", None, None),
    ("wordlist-only-not-counted-as-unauth", _result(endpoints=[_ep("/x", source="wordlist", status=200)]),
     "unauthenticated-endpoints", None, None),
    ("wordlist-500", _result(endpoints=[_ep("/debug", source="wordlist", status=500)]), "wordlist-500:", "low", 0.5),
    ("wordlist-403-is-not-a-finding", _result(endpoints=[_ep("/admin", source="wordlist", status=403)]),
     "wordlist-", None, None),
    ("server-header", _result(fingerprint=FingerprintResult(server="nginx")), "server-header-disclosure", "info", 1.0),
    ("no-server-header", _result(fingerprint=FingerprintResult()), "server-header-disclosure", None, None),
]


@pytest.mark.parametrize("label,result,prefix,severity,confidence", FINDING_CORPUS, ids=[r[0] for r in FINDING_CORPUS])
def test_finding_scores(label, result, prefix, severity, confidence):
    matches = [f for f in derive_findings(result) if f.id.startswith(prefix)]
    if severity is None:
        assert matches == []
        return
    assert len(matches) == 1
    assert matches[0].severity == severity
    assert matches[0].confidence == pytest.approx(confidence)


def test_findings_sorted_by_severity_desc():
    r = _result(
        spec_sources=[SpecSource("https://t/graphql", "graphql-introspection", 200),
                      SpecSource("https://t/openapi.json", "openapi", 200)],
        fingerprint=FingerprintResult(server="nginx"),
    )
    sevs = [f.severity for f in derive_findings(r)]
    order = ["critical", "high", "medium", "low", "info"]
    assert sevs == sorted(sevs, key=order.index)
