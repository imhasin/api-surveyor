"""
Golden-file tests: small synthetic specs in tests/golden/inputs/ are parsed and
the normalized output is compared byte-for-byte with tests/golden/expected/.

After an intentional output change, regenerate and review the diff:

    UPDATE_GOLDEN=1 pytest tests/test_golden.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from api_surveyor.graphql import endpoints_from_introspection
from api_surveyor.models import Endpoint, FingerprintResult, SpecSource, SurveyResult
from api_surveyor.report import build_report, render_markdown, to_json
from api_surveyor.specparse import detect_spec_kind, parse_openapi, parse_spec_text

GOLDEN = Path(__file__).parent / "golden"
UPDATE = os.environ.get("UPDATE_GOLDEN") == "1"


def _check(name: str, actual: str) -> None:
    path = GOLDEN / "expected" / name
    if UPDATE:
        path.write_text(actual, encoding="utf-8")
        return
    assert path.is_file(), f"missing golden file {path}; run with UPDATE_GOLDEN=1"
    expected = path.read_text(encoding="utf-8")
    assert actual == expected, f"output drifted from {path.name}; if intentional, rerun with UPDATE_GOLDEN=1"


def _dump(endpoints: list[Endpoint]) -> str:
    rows = sorted((e.to_dict() for e in endpoints), key=lambda d: (d["path"], d["method"]))
    return json.dumps(rows, indent=1, sort_keys=True) + "\n"


@pytest.mark.parametrize(
    "fixture,kind",
    [("openapi3_shop.json", "openapi"), ("swagger2_legacy.yaml", "swagger")],
)
def test_spec_golden(fixture, kind):
    doc = parse_spec_text((GOLDEN / "inputs" / fixture).read_text(encoding="utf-8"))
    assert doc is not None
    assert detect_spec_kind(doc) == kind
    _check(f"{fixture}.endpoints.json", _dump(parse_openapi(doc)))


def test_graphql_introspection_golden():
    body = json.loads((GOLDEN / "inputs" / "graphql_introspection.json").read_text(encoding="utf-8"))
    eps = endpoints_from_introspection(body)
    # the orphan type must not leak into the inventory
    assert all(e.path != "/ignored" for e in eps)
    _check("graphql_introspection.json.endpoints.json", _dump(eps))


def _fixed_result() -> SurveyResult:
    doc = parse_spec_text((GOLDEN / "inputs" / "openapi3_shop.json").read_text(encoding="utf-8"))
    gql = json.loads((GOLDEN / "inputs" / "graphql_introspection.json").read_text(encoding="utf-8"))
    result = SurveyResult(
        target="https://api.golden.test/",
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:00:05+00:00",
        throttle=0.5,
        tool_version="golden",
        spec_sources=[
            SpecSource(url="https://api.golden.test/openapi.json", kind="openapi", status=200),
            SpecSource(url="https://api.golden.test/graphql", kind="graphql-introspection", status=200),
        ],
        endpoints=parse_openapi(doc)
        + endpoints_from_introspection(gql)
        + [Endpoint(method="GET", path="/api/v1/products", source="wordlist", status=200),
           Endpoint(method="GET", path="/debug", source="wordlist", status=500)],
        fingerprint=FingerprintResult(via="headers", server="nginx/1.25.3", powered_by="Express",
                                      technologies=["Express (Node.js)", "nginx"], title="Shop API", status=200),
        meta={"wordlist_used": True, "wordlist_count": 2, "requests_made": 27, "max_requests": 500},
    )
    return build_report(result)


def test_markdown_report_golden():
    _check("report.md", render_markdown(_fixed_result()))


def test_json_report_golden():
    _check("report.json", to_json(_fixed_result()) + "\n")
