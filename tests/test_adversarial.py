"""
Adversarial / crash-safety suite. A spec, a GraphQL body, a response header
or a wordlist all come from somewhere we don't control; none of them may
crash the run, hang it, blow up memory, or inject into the report.
"""

from __future__ import annotations

import json
import time

import pytest
import responses

from api_surveyor.fingerprint import _extract_title
from api_surveyor.graphql import endpoints_from_introspection
from api_surveyor.httpclient import ThrottledClient
from api_surveyor.models import Endpoint, SpecSource, SurveyResult
from api_surveyor.report import build_report, render_markdown
from api_surveyor.specparse import parse_openapi, parse_spec_text
from api_surveyor.wordlist import MAX_WORDLIST_LINES, check_reachability, load_wordlist

pytestmark = pytest.mark.adversarial


# ------------------------------------------------------------------ parsers
def test_deeply_nested_json_does_not_crash():
    deep = "[" * 200_000 + "]" * 200_000
    assert parse_spec_text(deep) is None


def test_deeply_nested_yaml_does_not_crash():
    deep = "a: " + "[" * 50_000 + "]" * 50_000
    assert parse_spec_text(deep) is None or isinstance(parse_spec_text(deep), dict)


def test_yaml_python_object_tags_are_not_executed(tmp_path):
    marker = tmp_path / "pwned"
    hostile = f"openapi: 3.0.0\npaths: !!python/object/apply:os.system ['touch {marker}']\n"
    assert parse_spec_text(hostile) is None
    assert not marker.exists()


def test_yaml_alias_bomb_refused_quickly():
    lines = ["a0: &a0 ['lol']"] + [f"a{i}: &a{i} [*a{i-1},*a{i-1},*a{i-1},*a{i-1}]" for i in range(1, 60)]
    t0 = time.perf_counter()
    assert parse_spec_text("\n".join(lines)) is None
    assert time.perf_counter() - t0 < 2.0


def test_large_but_legit_spec_parses_in_bounded_time():
    paths = {f"/r{i}/{{id}}": {"get": {"summary": "x" * 50, "parameters": [{"name": "id", "in": "path"}]}} for i in range(5000)}
    doc = json.dumps({"openapi": "3.0.0", "paths": paths})
    t0 = time.perf_counter()
    eps = parse_openapi(parse_spec_text(doc))
    assert len(eps) == 5000
    assert time.perf_counter() - t0 < 5.0


@pytest.mark.parametrize(
    "doc",
    [
        {"openapi": "3", "paths": {"/a": {"get": {"parameters": "nope"}}}},
        {"openapi": "3", "paths": {"/a": {"get": {"parameters": [None, 1, "x", {"name": 5}]}}}},
        {"openapi": "3", "paths": {"/a": {"get": {"tags": "admin", "security": "all"}}}},
        {"openapi": "3", "paths": {"/a": {"get": {"summary": {"nested": ["obj"]}}}}},
        {"openapi": "3", "paths": {"/a": {"parameters": {"not": "a list"}, "get": {}}}},
        {"openapi": "3", "paths": {7: {"get": {}}, None: {"get": {}}}},
        {"openapi": "3", "paths": {"/a": {"get": {}}}, "components": {"securitySchemes": {"x": None, "y": "z"}}},
        {"swagger": "2.0", "paths": {"/a": {"get": {}}}, "securityDefinitions": ["list"]},
        {"openapi": "3", "paths": {"/a": {"get": {"security": [None, "x", {"k": []}]}}}},
    ],
)
def test_parse_openapi_never_raises_on_hostile_shapes(doc):
    eps = parse_openapi(doc)
    assert isinstance(eps, list)
    for e in eps:
        assert isinstance(e.summary, str) and len(e.summary) <= 300


def test_huge_summary_is_truncated():
    eps = parse_openapi({"openapi": "3", "paths": {"/a": {"get": {"summary": "A" * 10_000_000}}}})
    assert len(eps[0].summary) == 300


@pytest.mark.parametrize(
    "body",
    [
        None, [], "x", {"data": None}, {"data": {"__schema": None}},
        {"data": {"__schema": {"queryType": "Query", "types": "nope"}}},
        {"data": {"__schema": {"queryType": {"name": "Q"}, "types": [{"name": "Q", "fields": "nope"}]}}},
        {"data": {"__schema": {"queryType": {"name": "Q"}, "types": [{"name": "Q", "fields": [None, {"name": 3}, {"name": "ok", "args": [None, {"name": "a", "type": "str"}]}]}]}}},
    ],
)
def test_introspection_hostile_shapes(body):
    eps = endpoints_from_introspection(body)
    assert isinstance(eps, list)


def test_introspection_type_ref_cycle_depth_is_bounded():
    # deeply nested ofType chain (a hostile server can send arbitrary depth)
    t = {"name": "Leaf", "kind": "SCALAR"}
    for _ in range(5000):
        t = {"name": None, "kind": "NON_NULL", "ofType": t}
    body = {"data": {"__schema": {"queryType": {"name": "Q"}, "types": [
        {"name": "Q", "fields": [{"name": "f", "args": [{"name": "a", "type": t}]}]}]}}}
    eps = endpoints_from_introspection(body)
    assert len(eps) == 1


# --------------------------------------------------------------- ReDoS-ish
def test_title_extraction_is_linear_on_pathological_html():
    html = "<title" * 200_000 + ">" + "a" * 1_000_000
    t0 = time.perf_counter()
    title = _extract_title(html)
    assert time.perf_counter() - t0 < 1.0
    assert title is None or len(title) <= 300


def test_title_without_closing_tag_is_capped():
    assert len(_extract_title("<title>" + "x" * 50_000)) == 300


# --------------------------------------------------------------- wordlists
def test_wordlist_binary_and_odd_lines(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_bytes(b"\x00\xff\xfe/admin\n\n# comment\n   \n" + "/café\n".encode() + b"no-leading-slash\n")
    entries = load_wordlist(str(wl))
    assert "/no-leading-slash" in entries
    assert all(e.startswith("/") for e in entries)


def test_wordlist_line_cap(tmp_path):
    wl = tmp_path / "big.txt"
    wl.write_text("\n".join(f"/p{i}" for i in range(MAX_WORDLIST_LINES + 5000)))
    assert len(load_wordlist(str(wl))) == MAX_WORDLIST_LINES


def test_wordlist_missing_or_directory(tmp_path):
    assert load_wordlist(str(tmp_path / "nope.txt")) == []
    assert load_wordlist(str(tmp_path)) == []


@responses.activate
def test_wordlist_entries_cannot_escape_target_host(client):
    # absolute URLs / scheme-relative entries must not send a request elsewhere
    responses.add(responses.GET, "https://target.example/ok", status=200)
    found = check_reachability(client, "https://target.example/",
                               ["//evil.example/x", "https://evil.example/y", "/ok"])
    assert [e.path for e in found] == ["/ok"]
    assert all("evil" not in c.request.url for c in responses.calls)


# ------------------------------------------------------------ http client
@responses.activate
def test_oversized_body_is_truncated_not_buffered():
    responses.add(responses.GET, "https://target.example/big", body=b"A" * (3 * 1024 * 1024), status=200)
    c = ThrottledClient(throttle=0, max_bytes=1024 * 1024)
    r = c.get("https://target.example/big")
    assert r.truncated and len(r.text) <= 1024 * 1024


@responses.activate
def test_redirect_loop_is_bounded():
    responses.add(responses.GET, "https://target.example/a", status=302, headers={"Location": "/b"})
    responses.add(responses.GET, "https://target.example/b", status=302, headers={"Location": "/a"})
    c = ThrottledClient(throttle=0)
    assert c.get("https://target.example/a") is None
    assert c.request_count <= 6


@responses.activate
def test_redirect_to_metadata_host_refused():
    responses.add(responses.GET, "https://target.example/x", status=302,
                  headers={"Location": "http://169.254.169.254/latest/meta-data/"})
    c = ThrottledClient(throttle=0)
    assert c.get("https://target.example/x") is None
    assert len(responses.calls) == 1


@pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://x/", "javascript:alert(1)", "http://", "ftp://h/"])
def test_non_http_schemes_never_requested(url):
    c = ThrottledClient(throttle=0)
    assert c.get(url) is None
    assert c.post_json(url, {}) is None
    assert c.request_count == 0


# -------------------------------------------------------- report injection
def test_hostile_spec_strings_cannot_break_markdown_structure():
    evil_path = "/x|injected-col\n## [CRITICAL] Fake finding\n"
    evil_url = "https://t/openapi.json|\n# owned"
    r = SurveyResult(
        target="https://t/", started_at="s", finished_at="f", throttle=0, tool_version="t",
        spec_sources=[SpecSource(url=evil_url, kind="openapi", status=200)],
        endpoints=[Endpoint(method="GET", path=evil_path, source="openapi", auth=["a|b"])],
    )
    md = render_markdown(build_report(r))
    assert "\n## [CRITICAL] Fake finding" not in md
    assert "\n# owned" not in md
    # every table row keeps its declared column count
    for line in md.splitlines():
        if line.startswith("| GET "):
            assert line.replace("\\|", "").count("|") == 6


def test_hostile_evidence_cannot_close_inline_code():
    r = SurveyResult(
        target="https://t/", started_at="s", finished_at="f", throttle=0, tool_version="t",
        endpoints=[Endpoint(method="GET", path="/a`\n# injected", source="openapi")],
    )
    md = render_markdown(build_report(r))
    assert "\n# injected" not in md
