"""
End-to-end tests against a real (ephemeral, loopback-only) HTTP API host.
No mocking of the HTTP layer: requests go over a socket to benchmark/fakeapi.py.

    pytest -m integration
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from api_surveyor.cli import main
from fakeapi import FakeApiServer

pytestmark = pytest.mark.integration

CORPUS = Path(__file__).resolve().parent.parent / "benchmark" / "corpus" / "v1" / "sites"


def _site(category: str) -> dict:
    for f in sorted(CORPUS.glob("site-*.json")):
        site = json.loads(f.read_text(encoding="utf-8"))
        if site["category"] == category:
            return site
    raise LookupError(category)


def _run_cli(capsys, base_url: str, *extra: str) -> dict:
    rc = main([base_url, "--json", "-", "--throttle", "0", "--no-httpx", "-q", *extra])
    assert rc == 0
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("category", ["openapi3-json-standard", "openapi3-yaml-standard", "swagger2-standard"])
def test_rest_spec_inventory_matches_ground_truth(capsys, category):
    site = _site(category)
    with FakeApiServer(site) as url:
        data = _run_cli(capsys, url)
    found = {(e["method"], e["path"]) for e in data["endpoints"] if e["source"] == "openapi"}
    assert found == {tuple(x) for x in site["truth"]["endpoints"]}
    assert [s["url"].replace(url.rstrip("/"), "") for s in data["spec_sources"]] == site["truth"]["spec_urls"]
    assert data["fingerprint"]["server"]


def test_graphql_introspection_end_to_end(capsys):
    site = _site("graphql-introspection")
    with FakeApiServer(site) as url:
        data = _run_cli(capsys, url)
    found = {(e["method"], e["path"]) for e in data["endpoints"] if e["source"] == "graphql"}
    assert found == {tuple(x) for x in site["truth"]["endpoints"]}
    sev = {f["id"].split(":")[0]: f["severity"] for f in data["findings"]}
    assert sev["graphql-introspection"] == "medium"


def test_graphql_without_introspection_is_detected_not_inventoried(capsys):
    site = _site("graphql-no-introspection")
    with FakeApiServer(site) as url:
        data = _run_cli(capsys, url)
    assert [s["kind"] for s in data["spec_sources"]] == ["graphql-detected"]
    assert not [e for e in data["endpoints"] if e["source"] == "graphql"]


@pytest.mark.parametrize("category", ["decoy-json-nonspec", "decoy-soft404", "empty-host"])
def test_negative_hosts_produce_no_spec_sources(capsys, category):
    with FakeApiServer(_site(category)) as url:
        data = _run_cli(capsys, url)
    assert data["spec_sources"] == []
    assert data["endpoints"] == []


def test_errors_shaped_rest_endpoint_is_not_graphql(capsys):
    site = {"id": "x", "category": "t", "graphql": {"/query": "errors-shaped-rest"}, "truth": {}}
    with FakeApiServer(site) as url:
        data = _run_cli(capsys, url)
    assert data["spec_sources"] == []


def test_wordlist_mode_and_request_cap(capsys, tmp_path):
    site = _site("openapi3-json-standard")
    wl = tmp_path / "wl.txt"
    wl.write_text("\n".join(site["live_paths"] + ["/definitely-not-here"]))
    with FakeApiServer(site) as url:
        data = _run_cli(capsys, url, "--wordlist", str(wl))
        capped = _run_cli(capsys, url, "--max-requests", "5")
    wordlist_hits = {e["path"] for e in data["endpoints"] if e["source"] == "wordlist" or "also:wordlist" in e["tags"]}
    assert set(site["live_paths"]) <= wordlist_hits
    assert "/definitely-not-here" not in wordlist_hits
    assert capped["meta"]["requests_made"] <= 5


def test_markdown_report_written_to_file(tmp_path):
    out = tmp_path / "r.md"
    with FakeApiServer(_site("openapi-plus-graphql")) as url:
        rc = main([url, "--report", str(out), "--throttle", "0", "--no-httpx", "-q"])
    assert rc == 0
    text = out.read_text(encoding="utf-8")
    assert "## Endpoint inventory" in text and "graphql" in text
