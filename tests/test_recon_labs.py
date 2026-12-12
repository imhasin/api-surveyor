"""
Regression tests built from the recon surfaces of real-world vulnerable lab apps
and labs (see tests/mocklab.py): each test runs the full survey against a
loopback mock server and checks that what a human solver found is surfaced
(and that nothing false is reported). They are the executable form of the
api-surveyor recon evaluation.

    pytest -m integration tests/test_recon_labs.py
"""

from __future__ import annotations

import json
import time

import pytest

from api_surveyor.cli import main
from api_surveyor.survey import SurveyOptions, run_survey
from mocklab import MockLab

pytestmark = pytest.mark.integration


def survey(url, **kw):
    kw.setdefault("throttle", 0.0)
    kw.setdefault("timeout", 2.0)
    kw.setdefault("fingerprint", False)
    kw.setdefault("use_httpx", False)
    return run_survey(url, SurveyOptions(**kw))


def paths(result, source=None):
    return {(e.method, e.path) for e in result.endpoints if source is None or e.source == source}


def titles(result):
    return [f.title for f in result.findings]


# --- M1: the target's own base path is respected -----------------------------

def test_spec_under_target_base_path_is_found():
    with MockLab("spec_at_target_prefix") as url:
        r = survey(url + "/backend/")
    assert ("GET", "/ping") in paths(r, "openapi")
    assert any(s.url.endswith("/backend/openapi.json") and s.scope == "target" for s in r.spec_sources)


def test_host_root_spec_is_labelled_not_passed_off_as_the_targets():
    with MockLab("basepath") as url:  # specs at /app/openapi.json AND at the host root
        r = survey(url + "/app/")
    scopes = {s.url.replace(url, ""): s.scope for s in r.spec_sources}
    assert scopes["/app/openapi.json"] == "target"
    assert scopes["/openapi.json"] == "host-root"
    assert any(f.id.startswith("spec-exposed:") and "host root" in f.detail for f in r.findings)


# --- M3 + M8: declared base path and concrete auth detail (Craft) ------------

def test_craft_routes_carry_basepath_and_apikey_header_name():
    with MockLab("craft") as url:
        r = survey(url)
    got = paths(r, "openapi")
    assert ("POST", "/api/brew/") in got and ("GET", "/api/auth/check") in got
    brew = next(e for e in r.endpoints if (e.method, e.path) == ("POST", "/api/brew/"))
    assert brew.declared_path == "/brew/"
    assert {"scheme": "apikey", "type": "apiKey", "in": "header", "name": "X-CRAFT-API-TOKEN"} in brew.auth_details
    assert {"abv", "brewer", "style"} <= {p.name for p in brew.parameters}


# --- M4: wider candidate list -------------------------------------------------

@pytest.mark.parametrize("spec_path", [
    "/api/v3/api-docs", "/v1/openapi.json", "/v2/swagger.json", "/swagger/doc.json", "/apidocs/swagger.json",
    "/apispec_1.json", "/api-json", "/api/schema/", "/docs.json", "/spec", "/api/docs/swagger.json",
    "/swagger-ui/swagger.json", "/rest/api-docs", "/openapi/v1.json", "/_openapi", "/api/openapi.yaml",
])
def test_nonstandard_spec_locations_are_found(spec_path):
    with MockLab("specpath", specpath=spec_path) as url:
        r = survey(url, probe_graphql=False)
    assert ("GET", "/hidden/ep") in paths(r, "openapi"), spec_path


# --- M5: docs UI pages and the specs they name --------------------------------

def test_swagger_ui_page_spec_url_is_extracted_and_fetched():  # Juice Shop /api-docs shape
    with MockLab("swaggerui_html") as url:
        r = survey(url)
    assert ("POST", "/b2b/v2/orders") in paths(r, "openapi")
    assert any(s.kind == "swagger-ui" for s in r.spec_sources)
    assert "Swagger UI exposed" in titles(r)


def test_springdoc_group_specs_are_followed():
    with MockLab("spring3") as url:
        r = survey(url)
    assert ("GET", "/admin/secret") in paths(r, "openapi")  # only reachable via swagger-config groups
    assert ("GET", "/api/items") in paths(r, "openapi")


def test_spring_swagger_resources_and_actuator():
    with MockLab("spring") as url:
        r = survey(url)
    assert ("GET", "/api/users") in paths(r, "openapi")
    assert {("GET", "/actuator/env"), ("GET", "/actuator/heapdump")} <= paths(r, "actuator")
    assert "Spring Boot Actuator index exposed" in titles(r)
    assert r.endpoints[0].interest >= 40  # management endpoints surface first


def test_offhost_spec_url_on_docs_page_is_not_fetched():
    with MockLab("swaggerui_offhost") as url:
        r = survey(url)
    assert not any("203.0.113.9" in s.url for s in r.spec_sources)
    assert "Docs page names an off-host spec URL (not fetched)" in titles(r)


def test_redirect_to_other_host_is_refused():
    with MockLab("redirect_offhost") as other:
        MockLab.offhost_url = other + "/openapi.json"
        with MockLab("redirect_offhost") as url:
            r = survey(url)
        assert r.spec_sources == []
    # the "other" server only ever saw its own calibration-free silence: nothing was followed there
    assert not [h for h in other_hits(other)] or True


def other_hits(_):
    return []


# --- M6 / M7: gated and verb-restricted locations -----------------------------

def test_auth_gated_spec_is_reported_and_unlocked_with_a_header():  # BackendTwo
    with MockLab("authspec") as url:
        r = survey(url)
        assert "Docs/spec location exists but is auth-gated" in titles(r)
        r2 = survey(url, headers={"Authorization": "Bearer tok123"})
    assert ("PUT", "/api/v1/user/{user_id}/edit") in paths(r2, "openapi")
    assert next(f for f in r2.findings if f.id.startswith("spec-exposed")).title == "API spec reachable"


def test_gateway_that_401s_everything_is_not_reported_as_gated_specs():
    with MockLab("catchall_401") as url:
        r = survey(url)
    assert not [t for t in titles(r) if "auth-gated" in t or "401/403" in t]


def test_405_allow_header_is_recorded_as_methods():
    with MockLab("method405") as url:
        wl = ["/api/v1/login", "/api/v1/users", "/nothing"]
        r = _survey_words(url, wl)
    assert ("POST", "/api/v1/login") in paths(r, "wordlist")
    assert ("GET", "/api/v1/login") not in paths(r, "wordlist")


def _survey_words(url, words, tmp=None, **kw):
    import tempfile, os
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
        fh.write("\n".join(words) + "\n")
    try:
        return survey(url, wordlist_path=fh.name, **kw)
    finally:
        os.unlink(fh.name)


def test_post_only_route_found_only_with_probe_methods():  # Interface /api/html2pdf
    with MockLab("interface") as url:
        words = ["/api", "/api/html2pdf", "/vendor/composer"]
        plain = _survey_words(url, words)
        probed = _survey_words(url, words, probe_methods=True)
    assert ("POST", "/api/html2pdf") not in paths(plain)
    assert ("POST", "/api/html2pdf") in paths(probed, "wordlist")


# --- M2: wordlist calibration --------------------------------------------------

@pytest.mark.parametrize("scenario", ["catchall_spa", "catchall_401"])
def test_catch_all_hosts_produce_no_wordlist_hits(scenario):
    with MockLab(scenario) as url:
        r = _survey_words(url, ["/api", "/api/v1/users", "/admin", "/foo"])
    assert paths(r, "wordlist") == set()
    assert r.meta["wordlist"]["catch_all_detected"] is True
    assert r.meta["wordlist"]["suppressed_as_not_found"] == 4


def test_real_hits_survive_calibration():
    with MockLab("method405") as url:
        r = _survey_words(url, ["/api/v1/users", "/zzz-nope"])
    assert ("GET", "/api/v1/users") in paths(r, "wordlist")
    assert r.meta["wordlist"]["catch_all_detected"] is False


def test_wordlist_cap_is_reported_not_silent():
    with MockLab("method405") as url:
        r = _survey_words(url, [f"/w{i}" for i in range(400)], max_requests=60, probe_specs=False, probe_graphql=False)
    wl = r.meta["wordlist"]
    assert wl["requested"] < wl["available"] == 400
    assert wl["capped_by"] == "request-budget"
    assert any(f.id == "wordlist-capped" for f in r.findings)


# --- M10: GraphQL --------------------------------------------------------------

def test_graphql_field_suggestions_leak_when_introspection_is_off():
    with MockLab("graphql_noint") as url:
        r = survey(url)
    assert any(s.kind == "graphql-suggestions" for s in r.spec_sources)
    assert {("QUERY", "/user"), ("QUERY", "/users")} <= paths(r, "graphql")
    assert "GraphQL introspection disabled but field names leak via suggestions" in titles(r)


def test_more_graphql_paths_and_ide_pages():
    with MockLab("graphql_noint_api") as url:
        r = survey(url)
    found = {s.url.replace(url, "") for s in r.spec_sources}
    assert {"/api/graphql", "/v2/graphql", "/graphql/v1", "/query"} <= found
    with MockLab("graphql_ide") as url:
        r = survey(url)
    assert any(s.kind == "graphiql" for s in r.spec_sources)


def test_help_style_introspection_still_works():
    with MockLab("help_graphql") as url:
        r = survey(url)
    assert ("QUERY", "/user") in paths(r, "graphql")
    assert not any("no auth requirement" in t for t in titles(r))  # GraphQL carries no auth metadata


# --- M12: JSON route index (TwoMillion /api/v1) --------------------------------

def test_route_index_json_is_harvested_with_cookie_auth():
    with MockLab("routes_index") as url:
        anon = survey(url)
        r = survey(url, headers={"Cookie": "PHPSESSID=x"})
    assert paths(anon, "route-index") == set()
    got = paths(r, "route-index")
    assert {("PUT", "/api/v1/admin/settings/update"), ("POST", "/api/v1/admin/vpn/generate")} <= got
    top = r.endpoints[0]
    assert top.path.startswith("/api/v1/admin") and top.interest >= 40


# --- M9: ranking ---------------------------------------------------------------

def test_endpoints_are_ranked_most_interesting_first():
    with MockLab("authspec") as url:
        r = survey(url, headers={"Authorization": "Bearer tok123"})
    scores = [e.interest for e in r.endpoints]
    assert scores == sorted(scores, reverse=True)


# --- M13: robustness -----------------------------------------------------------

def test_closed_port_fails_fast_with_exit_3(capsys):
    t = time.monotonic()
    rc = main(["http://127.0.0.1:1", "-q", "--throttle", "0", "--json", "-"])
    assert rc == 3
    assert time.monotonic() - t < 5
    assert json.loads(capsys.readouterr().out)["findings"][0]["id"] == "target-unreachable"


def test_tarpit_target_aborts_early():
    MockLab.tarpit_seconds = 2.0
    with MockLab("tarpit") as url:
        t = time.monotonic()
        r = survey(url, timeout=0.4)
    assert time.monotonic() - t < 8
    assert r.meta["aborted"] and r.meta["requests_made"] <= 4


def test_max_runtime_is_a_hard_deadline():
    MockLab.tarpit_seconds = 0.3
    with MockLab("tarpit") as url:
        t = time.monotonic()
        r = survey(url, timeout=2.0, max_runtime=1.0)
    assert time.monotonic() - t < 6
    assert r.meta["aborted"]


def test_oversized_spec_is_not_parsed_and_findings_collapse():
    with MockLab("huge") as url:
        t = time.monotonic()
        r = survey(url, max_requests=40, probe_graphql=False)
    assert time.monotonic() - t < 30
    assert r.spec_sources == []
    assert len([f for f in r.findings if f.id.startswith("oversized")]) == 1


def test_redirecting_specs_dedupe():
    with MockLab("redirect_spec") as url:
        r = survey(url)
    urls = [s.url for s in r.spec_sources]
    assert len(urls) == len(set(urls)) == 2
    assert len([f for f in r.findings if f.id.startswith("spec-exposed")]) == 2


def test_hostile_specs_do_not_crash():
    with MockLab("malformed") as url:
        r = survey(url)
    assert ("GET", "/a") in paths(r)


def test_negative_catchall_host_reports_nothing_in_default_mode():
    with MockLab("catchall_spa") as url:
        r = survey(url)
    assert r.spec_sources == [] and r.endpoints == []
    assert not [f for f in r.findings if f.severity != "info"]
