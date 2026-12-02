import pytest
import responses

from api_surveyor.discovery import GRAPHQL_CANDIDATE_PATHS, OPENAPI_CANDIDATE_PATHS
from api_surveyor.survey import SurveyOptions, normalize_target, run_survey

BASE = "https://target.example/"

OPENAPI_BODY = {
    "openapi": "3.0.0",
    "paths": {"/widgets": {"get": {"summary": "List widgets", "security": []}}},
}


def _register_unknown_404():
    """Anything not registered explicitly (calibration probes, docs-UI paths,
    actuator...) answers a plain 404 instead of a transport error, which the
    client would otherwise read as 'target unreachable'. Registered last so
    explicit routes win."""
    import re

    for method in (responses.GET, responses.POST, responses.OPTIONS):
        responses.add(method, re.compile(r"https://target\.example/.*"), status=404, body="nope")


def _register_specs(real_openapi_path="/openapi.json", include_graphql=False):
    for path in OPENAPI_CANDIDATE_PATHS:
        if path == real_openapi_path:
            responses.add(responses.GET, BASE.rstrip("/") + path, json=OPENAPI_BODY, status=200)
        else:
            responses.add(responses.GET, BASE.rstrip("/") + path, status=404)
    for path in GRAPHQL_CANDIDATE_PATHS:
        responses.add(responses.POST, BASE.rstrip("/") + path, status=404)
    if include_graphql:
        pass  # overridden per-test where needed


def test_normalize_target_adds_scheme_and_trailing_slash():
    assert normalize_target("target.example") == "https://target.example/"
    assert normalize_target("https://target.example") == "https://target.example/"
    assert normalize_target("https://target.example/api") == "https://target.example/api/"


def test_normalize_target_rejects_unsafe_scheme():
    with pytest.raises(ValueError):
        run_survey("file:///etc/passwd", SurveyOptions(fingerprint=False, probe_graphql=False, probe_specs=False))


@responses.activate
def test_run_survey_end_to_end_finds_spec_and_fingerprints(client_unused=None):
    _register_specs()
    responses.add(responses.GET, BASE, status=200, body="", headers={"Server": "nginx"})
    _register_unknown_404()

    result = run_survey(
        "target.example",
        SurveyOptions(throttle=0.0, probe_graphql=True, introspect_graphql=False, use_httpx=False),
    )

    assert result.target == BASE
    assert any(s.kind == "openapi" for s in result.spec_sources)
    assert any(e.path == "/widgets" for e in result.endpoints)
    assert result.fingerprint is not None
    assert result.fingerprint.server == "nginx"
    assert result.finished_at != ""
    assert result.meta["requests_made"] > 0


@responses.activate
def test_run_survey_skips_disabled_stages():
    # nothing should be registered for graphql/fingerprint since they're disabled;
    # if the code tried to call them anyway, `responses` would raise ConnectionError
    for path in OPENAPI_CANDIDATE_PATHS:
        responses.add(responses.GET, BASE.rstrip("/") + path, status=404)

    result = run_survey(
        "target.example",
        SurveyOptions(throttle=0.0, probe_specs=True, probe_graphql=False, fingerprint=False),
    )
    assert result.spec_sources == []
    assert result.fingerprint is None


@responses.activate
def test_run_survey_wordlist_is_opt_in(tmp_path):
    for path in OPENAPI_CANDIDATE_PATHS:
        responses.add(responses.GET, BASE.rstrip("/") + path, status=404)
    wl = tmp_path / "words.txt"
    wl.write_text("/secret\n")
    responses.add(responses.GET, BASE.rstrip("/") + "/secret", status=200, body="found")
    _register_unknown_404()

    result = run_survey(
        "target.example",
        SurveyOptions(
            throttle=0.0, probe_specs=True, probe_graphql=False, fingerprint=False, wordlist_path=str(wl)
        ),
    )
    assert any(e.path == "/secret" for e in result.endpoints)
    assert result.meta["wordlist_used"] is True


@responses.activate
def test_run_survey_respects_max_requests_cap():
    # every candidate path 404s; with max_requests=3 we should stop well
    # short of the full candidate list and not raise
    for path in OPENAPI_CANDIDATE_PATHS:
        responses.add(responses.GET, BASE.rstrip("/") + path, status=404)

    result = run_survey(
        "target.example",
        SurveyOptions(throttle=0.0, max_requests=3, probe_specs=True, probe_graphql=False, fingerprint=False),
    )
    assert result.meta["requests_made"] <= 3
