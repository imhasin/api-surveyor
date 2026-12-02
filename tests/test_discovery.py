import responses

from api_surveyor.discovery import (
    GRAPHQL_CANDIDATE_PATHS,
    OPENAPI_CANDIDATE_PATHS,
    discover_graphql_endpoints,
    discover_openapi_specs,
)

BASE = "https://target.example/"

OPENAPI_BODY = {
    "openapi": "3.0.0",
    "paths": {"/widgets": {"get": {"summary": "List widgets"}}},
}

GRAPHQL_INTROSPECTION_BODY = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": None,
            "subscriptionType": None,
            "types": [{"name": "Query", "kind": "OBJECT", "fields": [{"name": "ping", "args": []}]}],
        }
    }
}


def _register_all_404(paths):
    for path in paths:
        responses.add(responses.GET, BASE.rstrip("/") + path, status=404, body="not found")


@responses.activate
def test_discover_openapi_specs_finds_the_one_real_spec(client):
    _register_all_404([p for p in OPENAPI_CANDIDATE_PATHS if p != "/openapi.json"])
    responses.add(responses.GET, BASE.rstrip("/") + "/openapi.json", json=OPENAPI_BODY, status=200)

    found = discover_openapi_specs(client, BASE)
    assert len(found) == 1
    spec_source, doc = found[0]
    assert spec_source.kind == "openapi"
    assert doc == OPENAPI_BODY


@responses.activate
def test_discover_openapi_specs_empty_when_nothing_found(client):
    _register_all_404(OPENAPI_CANDIDATE_PATHS)
    found = discover_openapi_specs(client, BASE)
    assert found == []


@responses.activate
def test_discover_openapi_specs_ignores_200_that_isnt_a_spec(client):
    # a path that happens to 200 with unrelated JSON shouldn't be mistaken for a spec
    for path in OPENAPI_CANDIDATE_PATHS:
        if path == "/api-docs":
            responses.add(responses.GET, BASE.rstrip("/") + path, json={"hello": "world"}, status=200)
        else:
            responses.add(responses.GET, BASE.rstrip("/") + path, status=404)
    found = discover_openapi_specs(client, BASE)
    assert found == []


@responses.activate
def test_discover_graphql_endpoints_with_introspection(client):
    for path in GRAPHQL_CANDIDATE_PATHS:
        if path == "/graphql":
            responses.add(responses.POST, BASE.rstrip("/") + path, json=GRAPHQL_INTROSPECTION_BODY, status=200)
        else:
            responses.add(responses.POST, BASE.rstrip("/") + path, status=404)

    found = discover_graphql_endpoints(client, BASE, do_introspect=True)
    assert len(found) == 1
    spec_source, schema, _suggested = found[0]
    assert spec_source.kind == "graphql-introspection"
    assert schema is not None


@responses.activate
def test_discover_graphql_endpoints_without_introspection(client):
    for path in GRAPHQL_CANDIDATE_PATHS:
        if path == "/graphql":
            responses.add(
                responses.POST,
                BASE.rstrip("/") + path,
                json={"errors": [{"message": "bad query"}]},
                status=200,
            )
        else:
            responses.add(responses.POST, BASE.rstrip("/") + path, status=404)

    found = discover_graphql_endpoints(client, BASE, do_introspect=False)
    assert len(found) == 1
    spec_source, schema, _suggested = found[0]
    assert spec_source.kind == "graphql-detected"
    assert schema is None
