import responses

from api_surveyor.graphql import endpoints_from_introspection, introspect, probe_graphql_endpoint

INTROSPECTION_RESPONSE = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "subscriptionType": None,
            "types": [
                {
                    "name": "Query",
                    "kind": "OBJECT",
                    "fields": [
                        {"name": "users", "description": "List users", "args": []},
                        {
                            "name": "user",
                            "description": "Get one user",
                            "args": [{"name": "id", "type": {"name": "ID", "kind": "SCALAR", "ofType": None}}],
                        },
                    ],
                },
                {
                    "name": "Mutation",
                    "kind": "OBJECT",
                    "fields": [{"name": "deleteUser", "description": "", "args": []}],
                },
            ],
        }
    }
}


@responses.activate
def test_probe_graphql_endpoint_detects_graphql_shaped_response(client):
    responses.add(
        responses.POST,
        "https://target.example/graphql",
        json={"errors": [{"message": "Cannot query field"}]},
        status=200,
    )
    result = probe_graphql_endpoint(client, "https://target.example/graphql")
    assert result is not None
    assert "errors" in result


@responses.activate
def test_probe_graphql_endpoint_rejects_non_graphql_response(client):
    responses.add(responses.POST, "https://target.example/api", body="<html>not graphql</html>", status=404)
    result = probe_graphql_endpoint(client, "https://target.example/api")
    assert result is None


@responses.activate
def test_introspect_returns_schema_when_present(client):
    responses.add(responses.POST, "https://target.example/graphql", json=INTROSPECTION_RESPONSE, status=200)
    schema = introspect(client, "https://target.example/graphql")
    assert schema is not None
    assert schema["data"]["__schema"]["queryType"]["name"] == "Query"


@responses.activate
def test_introspect_returns_none_when_disabled(client):
    responses.add(
        responses.POST,
        "https://target.example/graphql",
        json={"errors": [{"message": "introspection is disabled"}]},
        status=200,
    )
    assert introspect(client, "https://target.example/graphql") is None


def test_endpoints_from_introspection_builds_query_and_mutation_endpoints():
    endpoints = endpoints_from_introspection(INTROSPECTION_RESPONSE)
    by_path = {(e.method, e.path): e for e in endpoints}

    assert ("QUERY", "/users") in by_path
    assert ("QUERY", "/user") in by_path
    assert ("MUTATION", "/deleteUser") in by_path
    user_ep = by_path[("QUERY", "/user")]
    assert any(p.name == "id" for p in user_ep.parameters)


def test_endpoints_from_introspection_tolerates_garbage():
    assert endpoints_from_introspection({}) == []
    assert endpoints_from_introspection({"data": {}}) == []
    assert endpoints_from_introspection(None) == []  # type: ignore[arg-type]
