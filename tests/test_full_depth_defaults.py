"""
Full-depth analysis is the default: with no flags the tool resolves $refs,
expands request bodies and GraphQL input objects, asks for the whole schema
in its single introspection request, and lists every piece of evidence.
None of that adds requests to the target. Probes that DO add target load
(wordlist sweeps, cross-host redirects, skipping TLS checks) stay opt-in.
"""

from __future__ import annotations

from api_surveyor.cli import build_parser
from api_surveyor.graphql import INTROSPECTION_QUERY, MAX_INPUT_FIELDS, endpoints_from_introspection
from api_surveyor.models import Endpoint, SurveyResult
from api_surveyor.report import build_report
from api_surveyor.specparse import MAX_BODY_FIELDS, parse_openapi
from api_surveyor.survey import SurveyOptions


def _params(ep):
    return {(p.name, p.location, p.required, p.type) for p in ep.parameters}


# --- defaults contract ----------------------------------------------------------------------
def test_every_analysis_step_is_on_with_no_flags():
    opts = SurveyOptions()
    assert opts.probe_specs and opts.probe_graphql and opts.introspect_graphql
    assert opts.fingerprint and opts.use_httpx


def test_target_load_controls_stay_safe_by_default():
    args = build_parser().parse_args(["https://t.example"])
    assert args.wordlist is None  # reachability sweep stays opt-in
    assert args.throttle == 0.5 and args.max_requests == 500
    assert not args.insecure and not args.allow_cross_host_redirects


# --- OpenAPI depth --------------------------------------------------------------------------
OAS3 = {
    "openapi": "3.0.0",
    "components": {
        "parameters": {"Page": {"name": "page", "in": "query", "schema": {"type": "integer"}}},
        "schemas": {
            "Address": {"type": "object", "properties": {"city": {"type": "string"}}},
            "User": {
                "type": "object",
                "required": ["email"],
                "properties": {
                    "email": {"type": "string"},
                    "address": {"$ref": "#/components/schemas/Address"},
                    "roles": {"type": "array", "items": {"type": "object", "properties": {"name": {"type": "string"}}}},
                    "manager": {"$ref": "#/components/schemas/User"},  # self-reference
                },
            },
        },
        "requestBodies": {"UserBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}},
    },
    "paths": {
        "/users": {
            "get": {"parameters": [{"$ref": "#/components/parameters/Page"}]},
            "post": {"requestBody": {"$ref": "#/components/requestBodies/UserBody"}},
        },
        "/remote": {"get": {"parameters": [{"$ref": "https://evil.example/p.json#/x"}]}},
    },
}


def test_parameter_refs_are_resolved():
    eps = {e.key(): e for e in parse_openapi(OAS3)}
    assert ("page", "query", False, "integer") in _params(eps[("GET", "/users")])


def test_request_body_is_expanded_with_nesting_and_required():
    params = _params({e.key(): e for e in parse_openapi(OAS3)}[("POST", "/users")])
    assert ("email", "body", True, "string") in params
    assert ("address", "body", False, "object") in params
    assert ("address.city", "body", False, "string") in params
    assert ("roles[].name", "body", False, "string") in params
    assert any(name.startswith("manager.") for name, *_ in params)


def test_self_referencing_schema_is_bounded():
    params = {e.key(): e for e in parse_openapi(OAS3)}[("POST", "/users")].parameters
    assert max(p.name.count(".") for p in params) <= 5


def test_remote_refs_are_never_followed():
    eps = {e.key(): e for e in parse_openapi(OAS3)}
    assert eps[("GET", "/remote")].parameters == []


def test_swagger2_body_parameter_is_expanded():
    doc = {
        "swagger": "2.0",
        "definitions": {"Login": {"type": "object", "required": ["user"], "properties": {"user": {"type": "string"}, "pass": {"type": "string"}}}},
        "paths": {"/login": {"post": {"parameters": [{"name": "creds", "in": "body", "schema": {"$ref": "#/definitions/Login"}}]}}},
    }
    params = _params(parse_openapi(doc)[0])
    assert ("creds", "body", False, "") in params
    assert ("user", "body", True, "string") in params and ("pass", "body", False, "string") in params


def test_ref_loop_and_huge_body_are_bounded():
    props = {f"f{i}": {"type": "string"} for i in range(5000)}
    doc = {
        "openapi": "3.0.0",
        "components": {"schemas": {"A": {"$ref": "#/components/schemas/B"}, "B": {"$ref": "#/components/schemas/A"}}},
        "paths": {
            "/loop": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}}}}},
            "/big": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": props}}}}}},
        },
    }
    eps = {e.key(): e for e in parse_openapi(doc)}
    assert eps[("POST", "/loop")].parameters == []
    assert len(eps[("POST", "/big")].parameters) == MAX_BODY_FIELDS


# --- GraphQL depth --------------------------------------------------------------------------
def test_introspection_query_asks_for_the_full_schema_in_one_request():
    assert "includeDeprecated: true" in INTROSPECTION_QUERY
    assert "inputFields" in INTROSPECTION_QUERY and "fragment TypeRef" in INTROSPECTION_QUERY


def _nn(name, kind="SCALAR"):
    return {"kind": "NON_NULL", "name": None, "ofType": {"kind": kind, "name": name}}


GQL = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "oldUser", "isDeprecated": True, "args": [{"name": "id", "type": _nn("ID")}]}]},
        {"name": "Mutation", "kind": "OBJECT", "fields": [
            {"name": "createUser", "args": [{"name": "input", "type": _nn("UserInput", "INPUT_OBJECT")}]}]},
        {"name": "UserInput", "kind": "INPUT_OBJECT", "inputFields": [
            {"name": "email", "type": _nn("String")},
            {"name": "address", "type": {"kind": "INPUT_OBJECT", "name": "AddressInput"}},
            {"name": "referrer", "type": {"kind": "INPUT_OBJECT", "name": "UserInput"}}]},
        {"name": "AddressInput", "kind": "INPUT_OBJECT", "inputFields": [
            {"name": "city", "type": {"kind": "SCALAR", "name": "String"}}]},
    ]}}}


def test_graphql_required_args_and_deprecated_fields():
    eps = {e.key(): e for e in endpoints_from_introspection(GQL)}
    old = eps[("QUERY", "/oldUser")]
    assert ("id", "body", True, "ID") in _params(old) and "deprecated" in old.tags


def test_graphql_input_objects_are_expanded_and_cycles_bounded():
    params = _params({e.key(): e for e in endpoints_from_introspection(GQL)}[("MUTATION", "/createUser")])
    assert ("input", "body", True, "UserInput") in params
    assert ("input.email", "body", True, "String") in params
    assert ("input.address.city", "body", False, "String") in params
    assert ("input.referrer", "body", False, "UserInput") in params
    assert not any(n.startswith("input.referrer.") for n, *_ in params)  # self-reference not re-expanded


def test_graphql_huge_input_object_is_capped():
    fields = [{"name": f"f{i}", "type": {"kind": "SCALAR", "name": "String"}} for i in range(5000)]
    body = {"data": {"__schema": {"queryType": {"name": "Q"}, "types": [
        {"name": "Q", "kind": "OBJECT", "fields": [{"name": "x", "args": [{"name": "in", "type": {"kind": "INPUT_OBJECT", "name": "Big"}}]}]},
        {"name": "Big", "kind": "INPUT_OBJECT", "inputFields": fields}]}}}
    (ep,) = endpoints_from_introspection(body)
    assert len(ep.parameters) == MAX_INPUT_FIELDS


# --- report depth ---------------------------------------------------------------------------
def test_unauthenticated_evidence_lists_every_endpoint():
    eps = [Endpoint(method="GET", path=f"/e{i}", source="openapi") for i in range(40)]
    result = build_report(SurveyResult(target="https://t/", started_at="", finished_at="", throttle=0.0, tool_version="t", endpoints=eps))
    finding = next(f for f in result.findings if f.id == "unauthenticated-endpoints")
    assert "GET /e39" in finding.evidence and "..." not in finding.evidence


def test_hostile_required_list_stays_fast():
    import time

    doc = {"openapi": "3.0.0", "paths": {"/x": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "properties": {f"f{i}": {"type": "string"} for i in range(100)},
        "required": [f"r{i}" for i in range(500_000)] + [{"not": "a string"}, "f1"]}}}}}}}}
    t0 = time.perf_counter()
    (ep,) = parse_openapi(doc)
    assert time.perf_counter() - t0 < 2
    assert {p.name for p in ep.parameters if p.required} == {"f1"}
