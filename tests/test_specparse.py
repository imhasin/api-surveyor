from api_surveyor.specparse import (
    detect_spec_kind,
    parse_openapi,
    parse_spec_text,
)

OPENAPI_DOC = {
    "openapi": "3.0.0",
    "paths": {
        "/users": {
            "get": {
                "summary": "List users",
                "parameters": [{"name": "limit", "in": "query", "required": False, "schema": {"type": "integer"}}],
                "security": [{"bearerAuth": []}],
            },
            "post": {
                "summary": "Create user",
                "security": [],
            },
        },
        "/users/{id}": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "get": {"summary": "Get user"},
        },
    },
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearerAuth": []}],
}


def test_detect_spec_kind_openapi():
    assert detect_spec_kind(OPENAPI_DOC) == "openapi"


def test_detect_spec_kind_rejects_random_json():
    assert detect_spec_kind({"hello": "world"}) is None
    assert detect_spec_kind("not a dict") is None
    assert detect_spec_kind(None) is None


def test_parse_openapi_builds_endpoints_with_auth_and_params():
    endpoints = parse_openapi(OPENAPI_DOC)
    by_key = {e.key(): e for e in endpoints}

    assert ("GET", "/users") in by_key
    get_users = by_key[("GET", "/users")]
    assert get_users.auth == ["bearerAuth"]
    assert any(p.name == "limit" for p in get_users.parameters)

    # explicit empty security list on the operation means "no auth", even
    # though a global security requirement exists
    post_users = by_key[("POST", "/users")]
    assert post_users.auth == []

    # path-level shared parameter should be inherited by the GET operation
    get_user = by_key[("GET", "/users/{id}")]
    assert any(p.name == "id" and p.location == "path" and p.required for p in get_user.parameters)
    assert get_user.auth == ["bearerAuth"]  # falls back to global security


def test_parse_openapi_tolerates_garbage_shapes():
    assert parse_openapi({}) == []
    assert parse_openapi({"paths": "not-a-dict"}) == []
    assert parse_openapi({"paths": {"/x": "not-a-dict"}}) == []
    assert parse_openapi({"paths": {"/x": {"get": "not-a-dict"}}}) == []
    assert parse_openapi(None) == []  # type: ignore[arg-type]


def test_parse_spec_text_json():
    doc = parse_spec_text('{"openapi": "3.0.0", "paths": {}}')
    assert doc == {"openapi": "3.0.0", "paths": {}}


def test_parse_spec_text_yaml():
    doc = parse_spec_text("openapi: '3.0.0'\npaths: {}\n")
    assert doc == {"openapi": "3.0.0", "paths": {}}


def test_parse_spec_text_rejects_garbage():
    assert parse_spec_text("") is None
    assert parse_spec_text("not json or yaml: [") is None
    assert parse_spec_text("- just\n- a\n- list\n") is None  # not a mapping


def test_parse_spec_text_refuses_yaml_anchor_bomb():
    # a billion-laughs-style YAML alias bomb must not be expanded
    bomb_lines = ["a0: &a0 ['x']"]
    for i in range(1, 60):
        bomb_lines.append(f"a{i}: &a{i} [*a{i-1}, *a{i-1}]")
    bomb = "\n".join(bomb_lines) + "\n"
    assert parse_spec_text(bomb) is None
