"""
GraphQL discovery: detect a GraphQL endpoint and, where introspection is
enabled (and in scope), enumerate root Query/Mutation/Subscription fields
into the same Endpoint model used for REST inventory.

The introspection query sent is the fixed, standard GraphQL introspection
document - nothing derived from target input is ever interpolated into a
query string, so there is no GraphQL/NoSQL injection surface here.
"""

from __future__ import annotations

import json
import re
from typing import Optional

from .httpclient import ThrottledClient
from .models import Endpoint, Parameter

# Full-depth introspection in ONE request: every field (deprecated ones too,
# they're still callable), input-object fields, and the standard 7-level type
# reference so NON_NULL/LIST wrappers and required-ness are visible. Asking for
# more of the schema costs the target nothing extra in request count.
INTROSPECTION_QUERY = """
query ApiSurveyorIntrospection {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      fields(includeDeprecated: true) {
        name
        description
        isDeprecated
        args { name type { ...TypeRef } }
      }
      inputFields { name type { ...TypeRef } }
    }
  }
}

fragment TypeRef on __Type {
  kind name ofType { kind name ofType { kind name ofType { kind name ofType {
  kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } }
}
""".strip()

# A deliberately invalid query, used only to fingerprint "is this a GraphQL
# endpoint" when introspection itself is disabled - a GraphQL server answers
# any POST with an {"errors": [...]} shaped body even for garbage queries,
# where a non-GraphQL JSON API or a plain web server will not.
_PROBE_QUERY = "query ApiSurveyorProbe { __typename }"


def probe_graphql_endpoint(client: ThrottledClient, url: str) -> Optional[dict]:
    """POST a harmless probe query. Returns the parsed JSON body if the
    response looks GraphQL-shaped, else None. Never raises."""
    resp = _post_graphql(client, url, _PROBE_QUERY)
    if resp is None:
        return None
    body = _safe_json(resp.text)
    if not isinstance(body, dict):
        return None
    # a GraphQL server answering our probe returns data (even data: null on
    # a partial failure) - that's an unambiguous signal at any status
    if "data" in body:
        return body
    # an errors-only envelope is weaker evidence: plenty of REST APIs return
    # {"errors": [...]} on a 400. Accept it only on HTTP 200 (the classic
    # GraphQL-over-HTTP behaviour) or when the server labels the body with the
    # GraphQL-over-HTTP media type.
    if isinstance(body.get("errors"), list):
        ctype = next((str(v) for k, v in resp.headers.items() if k.lower() == "content-type"), "").lower()
        if resp.status_code == 200 or "application/graphql-response+json" in ctype:
            return body
    return None


def introspect(client: ThrottledClient, url: str) -> Optional[dict]:
    resp = _post_graphql(client, url, INTROSPECTION_QUERY)
    if resp is None:
        return None
    body = _safe_json(resp.text)
    if isinstance(body, dict) and isinstance(body.get("data"), dict) and "__schema" in body["data"]:
        return body
    return None


def _post_graphql(client: ThrottledClient, url: str, query: str):
    return client.post_json(url, {"query": query})


def _safe_json(text: str):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None


MAX_TYPE_REF_DEPTH = 32  # real schemas nest NON_NULL/LIST a handful of levels deep


def _type_name(type_ref) -> str:
    """Unwrap NON_NULL/LIST wrappers to the named type. Iterative and
    depth-capped: a hostile server can send an arbitrarily deep ofType chain."""
    current = type_ref
    for _ in range(MAX_TYPE_REF_DEPTH):
        if not isinstance(current, dict):
            return ""
        name = current.get("name")
        if name:
            return str(name)
        of_type = current.get("ofType")
        if not isinstance(of_type, dict):
            return str(current.get("kind", ""))
        current = of_type
    return ""


MAX_INPUT_DEPTH = 3  # nested input objects expanded as arg.field.sub
MAX_INPUT_FIELDS = 100  # per root field; bounds a hostile/huge schema


def _is_required(type_ref) -> bool:
    return isinstance(type_ref, dict) and type_ref.get("kind") == "NON_NULL"


def _input_fields(types_by_name: dict, type_name: str, prefix: str, depth: int, path: frozenset, out: list) -> None:
    """Expand an INPUT_OBJECT argument into dotted body Parameters. Bounded
    by depth, total count, and a per-branch visited set (input types can be
    self-referencing)."""
    t = types_by_name.get(type_name)
    if depth > MAX_INPUT_DEPTH or type_name in path or not isinstance(t, dict):
        return
    if t.get("kind") != "INPUT_OBJECT" or not isinstance(t.get("inputFields"), list):
        return
    for f in t["inputFields"]:
        if len(out) >= MAX_INPUT_FIELDS:
            return
        if not isinstance(f, dict) or not isinstance(f.get("name"), str):
            continue
        sub = _type_name(f.get("type"))
        full = f"{prefix}{f['name']}"
        out.append(Parameter(name=full, location="body", required=_is_required(f.get("type")), type=sub))
        _input_fields(types_by_name, sub, f"{full}.", depth + 1, path | {type_name}, out)


def endpoints_from_introspection(schema_body: dict, url: str = "") -> list[Endpoint]:
    """Normalize introspection result's root operation fields into Endpoints.
    Represented as method=QUERY/MUTATION/SUBSCRIPTION, path=/<fieldName>."""
    endpoints: list[Endpoint] = []
    data = schema_body.get("data") if isinstance(schema_body, dict) else None
    schema = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema, dict):
        return endpoints

    types_by_name = {}
    for t in schema.get("types") or []:
        if isinstance(t, dict) and isinstance(t.get("name"), str):
            types_by_name[t["name"]] = t

    root_map = {
        "QUERY": (schema.get("queryType") or {}).get("name") if isinstance(schema.get("queryType"), dict) else None,
        "MUTATION": (schema.get("mutationType") or {}).get("name")
        if isinstance(schema.get("mutationType"), dict)
        else None,
        "SUBSCRIPTION": (schema.get("subscriptionType") or {}).get("name")
        if isinstance(schema.get("subscriptionType"), dict)
        else None,
    }

    for op_kind, type_name in root_map.items():
        if not type_name or type_name not in types_by_name:
            continue
        fields = types_by_name[type_name].get("fields") or []
        if not isinstance(fields, list):
            continue
        for field in fields:
            if not isinstance(field, dict) or not isinstance(field.get("name"), str):
                continue
            params: list[Parameter] = []
            args = field.get("args") if isinstance(field.get("args"), list) else []
            for arg in args:
                if not isinstance(arg, dict) or not isinstance(arg.get("name"), str):
                    continue
                if len(params) >= MAX_INPUT_FIELDS:
                    break
                arg_type = _type_name(arg.get("type"))
                params.append(
                    Parameter(
                        name=arg["name"],
                        location="body",
                        required=_is_required(arg.get("type")),
                        type=arg_type,
                    )
                )
                _input_fields(types_by_name, arg_type, f"{arg['name']}.", 1, frozenset(), params)
            tags = ["graphql"] + (["deprecated"] if field.get("isDeprecated") is True else [])
            endpoints.append(
                Endpoint(
                    method=op_kind,
                    path=f"/{field['name']}",
                    source="graphql",
                    summary=str(field.get("description") or "")[:300],
                    parameters=params,
                    tags=tags,
                )
            )
    return endpoints


# --- field-suggestion harvesting (introspection disabled) -------------------
#
# graphql-js style servers answer an unknown field with
#   Cannot query field "usersx" on type "Query". Did you mean "users"?
# even when introspection is off. We send ONE query (and ONE mutation) made
# only of misspelled common field names. Such a document fails *validation*,
# so no resolver runs and nothing is executed on the server: it is purely a
# name oracle. The seed list is fixed; nothing from the target is interpolated.

_SUGGEST_QUERY_SEEDS = (
    "user", "users", "me", "viewer", "node", "nodes", "login", "profile", "account", "accounts",
    "admin", "post", "posts", "paste", "pastes", "product", "products", "order", "orders", "item",
    "items", "book", "books", "search", "config", "settings", "system", "debug", "health", "status",
    "file", "files", "token", "session", "customer", "customers", "message", "messages", "comment",
    "comments", "category", "categories", "audit", "audits", "log", "logs", "secret", "secrets",
    "flag", "flags", "ticket", "tickets", "project", "projects", "team", "teams", "role", "roles",
)
_SUGGEST_MUTATION_SEEDS = (
    "login", "logout", "register", "createUser", "updateUser", "deleteUser", "createPost", "updatePost",
    "deletePost", "createPaste", "editPaste", "deletePaste", "uploadFile", "importData", "resetPassword",
    "changePassword", "updateProfile", "createOrder", "addItem", "removeItem", "setRole", "createToken",
)
_SUGGEST_RE = re.compile(r'Cannot query field "[^"\n]{1,80}" on type "([^"\n]{1,80})"\.? ?Did you mean ([^?\n]{1,400})\?')
_NAME_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]{0,60})"')
MAX_SUGGESTED = 200


def _error_messages(body_text: str) -> list[str]:
    body = _safe_json(body_text)
    errors = body.get("errors") if isinstance(body, dict) else None
    if not isinstance(errors, list):
        return []
    return [str(e.get("message", "")) for e in errors[:500] if isinstance(e, dict)]


def _suggestions_from(body_text: str) -> list[str]:
    names: list[str] = []
    for message in _error_messages(body_text):
        for m in _SUGGEST_RE.finditer(message[:2000]):
            for n in _NAME_RE.findall(m.group(2)):
                if n not in names:
                    names.append(n)
                if len(names) >= MAX_SUGGESTED:
                    return names
    return names


def harvest_suggestions(client: ThrottledClient, url: str) -> list[Endpoint]:
    """Recover root field names from "Did you mean" validation errors."""
    endpoints: list[Endpoint] = []
    for op_kind, prefix, seeds in (
        ("QUERY", "query", _SUGGEST_QUERY_SEEDS),
        ("MUTATION", "mutation", _SUGGEST_MUTATION_SEEDS),
    ):
        doc = prefix + " ApiSurveyorSuggest { " + " ".join(s + "x" for s in seeds) + " }"
        resp = _post_graphql(client, url, doc)
        if resp is None:
            continue
        for name in _suggestions_from(resp.text):
            endpoints.append(
                Endpoint(
                    method=op_kind,
                    path=f"/{name}",
                    source="graphql",
                    summary="inferred from a 'Did you mean' validation error (introspection disabled); args unknown",
                    tags=["graphql", "from-suggestion"],
                )
            )
    return endpoints
