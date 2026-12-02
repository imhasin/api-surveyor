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
from typing import Optional

from .httpclient import ThrottledClient
from .models import Endpoint, Parameter

INTROSPECTION_QUERY = """
query ApiSurveyorIntrospection {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      fields {
        name
        description
        args { name type { name kind ofType { name kind } } }
      }
    }
  }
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
    if isinstance(body, dict) and ("data" in body or "errors" in body):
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


def _type_name(type_ref) -> str:
    if not isinstance(type_ref, dict):
        return ""
    name = type_ref.get("name")
    if name:
        return str(name)
    of_type = type_ref.get("ofType")
    if isinstance(of_type, dict):
        return _type_name(of_type)
    return str(type_ref.get("kind", ""))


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
            params = []
            for arg in field.get("args") or []:
                if not isinstance(arg, dict) or not isinstance(arg.get("name"), str):
                    continue
                params.append(
                    Parameter(
                        name=arg["name"],
                        location="body",
                        required=False,
                        type=_type_name(arg.get("type")),
                    )
                )
            endpoints.append(
                Endpoint(
                    method=op_kind,
                    path=f"/{field['name']}",
                    source="graphql",
                    summary=str(field.get("description") or "")[:300],
                    parameters=params,
                    tags=["graphql"],
                )
            )
    return endpoints
