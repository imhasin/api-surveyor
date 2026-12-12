"""
Safe parsing of a spec body (JSON or YAML) into a Python object, and
normalization of an OpenAPI/Swagger document into Endpoint records.

Every function here treats its input as hostile: a spec came back from a
network probe of a target we don't control, so parsing must never raise an
exception that kills the whole run, must never exec/eval anything, and must
not be an amplification vector (YAML "billion laughs"/alias bombs).
"""

from __future__ import annotations

import json
from typing import Any, Optional

import yaml

from .models import Endpoint, Parameter

MAX_YAML_BYTES = 2 * 1024 * 1024  # PyYAML is ~4s/MB; a bigger YAML "spec" is dropped, not parsed
MAX_YAML_ANCHORS = 50  # a legitimate OpenAPI doc rarely needs more than a handful


class SpecTooComplexError(ValueError):
    """Raised when a YAML document looks like an anchor/alias amplification bomb."""


def _guard_yaml_bomb(text: str) -> None:
    anchors = text.count("&")
    aliases = text.count("*")
    if anchors > MAX_YAML_ANCHORS and aliases > MAX_YAML_ANCHORS:
        raise SpecTooComplexError("YAML document has an unusual number of anchors/aliases; refusing to parse")


def parse_spec_text(text: str) -> Optional[dict]:
    """Best-effort JSON-then-YAML parse. Returns None (never raises) on
    anything that isn't a clean mapping document."""
    text = text or ""
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except (json.JSONDecodeError, ValueError, RecursionError):
        pass

    if len(text) > MAX_YAML_BYTES:
        return None
    try:
        _guard_yaml_bomb(text)
        data = yaml.safe_load(text)
        return data if isinstance(data, dict) else None
    except (yaml.YAMLError, SpecTooComplexError, RecursionError, ValueError):
        return None


def detect_spec_kind(doc: dict) -> Optional[str]:
    if not isinstance(doc, dict):
        return None
    if "openapi" in doc and isinstance(doc.get("paths"), dict):
        return "openapi"
    if "swagger" in doc and isinstance(doc.get("paths"), dict):
        return "swagger"
    if isinstance(doc.get("data"), dict) and "__schema" in doc.get("data", {}):
        return "graphql-introspection"
    return None


_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _security_scheme_names(doc: dict) -> dict:
    """auth scheme name -> type, from either OpenAPI3 components.securitySchemes
    or Swagger2 securityDefinitions."""
    comps = doc.get("components")
    if isinstance(comps, dict) and isinstance(comps.get("securitySchemes"), dict):
        return {k: (v or {}).get("type", "unknown") for k, v in comps["securitySchemes"].items() if isinstance(v, dict)}
    defs = doc.get("securityDefinitions")
    if isinstance(defs, dict):
        return {k: (v or {}).get("type", "unknown") for k, v in defs.items() if isinstance(v, dict)}
    return {}


def _security_scheme_details(doc: dict) -> dict:
    """auth scheme name -> concrete detail (type, where it goes, header/param
    name, http scheme, bearer format). The *name* of an apiKey is what an
    operator actually needs (e.g. X-CRAFT-API-TOKEN)."""
    comps = doc.get("components")
    raw = None
    if isinstance(comps, dict) and isinstance(comps.get("securitySchemes"), dict):
        raw = comps["securitySchemes"]
    elif isinstance(doc.get("securityDefinitions"), dict):
        raw = doc["securityDefinitions"]
    out: dict = {}
    for key, v in (raw or {}).items():
        if not isinstance(v, dict) or not isinstance(key, str):
            continue
        detail = {"scheme": key[:80], "type": str(v.get("type", "unknown"))[:40]}
        for src, dst in (("in", "in"), ("name", "name"), ("scheme", "http_scheme"), ("bearerFormat", "bearer_format"),
                         ("flow", "flow"), ("tokenUrl", "token_url"), ("authorizationUrl", "authorization_url")):
            if isinstance(v.get(src), str):
                detail[dst] = v[src][:200]
        if "flows" in v and isinstance(v["flows"], dict):
            detail["flow"] = ",".join(str(k) for k in list(v["flows"])[:4])
        out[key] = detail
    return out


def spec_base_prefix(doc: dict) -> str:
    """The path prefix the spec declares for every route: Swagger 2
    ``basePath`` or the path part of OpenAPI 3 ``servers[0].url`` (server
    variables resolved to their defaults). Returns "" or a clean '/prefix'."""
    from urllib.parse import urlsplit

    raw = ""
    if isinstance(doc.get("basePath"), str):
        raw = doc["basePath"]
    else:
        servers = doc.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict) and isinstance(servers[0].get("url"), str):
            raw = servers[0]["url"]
            variables = servers[0].get("variables")
            if isinstance(variables, dict):
                for vname, vdef in list(variables.items())[:10]:
                    if isinstance(vdef, dict) and isinstance(vdef.get("default"), (str, int)):
                        raw = raw.replace("{%s}" % vname, str(vdef["default"]))
            if "://" in raw:
                raw = urlsplit(raw).path
            elif raw.startswith("//"):
                raw = urlsplit("http:" + raw).path
    raw = raw.split("?")[0].split("#")[0].strip()
    if not raw.startswith("/") or len(raw) > 200 or "{" in raw or ".." in raw or "\\" in raw:
        return ""
    raw = "/" + raw.strip("/")
    return "" if raw == "/" else raw


def _requirement_names(requirement: Any) -> list[str]:
    if not isinstance(requirement, list):
        return []
    names: list[str] = []
    for entry in requirement:
        if isinstance(entry, dict):
            names.extend(str(k) for k in entry.keys())
    return names


MAX_REF_HOPS = 16  # a $ref chain longer than this is a loop or a hostile doc
MAX_BODY_DEPTH = 4  # nested request-body objects expanded as a.b.c.d
MAX_BODY_FIELDS = 100  # per operation; keeps a hostile 5k-route spec bounded


def _resolve_ref(doc: dict, obj: Any) -> Any:
    """Follow local JSON-pointer $refs ("#/components/...") inside the same
    document. Remote/relative refs are never fetched (no SSRF, no extra
    requests to the target): they resolve to None and get skipped. Loops and
    over-long chains resolve to None too."""
    seen: set[str] = set()
    for _ in range(MAX_REF_HOPS):
        if not isinstance(obj, dict):
            return obj
        ref = obj.get("$ref")
        if not isinstance(ref, str):
            return obj
        if not ref.startswith("#/") or ref in seen:
            return None
        seen.add(ref)
        current: Any = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(current, dict) or part not in current:
                return None
            current = current[part]
        obj = current
    return None


def _schema_type(schema: Any) -> str:
    if not isinstance(schema, dict):
        return ""
    t = schema.get("type")
    if isinstance(t, str):
        return t
    if isinstance(t, list):  # OpenAPI 3.1 allows ["string", "null"]
        return next((x for x in t if isinstance(x, str) and x != "null"), "")
    if isinstance(schema.get("properties"), dict):
        return "object"
    return ""


def _body_fields(doc: dict, schema: Any, prefix: str = "", depth: int = 0, out: Optional[list] = None) -> list[Parameter]:
    """Flatten a request-body schema's properties into body Parameters
    (nested objects as dotted names, array items as name[]). Iterative over
    $ref and bounded in depth and field count, so self-referencing or huge
    schemas can't blow the stack or memory."""
    out = [] if out is None else out
    schema = _resolve_ref(doc, schema)
    if not isinstance(schema, dict) or depth > MAX_BODY_DEPTH:
        return out
    members = [schema]
    if isinstance(schema.get("allOf"), list):
        members += [m for m in (_resolve_ref(doc, x) for x in schema["allOf"][:MAX_REF_HOPS]) if isinstance(m, dict)]
    for member in members:
        props = member.get("properties")
        if not isinstance(props, dict):
            continue
        # set, not list: a hostile 1M-entry "required" array must not make each lookup O(n)
        required = {r for r in member["required"] if isinstance(r, str)} if isinstance(member.get("required"), list) else set()
        for name, sub in props.items():
            if len(out) >= MAX_BODY_FIELDS:
                return out
            if not isinstance(name, str):
                continue
            sub = _resolve_ref(doc, sub)
            full = f"{prefix}{name}"
            out.append(Parameter(name=full, location="body", required=name in required, type=_schema_type(sub)))
            if not isinstance(sub, dict):
                continue
            if isinstance(sub.get("properties"), dict) or isinstance(sub.get("allOf"), list):
                _body_fields(doc, sub, f"{full}.", depth + 1, out)
            elif sub.get("type") == "array":
                _body_fields(doc, sub.get("items"), f"{full}[].", depth + 1, out)
    return out


def _request_body_schema(doc: dict, op: dict) -> Any:
    """OpenAPI 3 requestBody -> schema of the JSON media type (or the first
    media type with a schema)."""
    body = _resolve_ref(doc, op.get("requestBody"))
    if not isinstance(body, dict) or not isinstance(body.get("content"), dict):
        return None
    content = body["content"]
    ordered = sorted(content.items(), key=lambda kv: 0 if isinstance(kv[0], str) and "json" in kv[0] else 1)
    for _, media in ordered:
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            return media["schema"]
    return None


def _param_type(param: dict) -> str:
    schema = param.get("schema")
    if isinstance(schema, dict) and isinstance(schema.get("type"), str):
        return schema["type"]
    t = param.get("type")
    return t if isinstance(t, str) else ""


def parse_openapi(doc: dict, source_url: str = "") -> list[Endpoint]:
    """Normalize an OpenAPI 3.x or Swagger 2.0 document into Endpoint records.
    Never raises: anything shaped unexpectedly is skipped, not fatal."""
    endpoints: list[Endpoint] = []
    if not isinstance(doc, dict):
        return endpoints

    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return endpoints

    scheme_types = _security_scheme_names(doc)
    scheme_details = _security_scheme_details(doc)
    global_auth = _requirement_names(doc.get("security"))
    prefix = spec_base_prefix(doc)

    for path, item in paths.items():
        if not isinstance(path, str) or not isinstance(item, dict):
            continue
        shared_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in _HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params: list[Parameter] = []
            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            body_schema = None
            for p in list(shared_params) + op_params:
                p = _resolve_ref(doc, p)  # shared "#/components/parameters/..." refs
                if not isinstance(p, dict):
                    continue
                name = p.get("name")
                if not isinstance(name, str):
                    continue
                location = p.get("in", "query") if isinstance(p.get("in"), str) else "query"
                params.append(
                    Parameter(
                        name=name,
                        location=location,
                        required=bool(p.get("required", False)),
                        type=_param_type(p),
                    )
                )
                if location == "body" and body_schema is None:  # Swagger 2 body parameter
                    body_schema = p.get("schema")
            if body_schema is None:
                body_schema = _request_body_schema(doc, op)
            if body_schema is not None:
                params.extend(_body_fields(doc, body_schema))

            auth = _requirement_names(op.get("security")) if "security" in op else global_auth
            auth = [a for a in auth if a in scheme_types] or auth
            auth = list(dict.fromkeys(auth))
            details = [scheme_details[a] for a in auth if a in scheme_details]

            summary = op.get("summary") or op.get("operationId") or ""
            tags = [t for t in op.get("tags", []) if isinstance(t, str)] if isinstance(op.get("tags"), list) else []

            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=(prefix + path) if prefix and not path.startswith(prefix + "/") and path != prefix else path,
                    declared_path=path if prefix and not path.startswith(prefix + "/") and path != prefix else "",
                    source="openapi",
                    summary=str(summary)[:300],
                    parameters=params,
                    auth=auth,
                    auth_details=details,
                    tags=tags,
                )
            )
    return endpoints
