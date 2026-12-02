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


def _requirement_names(requirement: Any) -> list[str]:
    if not isinstance(requirement, list):
        return []
    names: list[str] = []
    for entry in requirement:
        if isinstance(entry, dict):
            names.extend(str(k) for k in entry.keys())
    return names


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
    global_auth = _requirement_names(doc.get("security"))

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
            for p in list(shared_params) + op_params:
                if not isinstance(p, dict):
                    continue
                name = p.get("name")
                if not isinstance(name, str):
                    continue
                params.append(
                    Parameter(
                        name=name,
                        location=p.get("in", "query") if isinstance(p.get("in"), str) else "query",
                        required=bool(p.get("required", False)),
                        type=_param_type(p),
                    )
                )

            auth = _requirement_names(op.get("security")) if "security" in op else global_auth
            auth = [a for a in auth if a in scheme_types] or auth

            summary = op.get("summary") or op.get("operationId") or ""
            tags = [t for t in op.get("tags", []) if isinstance(t, str)] if isinstance(op.get("tags"), list) else []

            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=path,
                    source="openapi",
                    summary=str(summary)[:300],
                    parameters=params,
                    auth=list(dict.fromkeys(auth)),
                    tags=tags,
                )
            )
    return endpoints
