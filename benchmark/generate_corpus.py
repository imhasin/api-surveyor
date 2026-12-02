"""
Generate the versioned ground-truth corpus for the api-surveyor benchmark.

    python benchmark/generate_corpus.py            # writes benchmark/corpus/v1/
    python benchmark/generate_corpus.py --check    # regenerate in memory, fail if it differs

Everything is derived from a fixed seed, so the committed corpus is exactly
reproducible. See benchmark/METHODOLOGY.md for what each category plants and
why.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

import yaml

CORPUS_VERSION = "v1"
SEED = 20261202
HERE = Path(__file__).resolve().parent
OUT_DIR = HERE / "corpus" / CORPUS_VERSION

# Spec locations api-surveyor probes by default (mirrors discovery.OPENAPI_CANDIDATE_PATHS
# but kept as an independent copy so the corpus doesn't silently follow code changes).
STANDARD_SPEC_PATHS = [
    "/openapi.json", "/swagger.json", "/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/api/openapi.json", "/api/swagger.json", "/api/v1/openapi.json",
    "/swagger/v1/swagger.json", "/docs/openapi.json", "/.well-known/openapi.json",
]
STANDARD_YAML_PATHS = ["/openapi.yaml", "/openapi.yml", "/swagger.yaml"]
NONSTANDARD_SPEC_PATHS = [
    "/internal/openapi.json",   # in the benchmark wordlist
    "/docs/spec.json",          # in the benchmark wordlist
    "/static/api/spec.json",    # in the benchmark wordlist
    "/_meta/schema-v7.json",    # NOT in the wordlist
    "/private/ops/apispec.json",  # NOT in the wordlist
    "/build/out/rest.json",     # NOT in the wordlist
]
NONSTANDARD_IN_WORDLIST = NONSTANDARD_SPEC_PATHS[:3]
STANDARD_GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/gql", "/query"]

PREFIXES = ["/api", "/v1", "/api/v1", "/v2"]
RESOURCES = [
    "users", "orders", "invoices", "products", "accounts", "sessions", "tokens",
    "reports", "files", "webhooks", "payments", "customers", "projects", "teams",
    "tickets", "audit", "settings", "keys", "jobs", "exports",
]
# resources that appear in real APIs but are rarer, so the wordlist misses them
RARE_RESOURCES = ["ledger-entries", "kyc-checks", "fulfilment-batches", "geo-fences", "tariff-tables"]
SUBRESOURCES = ["items", "history", "members", "attachments", "events"]
METHODS = ["get", "post", "put", "patch", "delete"]
SECURITY = ["bearerAuth", "apiKey", None]

CATEGORIES = [
    # (category, count)
    ("openapi3-json-standard", 12),
    ("openapi3-yaml-standard", 6),
    ("swagger2-standard", 8),
    ("spec-nonstandard-path", 6),
    ("graphql-introspection", 8),
    ("graphql-no-introspection", 4),
    ("openapi-plus-graphql", 4),
    ("decoy-soft404", 4),
    ("decoy-json-nonspec", 4),
    ("empty-host", 4),
]
NEGATIVE_CATEGORIES = {"decoy-soft404", "decoy-json-nonspec", "empty-host"}


def _endpoints(rng: random.Random) -> list[tuple[str, str, dict]]:
    """Return [(method, templated_path, op_dict)]."""
    prefix = rng.choice(PREFIXES)
    pool = RESOURCES + RARE_RESOURCES
    chosen = rng.sample(pool, rng.randint(3, 8))
    out: list[tuple[str, str, dict]] = []
    for res in chosen:
        base = f"{prefix}/{res}"
        shapes = [base, f"{base}/{{id}}"]
        if rng.random() < 0.4:
            shapes.append(f"{base}/{{id}}/{rng.choice(SUBRESOURCES)}")
        for path in shapes:
            methods = rng.sample(METHODS, rng.randint(1, 3))
            if path == base and "get" not in methods:
                methods.append("get")
            for m in sorted(methods):
                sec = rng.choice(SECURITY)
                op = {"summary": f"{m.upper()} {path}", "operationId": f"{m}_{res}_{len(out)}"}
                if sec is None:
                    op["security"] = []
                else:
                    op["security"] = [{sec: []}]
                if "{id}" in path:
                    op["parameters"] = [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}]
                if m == "get" and path == base:
                    op.setdefault("parameters", []).append(
                        {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer"}}
                    )
                out.append((m.upper(), path, op))
    return out


def _openapi3(eps) -> dict:
    paths: dict = {}
    for m, p, op in eps:
        paths.setdefault(p, {})[m.lower()] = op
    return {
        "openapi": "3.0.3",
        "info": {"title": "Synthetic API", "version": "1.0.0"},
        "paths": paths,
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
                "apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
            }
        },
    }


def _swagger2(eps) -> dict:
    paths: dict = {}
    for m, p, op in eps:
        op2 = dict(op)
        params = []
        for prm in op.get("parameters", []):
            q = {k: v for k, v in prm.items() if k != "schema"}
            q["type"] = prm.get("schema", {}).get("type", "string")
            params.append(q)
        if params:
            op2["parameters"] = params
        paths.setdefault(p, {})[m.lower()] = op2
    return {
        "swagger": "2.0",
        "info": {"title": "Synthetic API", "version": "1.0.0"},
        "basePath": "/",
        "paths": paths,
        "securityDefinitions": {
            "bearerAuth": {"type": "apiKey", "in": "header", "name": "Authorization"},
            "apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
        },
    }


def _graphql_schema(rng: random.Random) -> tuple[dict, list[tuple[str, str]]]:
    q_fields = rng.sample(["user", "users", "order", "orders", "me", "search", "node", "invoice", "product"], rng.randint(3, 6))
    m_fields = rng.sample(["createUser", "deleteUser", "updateOrder", "login", "resetPassword", "uploadFile"], rng.randint(1, 4))

    def fld(name):
        return {"name": name, "description": f"{name} field", "args": [{"name": "id", "type": {"name": None, "kind": "NON_NULL", "ofType": {"name": "ID", "kind": "SCALAR"}}}]}

    schema = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "subscriptionType": None,
                "types": [
                    {"name": "Query", "kind": "OBJECT", "fields": [fld(f) for f in q_fields]},
                    {"name": "Mutation", "kind": "OBJECT", "fields": [fld(f) for f in m_fields]},
                    {"name": "ID", "kind": "SCALAR", "fields": None},
                ],
            }
        }
    }
    truth = [("QUERY", f"/{f}") for f in q_fields] + [("MUTATION", f"/{f}") for f in m_fields]
    return schema, truth


def _concrete_live(eps) -> list[str]:
    return sorted({p for m, p, _ in eps if "{" not in p})


def build_site(idx: int, category: str, rng: random.Random) -> dict:
    site = {
        "id": f"site-{idx:03d}",
        "category": category,
        "static": {},
        "graphql": {},
        "graphql_schema": None,
        "live_paths": [],
        "soft404": False,
        "truth": {"spec_urls": [], "graphql_urls": [], "endpoints": [], "concrete_paths": []},
    }
    truth = site["truth"]
    rest_eps: list = []

    def plant_spec(path: str, doc: dict, as_yaml: bool = False):
        body = yaml.safe_dump(doc, sort_keys=True) if as_yaml else json.dumps(doc, sort_keys=True)
        ctype = "application/yaml" if as_yaml else "application/json"
        site["static"][path] = {"status": 200, "content_type": ctype, "body": body}
        truth["spec_urls"].append(path)

    if category in ("openapi3-json-standard", "openapi-plus-graphql"):
        rest_eps = _endpoints(rng)
        plant_spec(rng.choice(STANDARD_SPEC_PATHS), _openapi3(rest_eps))
    elif category == "openapi3-yaml-standard":
        rest_eps = _endpoints(rng)
        plant_spec(rng.choice(STANDARD_YAML_PATHS), _openapi3(rest_eps), as_yaml=True)
    elif category == "swagger2-standard":
        rest_eps = _endpoints(rng)
        plant_spec(rng.choice(STANDARD_SPEC_PATHS), _swagger2(rest_eps))
    elif category == "spec-nonstandard-path":
        rest_eps = _endpoints(rng)
        plant_spec(NONSTANDARD_SPEC_PATHS[(idx) % len(NONSTANDARD_SPEC_PATHS)], _openapi3(rest_eps))

    if category in ("graphql-introspection", "graphql-no-introspection", "openapi-plus-graphql"):
        gpath = rng.choice(STANDARD_GRAPHQL_PATHS)
        schema, gtruth = _graphql_schema(rng)
        introspect_on = category != "graphql-no-introspection"
        site["graphql"][gpath] = "introspection" if introspect_on else "no-introspection"
        site["graphql_schema"] = schema
        truth["graphql_urls"].append(gpath)
        truth["endpoints"].extend([list(x) for x in gtruth])

    if category == "decoy-soft404":
        site["soft404"] = True
    if category == "decoy-json-nonspec":
        site["static"]["/openapi.json"] = {"status": 200, "content_type": "application/json", "body": json.dumps({"status": "ok", "paths": "see docs"})}
        site["static"]["/swagger.json"] = {"status": 200, "content_type": "text/html", "body": "<html><title>Swagger UI</title></html>"}
        site["static"]["/api-docs"] = {"status": 200, "content_type": "text/plain", "body": "API docs coming soon"}
        if idx % 2 == 0:
            site["graphql"]["/query"] = "errors-shaped-rest"

    truth["endpoints"].extend([[m, p] for m, p, _ in rest_eps])
    site["live_paths"] = _concrete_live(rest_eps)
    # concrete paths that genuinely exist on the host (for path-level comparison)
    truth["concrete_paths"] = sorted(set(site["live_paths"]) | set(truth["spec_urls"]) | set(truth["graphql_urls"]))
    truth["endpoints"] = sorted(truth["endpoints"])
    site["server_header"] = rng.choice(["nginx/1.25.3", "gunicorn", "Kestrel", "envoy", "fakeapi/1.0"])
    return site


def build_wordlist() -> list[str]:
    words = set(STANDARD_SPEC_PATHS + STANDARD_YAML_PATHS + STANDARD_GRAPHQL_PATHS + NONSTANDARD_IN_WORDLIST)
    for pre in PREFIXES:
        for res in RESOURCES:  # RARE_RESOURCES deliberately left out
            words.add(f"{pre}/{res}")
    # generic noise entries a real API wordlist would carry
    for extra in ["admin", "login", "health", "status", "metrics", "debug", "console", "actuator", "actuator/health",
                  "api", "v1", "v2", "api/v2", "graphiql", "playground", "robots.txt", ".env", "server-status"]:
        words.add(f"/{extra}")
    return sorted(words)


def build() -> dict[str, str]:
    rng = random.Random(SEED)
    files: dict[str, str] = {}
    idx = 1
    manifest = {"corpus_version": CORPUS_VERSION, "seed": SEED, "sites": [], "categories": {}}
    for category, count in CATEGORIES:
        manifest["categories"][category] = {"count": count, "negative": category in NEGATIVE_CATEGORIES}
        for _ in range(count):
            site = build_site(idx, category, rng)
            files[f"sites/{site['id']}.json"] = json.dumps(site, indent=1, sort_keys=True) + "\n"
            manifest["sites"].append({"id": site["id"], "category": category,
                                      "endpoints": len(site["truth"]["endpoints"]),
                                      "spec_urls": len(site["truth"]["spec_urls"]),
                                      "graphql_urls": len(site["truth"]["graphql_urls"])})
            idx += 1
    manifest["totals"] = {
        "sites": len(manifest["sites"]),
        "negative_sites": sum(1 for s in manifest["sites"] if s["category"] in NEGATIVE_CATEGORIES),
        "endpoints": sum(s["endpoints"] for s in manifest["sites"]),
        "spec_urls": sum(s["spec_urls"] for s in manifest["sites"]),
        "graphql_urls": sum(s["graphql_urls"] for s in manifest["sites"]),
    }
    files["manifest.json"] = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
    files["wordlist.txt"] = "\n".join(build_wordlist()) + "\n"
    return files


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="verify the committed corpus matches the generator")
    args = ap.parse_args()
    files = build()
    if args.check:
        bad = [rel for rel, content in files.items()
               if not (OUT_DIR / rel).is_file() or (OUT_DIR / rel).read_text(encoding="utf-8") != content]
        if bad:
            print(f"corpus drift in {len(bad)} file(s), e.g. {bad[:3]}", file=sys.stderr)
            return 1
        print(f"corpus {CORPUS_VERSION} matches generator ({len(files)} files)")
        return 0
    for rel, content in files.items():
        dest = OUT_DIR / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
    print(f"wrote {len(files)} files to {OUT_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
