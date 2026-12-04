# Scope and safety

## What the tool does to the target

By default:

| Step | Requests | Default |
|---|---|---|
| OpenAPI/Swagger path probing (specs, docs UIs, actuator, route indexes) | ~100, fixed list | on |
| GraphQL path probing | ~13, fixed list | on |
| GraphQL introspection (full schema: deprecated fields, input objects, 7-level type refs) | 1 per endpoint found | on (`--no-introspect` to disable) |
| Host fingerprint | 0-1 (headers) or 1 subprocess call (httpx) | on |
| Wordlist reachability | 1 per line in your file, capped at `--max-wordlist-paths` | **off**, requires `--wordlist` |

`--throttle SEC` (default 0.5 s) sleeps between every request to the target. `--max-requests N` (default 500) is a hard stop for the whole run regardless of what else is configured, so a large wordlist or a bug can't turn this into an unbounded hammering of the target.

Redirects are never followed automatically to a different host or port. Only same-host redirects are followed, up to 5 hops, so a compromised or misconfigured target can't use a 30x response to redirect the scan somewhere else without `--allow-cross-host-redirects`.

## What it does not cover

- Specs at non-standard paths, unless they're in a `--wordlist` (and even then only reachability is recorded, the spec isn't parsed).
- GraphQL schemas with introspection disabled get only best-effort root-field names recovered from "Did you mean" validation-error suggestions (arguments stay unknown) — there is no deeper, schema-level recovery.
- Soft-404 hosts in `--wordlist` mode (see the [benchmark](benchmark.md)).
- Anything behind auth it hasn't been given a header for, WebSockets, gRPC, SOAP/WSDL, AsyncAPI.
- Vulnerability testing of any kind. It's an inventory tool.

## Limitations

- Spec discovery only tries a short, fixed list of conventional locations. It's a documentation tool, not a content-discovery brute forcer. Point `--wordlist` at a real path list if you need broader coverage.
- GraphQL input objects and OpenAPI request bodies are expanded 3 to 4 levels deep (capped at 100 fields per operation; recursive types stop at the depth cap). Anything deeper is listed by its type name only. Remote `$ref`s are never fetched.
- The `httpx`-based fingerprint needs that binary on `PATH`. Otherwise you get the built-in header/title fallback, which is thinner (no active tech-stack fingerprinting beyond header heuristics).
- This is discovery and reporting only. It does not attempt auth bypass, fuzzing, injection, or any other exploitation. Use the inventory it produces as the starting point for that work, done manually and in scope.
