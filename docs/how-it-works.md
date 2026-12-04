# How it works

A run goes through these steps, each of which can be switched off with a `--no-*` flag:

1. **Spec probing.** About 100 fixed OpenAPI/Swagger/docs-UI/actuator/route-index locations are requested. Whatever parses as a spec becomes part of the endpoint inventory (method, path, parameters, declared auth scheme).
2. **GraphQL probing and introspection.** About 13 fixed GraphQL locations are requested. When one is a live GraphQL endpoint, a single introspection request asks for the whole schema: deprecated fields, input objects and 7-level type references. Required args are marked and input objects are expanded (`input.address.city`). If introspection is refused, root field names are still recovered where possible from "Did you mean" validation-error suggestions.
3. **Request bodies.** Local `$ref`s are resolved, and OpenAPI 3 `requestBody` and Swagger 2 `in: body` schemas are expanded into nested `body` parameters.
4. **Wordlist reachability (opt-in).** If you pass `--wordlist`, each path is checked for bare reachability only. The response is not parsed as a spec.
5. **Host fingerprint.** Server and tech headers, a built-in title fallback, and the `httpx` CLI if it is on `PATH`.
6. **Merge.** Everything is merged and deduplicated into one ranked report, as JSON or Markdown.

The deeper analysis costs no extra requests: it reads more out of the same responses.

## Severity and noise

Every finding in the report carries a `noise` label (`passive`, `low`, `medium` or `high`) alongside its severity. The two are independent. A finding can be high severity but passive noise (it was sitting in a spec you already had), or low severity but noisier to have found.

The "unauthenticated endpoints" finding lists every endpoint, and every finding carries its complete evidence list.

## Depth limits

GraphQL input objects and OpenAPI request bodies are expanded 3 to 4 levels deep, capped at 100 fields per operation. Recursive types stop at the depth cap, and anything deeper is listed by its type name only. Remote `$ref`s (`https://...`, `other.yaml#/...`) are never fetched.
