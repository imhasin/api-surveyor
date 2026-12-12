# API surface report: https://api.golden.test/

- Scanned: 2026-01-01T00:00:00+00:00 -> 2026-01-01T00:00:05+00:00
- Throttle: 0.5s between requests
- Tool: api-surveyor golden

## Methodology / OpSec summary

What was probed, and how noisy each step was:

| Step | Noise |
|---|---|
| Common OpenAPI/Swagger path probing | low (fixed candidate list, one request each) |
| Common GraphQL path probing + optional introspection | low |
| Wildcard calibration (2 random absent paths per base) | low |
| Docs UI pages (Swagger UI / ReDoc / GraphiQL) and the spec URLs they name | low |
| Host fingerprint (headers / optional httpx) | passive |
| Wordlist reachability sweep (2 paths) | user-controlled (opt-in) |

## Spec sources

| URL | Kind | Status |
|---|---|---|
| https://api.golden.test/openapi.json | openapi | 200 |
| https://api.golden.test/graphql | graphql-introspection | 200 |

## Endpoint inventory

12 unique method+path combinations.

Most interesting first (score = triage heuristic, see Findings).

| Score | Method | Path | Source | Auth | Status | Why |
|---|---|---|---|---|---|---|
| 35 | MUTATION | /resetPassword | graphql | - | - | credential/token handling; state-changing with no declared auth |
| 30 | GET | /debug | wordlist | - | 500 | debug/diagnostic surface |
| 12 | QUERY | /me | graphql | - | - | user/account object |
| 12 | QUERY | /user | graphql | - | - | user/account object |
| 0 | GET | /api/v1/orders/{orderId}/items | openapi | bearerAuth (http, bearer), apiKey (apiKey, header X-API-Key) | - |  |
| 0 | GET | /api/v1/products | openapi | - | 200 |  |
| 0 | POST | /api/v1/products | openapi | bearerAuth (http, bearer) | - |  |
| 0 | DELETE | /api/v1/products/{id} | openapi | apiKey (apiKey, header X-API-Key) | - |  |
| 0 | GET | /api/v1/products/{id} | openapi | bearerAuth (http, bearer) | - |  |
| 0 | GET | /health | openapi | - | - |  |
| 0 | SUBSCRIPTION | /orderUpdated | graphql | - | - |  |
| 0 | QUERY | /search | graphql | - | - |  |

## Fingerprint

- Method: headers
- Server: nginx/1.25.3
- X-Powered-By: Express
- Title: Shop API
- Technologies: Express (Node.js), nginx

## Findings

### [MEDIUM] GraphQL introspection is enabled

https://api.golden.test/graphql answers the standard __schema introspection query, revealing the full query/mutation/subscription surface including fields not otherwise documented.

- Category: spec-discovery
- Noise: low  |  Confidence: 1.0
- Evidence: `GET/POST https://api.golden.test/graphql`
- Next step: Disable introspection in production, or confirm it's intentionally left on for this environment.

### [LOW] API spec publicly reachable

A openapi document is served at https://api.golden.test/openapi.json with no authentication required to read it.

- Category: spec-discovery
- Noise: passive  |  Confidence: 1.0
- Evidence: `HTTP 200 GET https://api.golden.test/openapi.json`
- Next step: Expected for a public API; for an internal/partner API, confirm this exposure is intended.

### [LOW] 2 of 6 declared endpoints have no auth requirement

These operations don't list a security requirement in the spec (either globally or per-operation). That can be intentional (public endpoints) or a gap worth confirming manually.

- Category: endpoint-inventory
- Noise: passive  |  Confidence: 0.6
- Evidence: `GET /api/v1/products, GET /health`

### [LOW] /debug returned HTTP 500

An unhandled server error on a bare reachability check can indicate unvalidated input or a path worth exploring manually (with caution, and in-scope).

- Category: endpoint-inventory
- Noise: low  |  Confidence: 0.5
- Evidence: `GET /debug -> HTTP 500`

### [INFO] X-Powered-By discloses: Express

The X-Powered-By response header reveals backend framework/version information.

- Category: fingerprint
- Noise: passive  |  Confidence: 1.0
- Evidence: `X-Powered-By: Express`

### [INFO] Server header discloses: nginx/1.25.3

The Server response header reveals the web server/version in use.

- Category: fingerprint
- Noise: passive  |  Confidence: 1.0
- Evidence: `Server: nginx/1.25.3`

