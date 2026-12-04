# Changelog

All notable changes to api-surveyor are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-04

### Changed
- Triage ranking now flags broken-object-level-authorization (BOLA/IDOR) shaped
  mutations. The "update by id" heuristic previously matched only REST `PUT`/`PATCH`
  with an `{id}` path template; it now also recognises a state-changing operation
  (incl. GraphQL `MUTATION`) that takes an **object-identifier argument**
  (`id`, `userId`, `user_id`, `username`, `email`, ...) alongside other writable
  fields - e.g. `updatePassword(username, password)` or `updateProfile(userId, ...)`.
  Such endpoints now surface in "endpoints worth a first look" with a reason to
  verify the caller may act on that object. Offline heuristic only; no new requests.

### Added
- **Wildcard / soft-404 calibration** (ffuf `-ac` equivalent): `--wordlist` mode now fingerprints each
  prefix's catch-all behaviour and discards paths that match it, so SPA 200-fallbacks and gateway 401/500
  no longer flood the output. Benchmark wordlist-mode precision 0.32 → 0.94; default mode unchanged.
- **IDE / documentation page detection**: Swagger UI, ReDoc and GraphiQL pages are followed to the spec
  they render, and `<script src>` / URL attributes in HTML are harvested for spec URLs (JS/CSP-discovered APIs).
- **Route-index JSON** (e.g. `GET /api/v1` returning a route list) is parsed into endpoints; Spring
  `/actuator*` is probed; `basePath`/`servers[].url` prefixes are applied so a spec mounted under a path
  (`/backend/openapi.json`) resolves to the real routes instead of the root.
- **`Allow:` header capture** on 405 responses (verb-tampering signal) and endpoint **triage ranking**
  (SSRF/path/command/privilege/credential-shaped params surfaced first).
- **`--max-runtime` hard deadline** (default 300 s) so tarpits and oversized specs abort instead of hanging;
  `--probe-methods` for explicit method probing.
- Recon-lab regression suite: loopback-only mock servers reproducing real-world API recon surfaces.

### Fixed
- A malformed target such as `http://[::1` (unclosed IPv6 bracket) crashed with a `ValueError` traceback before the run started; it now prints `error: invalid target ...` and exits 2.

## [0.2.0] - 2026-12-02

Minor release. Output gains detail (nested body and input-object parameters, every
unauthenticated endpoint listed), but no flag, JSON key or exit code was removed or renamed,
and the target still sees no extra requests.

### Changed
- **Full-depth analysis by default, with no extra requests to the target.** The single GraphQL
  introspection request now asks for the whole schema (deprecated fields, input objects, 7-level
  type refs), so required args are marked and input objects are expanded (`input.address.city`).
  OpenAPI parsing resolves local `$ref` parameters and expands OpenAPI 3 `requestBody` and
  Swagger 2 `in: body` schemas into nested body parameters. The "unauthenticated endpoints"
  finding lists every endpoint instead of the first 15. Flags still only switch steps off; the
  wordlist sweep, throttle and request cap keep their safe defaults.
- README trimmed to install, how it works, why it exists and a docs link; manual, pipeline,
  safety/noise, benchmark and development notes move to a MkDocs site in `docs/`.

### Added
- Test suites: labelled detection corpus (table-driven, asserts severities/confidence), golden files for spec/introspection parsing and both report formats, adversarial/crash-safety suite, end-to-end integration tests against a loopback API host.
- Reproducible benchmark (`make benchmark`): versioned 60-host corpus with planted ground truth, precision/recall/F1, negative-host FPR and runtime vs ffuf and kiterunner. Methodology in `benchmark/METHODOLOGY.md`.
- CI on Python 3.9-3.13 with an 85% coverage gate.

### Fixed
- REST endpoints answering `400 {"errors": [...]}` were misreported as GraphQL.
- Non-list `parameters` on an operation crashed spec parsing.
- Deep GraphQL `ofType` chains raised `RecursionError`.

### Security
- Markdown report injection: target-controlled strings could inject rows/headings into the Markdown report.
- Workflows: the new docs workflow runs with `contents: read`; Pages write only on its deploy job.

## [0.1.0] - 2026-12-02

Initial release.

- OpenAPI/Swagger spec discovery over a fixed set of common locations, parsed into a normalized endpoint inventory (method, path, parameters, declared auth).
- GraphQL endpoint discovery with optional introspection, normalized into the same endpoint inventory.
- Opt-in, rate-limited wordlist reachability check (`--wordlist`).
- Host fingerprint via response headers, or the `httpx` CLI when present on `PATH`.
- `--json` and `--report` (Markdown) output, findings ranked by severity with a separate OpSec noise label.
- Safety controls: request throttle, hard per-run request cap, same-host-only redirect following, response size caps, YAML anchor-bomb guard.

[Unreleased]: https://github.com/imhasin/api-surveyor/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/imhasin/api-surveyor/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/imhasin/api-surveyor/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imhasin/api-surveyor/releases/tag/v0.1.0
