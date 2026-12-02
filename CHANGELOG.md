# Changelog

All notable changes to api-surveyor are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/imhasin/api-surveyor/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/imhasin/api-surveyor/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imhasin/api-surveyor/releases/tag/v0.1.0
