# Changelog

## Unreleased

### Added
- Test suites: labelled detection corpus (table-driven, asserts severities/confidence), golden files for spec/introspection parsing and both report formats, adversarial/crash-safety suite, end-to-end integration tests against a loopback API host.
- Reproducible benchmark (`make benchmark`): versioned 60-host corpus with planted ground truth, precision/recall/F1, negative-host FPR and runtime vs ffuf and kiterunner. Methodology in `benchmark/METHODOLOGY.md`.
- CI on Python 3.9-3.13 with an 85% coverage gate.

### Fixed
- REST endpoints answering `400 {"errors": [...]}` were misreported as GraphQL.
- Non-list `parameters` on an operation crashed spec parsing.
- Deep GraphQL `ofType` chains raised `RecursionError`.
- Target-controlled strings could inject rows/headings into the Markdown report.

## 0.1.0 - unreleased

Initial release.

- OpenAPI/Swagger spec discovery over a fixed set of common locations, parsed into a normalized endpoint inventory (method, path, parameters, declared auth).
- GraphQL endpoint discovery with optional introspection, normalized into the same endpoint inventory.
- Opt-in, rate-limited wordlist reachability check (`--wordlist`).
- Host fingerprint via response headers, or the `httpx` CLI when present on `PATH`.
- `--json` and `--report` (Markdown) output, findings ranked by severity with a separate OpSec noise label.
- Safety controls: request throttle, hard per-run request cap, same-host-only redirect following, response size caps, YAML anchor-bomb guard.
