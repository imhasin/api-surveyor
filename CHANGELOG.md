# Changelog

## 0.1.0 - unreleased

Initial release.

- OpenAPI/Swagger spec discovery over a fixed set of common locations, parsed into a normalized endpoint inventory (method, path, parameters, declared auth).
- GraphQL endpoint discovery with optional introspection, normalized into the same endpoint inventory.
- Opt-in, rate-limited wordlist reachability check (`--wordlist`).
- Host fingerprint via response headers, or the `httpx` CLI when present on `PATH`.
- `--json` and `--report` (Markdown) output, findings ranked by severity with a separate OpSec noise label.
- Safety controls: request throttle, hard per-run request cap, same-host-only redirect following, response size caps, YAML anchor-bomb guard.
