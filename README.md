# api-surveyor

A non-intrusive API surface discovery and documentation tool. Point it at
an API host you're authorized to test and it:

- probes a short list of common OpenAPI/Swagger and GraphQL locations and
  parses whatever spec it finds into a normalized endpoint inventory
  (method, path, parameters, declared auth scheme)
- optionally runs GraphQL introspection when a GraphQL endpoint is found
  and introspection is enabled
- optionally checks a user-supplied wordlist of candidate paths for bare
  reachability (off by default - this is a documentation tool, not a
  brute forcer)
- fingerprints the host (server/tech headers, optionally via the
  ProjectDiscovery `httpx` CLI if it's on `PATH`)
- merges and dedupes everything into one ranked report: `--json` for
  tooling, `--report` (Markdown) for a write-up

Default behaviour is low-rate and read-only: a handful of GET/POST
requests to well-known spec locations, throttled, with a hard cap on total
requests per run. Nothing here attempts exploitation.

## Install

```bash
pipx install git+https://github.com/imhasin/api-surveyor.git
```

To install from a local clone instead:

```bash
git clone https://github.com/imhasin/api-surveyor.git
cd api-surveyor
pipx install .
```

This installs an `api-surveyor` command on your `PATH`. The optional
`httpx` tech-detection fingerprint is used automatically if the
[ProjectDiscovery httpx](https://github.com/projectdiscovery/httpx) binary
is already on `PATH`; it is never required.

## Usage

```bash
# Basic discovery + Markdown report to stdout
api-surveyor https://api.target.example

# Machine-readable output, written to a file
api-surveyor https://api.target.example --json survey.json

# Both, Markdown to a file too
api-surveyor https://api.target.example --json survey.json --report survey.md

# Authenticated spec/GraphQL probing (header is sent over the wire only -
# never passed to the optional httpx subprocess, so it won't show up in a
# local `ps` listing)
api-surveyor https://api.target.example -H 'Authorization: Bearer <token>'

# Same, without the token ever touching argv/shell history: put it in an
# env var and reference the var name instead
export API_SURVEYOR_AUTH='Authorization: Bearer <token>'
api-surveyor https://api.target.example --header-env API_SURVEYOR_AUTH

# Skip GraphQL introspection but still detect a live GraphQL endpoint
api-surveyor https://api.target.example --no-introspect

# Add an opt-in reachability sweep over your own path list, rate-limited
api-surveyor https://api.target.example --wordlist common-api-paths.txt --throttle 1.0

# Self-signed cert in a lab, skip the httpx subshell, cap the run harder
api-surveyor https://10.10.10.5:8443 --insecure --no-httpx --max-requests 100
```

Full flag reference: `api-surveyor --help`. Flags are grouped the same way
across every tool in this set: target, discovery options, wordlist,
fingerprint, performance & safety, output.

## Safety and noise

Every finding in the report carries a `noise` label (`passive` / `low` /
`medium` / `high`) alongside its severity, independent of each other - a
finding can be high-severity but passive-noise (it was sitting in a spec
you already had), or low-severity but noisier to have found.

What the tool actually does to the target, by default:

| Step | Requests | Default |
|---|---|---|
| OpenAPI/Swagger path probing | ~17, fixed list | on |
| GraphQL path probing | ~6, fixed list | on |
| GraphQL introspection | 1 per endpoint found | on (`--no-introspect` to disable) |
| Host fingerprint | 0-1 (headers) or 1 subprocess call (httpx) | on |
| Wordlist reachability | 1 per line in your file, capped at `--max-wordlist-paths` | **off** - requires `--wordlist` |

`--throttle SEC` (default 0.5s) sleeps between every request to the
target. `--max-requests N` (default 500) is a hard stop for the whole run
regardless of what else is configured, so a large wordlist or a bug can't
turn this into an unbounded hammering of the target.

Redirects are never followed automatically to a different host or port
(only same-host redirects are followed, up to 5 hops) - a compromised or
misconfigured target can't use a 30x response to redirect the scan
somewhere else without `--allow-cross-host-redirects`.

## Limitations

- Spec discovery only tries a short, fixed list of conventional locations
  - it's a documentation tool, not a content-discovery brute forcer. Point
    `--wordlist` at a real path list if you need broader coverage.
- GraphQL field-level arguments are inventoried from introspection type
  references; deeply nested input object shapes aren't fully expanded.
- The `httpx`-based fingerprint needs that binary on `PATH`; otherwise you
  get the built-in header/title fallback, which is thinner (no active
  tech-stack fingerprinting beyond header heuristics).
- This is discovery and reporting only. It does not attempt auth bypass,
  fuzzing, injection, or any other exploitation - use the inventory it
  produces as the starting point for that work, done manually and in scope.

## License

MIT - see [LICENSE](LICENSE).
