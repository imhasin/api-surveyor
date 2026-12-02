# api-surveyor

A non-intrusive API surface discovery and documentation tool. Point it at an API host you're authorized to test and it:

- probes a short list of common OpenAPI/Swagger and GraphQL locations and parses whatever spec it finds into a normalized endpoint inventory (method, path, parameters, declared auth scheme)
- runs one full-depth GraphQL introspection when a GraphQL endpoint is found (every field including deprecated ones, required args, input objects expanded)
- resolves local `$ref`s and expands request bodies (OpenAPI 3 `requestBody`, Swagger 2 `in: body`) into nested `body` parameters such as `address.city`
- optionally checks a user-supplied wordlist of candidate paths for bare reachability (off by default, this is a documentation tool, not a brute forcer)
- fingerprints the host (server/tech headers, optionally via the ProjectDiscovery `httpx` CLI if it's on `PATH`)
- merges and dedupes everything into one ranked report: `--json` for tooling, `--report` (Markdown) for a write-up

Default behaviour is low-rate and read-only: a handful of GET/POST requests to well-known spec locations, throttled, with a hard cap on total requests per run. Nothing here attempts exploitation.

## Install

Install with [pipx](https://pipx.pypa.io/), so api-surveyor gets its own isolated environment and an `api-surveyor` command on your `PATH`:

```
pipx install git+https://github.com/imhasin/api-surveyor.git
```

To install from a local clone instead:

```
git clone https://github.com/imhasin/api-surveyor.git
cd api-surveyor
pipx install .
```

Upgrade or remove it:

```
pipx upgrade api-surveyor
pipx uninstall api-surveyor
```

Python 3.9+. The optional `httpx` tech-detection fingerprint is used automatically if the [ProjectDiscovery httpx](https://github.com/projectdiscovery/httpx) binary is already on `PATH`; it is never required.

## Where to go next

- [Manual](manual.md): usage examples, the flag groups and the default behaviour.
- [How it works](how-it-works.md): what each step does and how findings are labelled.
- [Scope and safety](scope.md): the request budget, the noise labels, and what the tool does not cover.
- [Benchmark](benchmark.md): the 60-host benchmark against ffuf and kiterunner.
- [Development](development.md): the test suites and how to run them.
- [Changelog](https://github.com/imhasin/api-surveyor/blob/main/CHANGELOG.md): every release and what changed.
