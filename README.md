# api-surveyor

A non-intrusive API surface discovery and documentation tool. Point it at an API host you're authorized to test and it builds one ranked inventory of the endpoints, parameters and auth schemes it can find, as JSON or a Markdown report. Default behaviour is low-rate and read-only, and nothing here attempts exploitation.

**Docs: https://imhasin.github.io/api-surveyor/** · [Changelog](CHANGELOG.md)

## Install

```
pipx install git+https://github.com/imhasin/api-surveyor.git
```

Python 3.9+. `pipx upgrade api-surveyor` / `pipx uninstall api-surveyor` to update or remove. The optional `httpx` fingerprint is used automatically if that binary is on `PATH`, and is never required.

## Usage

Point it at a target URL or bare host; it probes, parses, fingerprints and prints a ranked Markdown report to stdout by default.

| Flag | Effect |
|---|---|
| `target` | Base URL or host, e.g. `https://api.example.com`. |
| `-H 'Name: value'` | Extra request header, repeatable. |
| `--header-env VAR_NAME` | Read a header from an env var instead of argv (keeps secrets out of `ps`/shell history). |
| `--no-introspect` | Detect GraphQL but skip introspection. |
| `--wordlist FILE` | Opt-in reachability sweep over your own path list. |
| `--no-fingerprint` / `--no-httpx` | Skip host fingerprinting / skip shelling out to the `httpx` CLI. |
| `--throttle SEC` / `--max-requests N` | Rate-limit and hard-cap requests to the target (defaults `0.5`, `500`). |
| `--json [FILE]` / `--report [FILE]` | Machine-readable JSON / Markdown report, to stdout by default. |
| `-k, --insecure` | Skip TLS certificate verification. |

```bash
api-surveyor https://api.target.example                              # Markdown report to stdout
api-surveyor https://api.target.example --json survey.json           # machine-readable output to a file
export API_SURVEYOR_AUTH='Authorization: Bearer <token>'
api-surveyor https://api.target.example --header-env API_SURVEYOR_AUTH  # authenticated probing, no secret in argv
api-surveyor https://api.target.example --wordlist common-api-paths.txt --throttle 1.0  # opt-in path sweep
api-surveyor https://192.0.2.10:8443 --insecure --no-httpx --max-requests 100  # self-signed lab target, capped run
```

Full flag reference, JSON schema and exit codes: [manual](https://imhasin.github.io/api-surveyor/manual/).

## How it works

api-surveyor probes a short fixed list of common OpenAPI/Swagger and GraphQL locations and parses whatever spec it finds, with one full-depth GraphQL introspection when it finds a GraphQL endpoint. It resolves local `$ref`s, expands request bodies into nested parameters, fingerprints the host, and merges and dedupes everything into one ranked report. Ranking is an offline triage score per endpoint (command/admin/debug/file names, SSRF-, path- and privilege-shaped params, unauthenticated mutations, and BOLA/IDOR-shaped operations such as a GraphQL `updatePassword(username, password)` keyed by an object identifier), with the reasons listed next to each endpoint. A wordlist reachability sweep exists but is off unless you ask for it. Requests are throttled and hard-capped per run.

## Why it exists

Content-discovery tools such as ffuf and kiterunner guess paths, so they report a 200 at `/openapi.json` even when it is a decoy, and they return path lists with no methods or templated routes. api-surveyor reads what a spec or introspection actually declares, so on the project's benchmark its default mode reported no false positives on the negative hosts. The gap it fills is a documentation-grade inventory without brute forcing. Method and numbers: [Benchmark](https://imhasin.github.io/api-surveyor/benchmark/).

## Documentation

The [docs site](https://imhasin.github.io/api-surveyor/) has the [manual](https://imhasin.github.io/api-surveyor/manual/) (usage and defaults), [how it works](https://imhasin.github.io/api-surveyor/how-it-works/), [scope and safety](https://imhasin.github.io/api-surveyor/scope/), the [benchmark](https://imhasin.github.io/api-surveyor/benchmark/) and [development](https://imhasin.github.io/api-surveyor/development/) notes. Sources are in [`docs/`](docs/).

## License

MIT - see [LICENSE](LICENSE).
