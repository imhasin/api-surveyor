# api-surveyor

A non-intrusive API surface discovery and documentation tool. Point it at an API host you're authorized to test and it builds one ranked inventory of the endpoints, parameters and auth schemes it can find, as JSON or a Markdown report. Default behaviour is low-rate and read-only, and nothing here attempts exploitation.

**Docs: https://imhasin.github.io/api-surveyor/** · [Changelog](CHANGELOG.md)

## Install

```
pipx install git+https://github.com/imhasin/api-surveyor.git
```

Python 3.9+. `pipx upgrade api-surveyor` / `pipx uninstall api-surveyor` to update or remove. The optional `httpx` fingerprint is used automatically if that binary is on `PATH`, and is never required.

## How it works

api-surveyor probes a short fixed list of common OpenAPI/Swagger and GraphQL locations and parses whatever spec it finds, with one full-depth GraphQL introspection when it finds a GraphQL endpoint. It resolves local `$ref`s, expands request bodies into nested parameters, fingerprints the host, and merges and dedupes everything into one ranked report. A wordlist reachability sweep exists but is off unless you ask for it. Requests are throttled and hard-capped per run.

## Why it exists

Content-discovery tools such as ffuf and kiterunner guess paths, so they report a 200 at `/openapi.json` even when it is a decoy, and they return path lists with no methods or templated routes. api-surveyor reads what a spec or introspection actually declares, so on the project's benchmark its default mode reported no false positives on the negative hosts. The gap it fills is a documentation-grade inventory without brute forcing. Method and numbers: [Benchmark](https://imhasin.github.io/api-surveyor/benchmark/).

## Documentation

The [docs site](https://imhasin.github.io/api-surveyor/) has the [manual](https://imhasin.github.io/api-surveyor/manual/) (usage and defaults), [how it works](https://imhasin.github.io/api-surveyor/how-it-works/), [scope and safety](https://imhasin.github.io/api-surveyor/scope/), the [benchmark](https://imhasin.github.io/api-surveyor/benchmark/) and [development](https://imhasin.github.io/api-surveyor/development/) notes. Sources are in [`docs/`](docs/).

## License

MIT - see [LICENSE](LICENSE).
