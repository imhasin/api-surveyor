# api-surveyor

A non-intrusive API surface discovery and documentation tool. Point it at
an API host you're authorized to test and it:

- probes a short list of common OpenAPI/Swagger and GraphQL locations and
  parses whatever spec it finds into a normalized endpoint inventory
  (method, path, parameters, declared auth scheme)
- runs one full-depth GraphQL introspection when a GraphQL endpoint is found
  (every field incl. deprecated ones, required args, input objects expanded)
- resolves local `$ref`s and expands request bodies (OpenAPI 3 `requestBody`,
  Swagger 2 `in: body`) into nested `body` parameters such as `address.city`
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
| GraphQL introspection (full schema: deprecated fields, input objects, 7-level type refs) | 1 per endpoint found | on (`--no-introspect` to disable) |
| Host fingerprint | 0-1 (headers) or 1 subprocess call (httpx) | on |
| Wordlist reachability | 1 per line in your file, capped at `--max-wordlist-paths` | **off** - requires `--wordlist` |

**Full depth by default.** With no flags, every analysis step runs at full
depth: all spec/GraphQL probes, full introspection, `$ref` resolution,
request-body and input-object expansion, the fingerprint, and the complete
evidence list on every finding. Flags only switch things *off*
(`--no-probe-specs`, `--no-graphql`, `--no-introspect`, `--no-fingerprint`,
`--no-httpx`). The deeper analysis costs no extra requests: it reads more
out of the same responses. The one step that would raise load on the
target, the wordlist reachability sweep, stays opt-in, and the throttle and
request cap stay at their safe defaults.

`--throttle SEC` (default 0.5s) sleeps between every request to the
target. `--max-requests N` (default 500) is a hard stop for the whole run
regardless of what else is configured, so a large wordlist or a bug can't
turn this into an unbounded hammering of the target.

Redirects are never followed automatically to a different host or port
(only same-host redirects are followed, up to 5 hops) - a compromised or
misconfigured target can't use a 30x response to redirect the scan
somewhere else without `--allow-cross-host-redirects`.

## Testing

```bash
make install            # editable install + pytest, pytest-cov, responses
make test               # everything (~10 s)
make coverage           # same, fails under 85% line+branch coverage (currently 92%)
make test-integration   # end-to-end runs against a real loopback API host
make test-adversarial   # hostile-input / crash-safety suite
```

| Suite | File | What it pins down |
|---|---|---|
| Labelled detection corpus | `tests/test_detection_corpus.py` | table-driven positives *and* negatives for spec-kind detection, GraphQL probing, header fingerprinting, plus the exact severity/confidence of every finding type |
| Golden files | `tests/test_golden.py`, `tests/golden/` | OpenAPI 3 / Swagger 2 / introspection samples parsed to a committed inventory, and the full JSON + Markdown report. `UPDATE_GOLDEN=1` regenerates after an intended change |
| Adversarial | `tests/test_adversarial.py` | 200k-deep JSON/YAML nesting, YAML alias bombs and `!!python/object` tags, 5k-route specs, 10 MB summaries, 5,000-deep GraphQL `ofType` chains, pathological `<title>` HTML, binary/oversized wordlists, wordlist entries pointing off-host, redirect loops, redirects to `169.254.169.254`, non-HTTP schemes, Markdown injection via spec strings |
| Integration | `tests/test_integration_live.py` | the real CLI against `benchmark/fakeapi.py` on `127.0.0.1` (OpenAPI JSON/YAML, Swagger 2, GraphQL with and without introspection, decoys, wordlist mode, `--max-requests` cap) |
| Existing unit tests | `tests/test_*.py` | http client, discovery, report, CLI |

CI (`.github/workflows/ci.yml`) runs the lot on Python 3.9-3.13 with the coverage gate, and checks that the benchmark corpus still matches its generator.

The adversarial suite caught three real bugs, fixed in the same change:

- a non-list `parameters` on an operation crashed `parse_openapi` (`TypeError`)
- a deep GraphQL `ofType` chain hit `RecursionError` (`_type_name` is now iterative and depth-capped)
- spec paths, URLs and header values containing `|`, newlines or backticks could inject rows, headings or fake findings into the Markdown report. Target-controlled strings are now flattened and escaped

The benchmark caught a fourth: any REST endpoint answering `400 {"errors": [...]}` on one of the GraphQL probe paths was reported as GraphQL. An errors-only body now counts only on HTTP 200 or with the `application/graphql-response+json` media type. A `data` key still counts at any status.

## Benchmark

`make benchmark` stands up 60 synthetic API hosts on loopback (versioned corpus `benchmark/corpus/v1`, generated from a fixed seed), runs api-surveyor and the baselines against each, and scores the output against planted ground truth. Full method, corpus breakdown and known biases: [`benchmark/METHODOLOGY.md`](benchmark/METHODOLOGY.md). Raw numbers: `benchmark/results/latest.json`.

Corpus `v1`: 60 hosts (12 negative: soft-404, JSON-but-not-a-spec decoys, empty), 1,160 planted endpoints, 36 spec documents, 16 GraphQL endpoints. Python 3.13, 4 CPUs, throttle off for every tool, median of 3 runs.

**Path-level discovery** (the only metric every tool can be scored on):

| Tool | Precision | Recall | F1 | Neg-host FPR | Runtime (s) | Hosts/s |
|---|---|---|---|---|---|---|
| **api-surveyor** (default) | **1.000** | 0.837 | **0.911** | **0.000** | 38.9 | 1.54 |
| api-surveyor `--wordlist` | 0.324 | **0.967** | 0.486 | 0.667 | 45.3 | 1.32 |
| ffuf 2.1.0 (`-ac`) | 0.935 | 0.816 | 0.872 | 0.333 | 93.3 | 0.64 |
| kiterunner 1.0.2 | 0.952 | 0.816 | 0.879 | 0.333 | 42.9 | 1.40 |
| nuclei | not run | | | | | |

**Endpoint inventory** (method + templated path, incl. GraphQL root fields) and **surface detection** (spec doc / GraphQL endpoint found *and* classified):

| Tool | Endpoint P | Endpoint R | Endpoint F1 | Surface P | Surface R | Surface F1 |
|---|---|---|---|---|---|---|
| api-surveyor (default) | 1.000 | 0.817 | 0.899 | 1.000 | 0.885 | 0.939 |
| api-surveyor `--wordlist` | 0.643 | 0.842 | 0.729 | 1.000 | 0.885 | 0.939 |
| ffuf / kiterunner | n/a: path lists only, no methods or templated routes | | | | | |

Reading it:

- Default mode is precise because it only reports what a spec or introspection declares. Its recall ceiling is set by the 6 hosts with a spec at a non-standard path (and the 4 GraphQL hosts with introspection off, whose fields it can't see).
- `--wordlist` gets the highest path recall but has **no soft-404 / wildcard calibration**. On the 4 hosts that answer 200 to everything it reports the whole wordlist, which accounts for nearly all of its false positives. ffuf (`-ac`) and kiterunner filter those hosts out. Wildcard calibration is the obvious next improvement.
- ffuf and kiterunner both flag the JSON-decoy hosts (a 200 at `/openapi.json` is a 200), so their negative-host FPR is 0.333. They don't know what a spec is, so they can't tell a decoy from the real thing.
- nuclei isn't scored. Its value in this niche is the `exposures/apis/*` and `graphql-detect` templates, which ship separately in `nuclei-templates`, and that repo wasn't reachable from the benchmark host. The harness reports it as "not run" instead of silently dropping it. With templates installed locally it's the next baseline to wire in.

### Scope: what this doesn't cover

- Specs at non-standard paths, unless they're in a `--wordlist` (and even then only reachability is recorded, the spec isn't parsed).
- GraphQL schemas with introspection disabled. No field-suggestion / clairvoyance-style recovery.
- Soft-404 hosts in `--wordlist` mode (see above).
- Anything behind auth it hasn't been given a header for, WebSockets, gRPC, SOAP/WSDL, AsyncAPI.
- Vulnerability testing of any kind. It's an inventory tool.

## Limitations

- Spec discovery only tries a short, fixed list of conventional locations
  - it's a documentation tool, not a content-discovery brute forcer. Point
    `--wordlist` at a real path list if you need broader coverage.
- GraphQL input objects and OpenAPI request bodies are expanded 3-4 levels
  deep (capped at 100 fields per operation; recursive types stop at the depth cap);
  anything deeper is listed by its type name only. Remote `$ref`s
  (`https://...`, `other.yaml#/...`) are never fetched.
- The `httpx`-based fingerprint needs that binary on `PATH`; otherwise you
  get the built-in header/title fallback, which is thinner (no active
  tech-stack fingerprinting beyond header heuristics).
- This is discovery and reporting only. It does not attempt auth bypass,
  fuzzing, injection, or any other exploitation - use the inventory it
  produces as the starting point for that work, done manually and in scope.

## License

MIT - see [LICENSE](LICENSE).
