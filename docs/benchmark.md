# Benchmark

`make benchmark` stands up 60 synthetic API hosts on loopback (versioned corpus `benchmark/corpus/v1`, generated from a fixed seed), runs api-surveyor and the baselines against each, and scores the output against planted ground truth.

- Full method, corpus breakdown and known biases: [`benchmark/METHODOLOGY.md`](https://github.com/imhasin/api-surveyor/blob/main/benchmark/METHODOLOGY.md).
- Raw numbers: [`benchmark/results/latest.json`](https://github.com/imhasin/api-surveyor/blob/main/benchmark/results/latest.json).

Corpus `v1`: 60 hosts (12 negative: soft-404, JSON-but-not-a-spec decoys, empty), 1,160 planted endpoints, 36 spec documents, 16 GraphQL endpoints. Python 3.13, 4 CPUs, throttle off for every tool, median of 3 runs.

## Path-level discovery

This is the only metric every tool can be scored on.

| Tool | Precision | Recall | F1 | Neg-host FPR | Runtime (s) | Hosts/s |
|---|---|---|---|---|---|---|
| **api-surveyor** (default) | **1.000** | 0.837 | **0.911** | **0.000** | 38.9 | 1.54 |
| api-surveyor `--wordlist` | 0.324 | **0.967** | 0.486 | 0.667 | 45.3 | 1.32 |
| ffuf 2.1.0 (`-ac`) | 0.935 | 0.816 | 0.872 | 0.333 | 93.3 | 0.64 |
| kiterunner 1.0.2 | 0.952 | 0.816 | 0.879 | 0.333 | 42.9 | 1.40 |
| nuclei | not run | | | | | |

## Endpoint inventory and surface detection

Endpoint inventory scores method plus templated path, including GraphQL root fields. Surface detection scores a spec document or GraphQL endpoint that was found and classified.

| Tool | Endpoint P | Endpoint R | Endpoint F1 | Surface P | Surface R | Surface F1 |
|---|---|---|---|---|---|---|
| api-surveyor (default) | 1.000 | 0.817 | 0.899 | 1.000 | 0.885 | 0.939 |
| api-surveyor `--wordlist` | 0.643 | 0.842 | 0.729 | 1.000 | 0.885 | 0.939 |
| ffuf / kiterunner | n/a: path lists only, no methods or templated routes | | | | | |

## Reading it

- Default mode is precise because it only reports what a spec or introspection declares. Its recall ceiling is set by the 6 hosts with a spec at a non-standard path (and the 4 GraphQL hosts with introspection off, whose fields it can't see).
- `--wordlist` gets the highest path recall but has **no soft-404 / wildcard calibration**. On the 4 hosts that answer 200 to everything it reports the whole wordlist, which accounts for nearly all of its false positives. ffuf (`-ac`) and kiterunner filter those hosts out. Wildcard calibration is the obvious next improvement.
- ffuf and kiterunner both flag the JSON-decoy hosts (a 200 at `/openapi.json` is a 200), so their negative-host FPR is 0.333. They don't know what a spec is, so they can't tell a decoy from the real thing.
- nuclei isn't scored. Its value in this niche is the `exposures/apis/*` and `graphql-detect` templates, which ship separately in `nuclei-templates`, and that repo wasn't reachable from the benchmark host. The harness reports it as "not run" instead of silently dropping it. With templates installed locally it's the next baseline to wire in.

What the tool does not cover is listed in [Scope and safety](scope.md).
