# Development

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

CI ([`ci.yml`](https://github.com/imhasin/api-surveyor/blob/main/.github/workflows/ci.yml)) runs the lot on Python 3.9-3.13 with the coverage gate, and checks that the benchmark corpus still matches its generator.

## Bugs the tests caught

The adversarial suite caught three real bugs, fixed in the same change:

- a non-list `parameters` on an operation crashed `parse_openapi` (`TypeError`)
- a deep GraphQL `ofType` chain hit `RecursionError` (`_type_name` is now iterative and depth-capped)
- spec paths, URLs and header values containing `|`, newlines or backticks could inject rows, headings or fake findings into the Markdown report. Target-controlled strings are now flattened and escaped

The benchmark caught a fourth: any REST endpoint answering `400 {"errors": [...]}` on one of the GraphQL probe paths was reported as GraphQL. An errors-only body now counts only on HTTP 200 or with the `application/graphql-response+json` media type. A `data` key still counts at any status.

## Building these docs

```
pip install -r docs/requirements.txt
mkdocs build --strict
```
