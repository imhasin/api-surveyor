Corpus `v1`: 60 hosts (12 negative), 1160 planted endpoints, 36 spec docs, 16 GraphQL endpoints. Python 3.13.18, 4 CPUs, throttle disabled (--throttle 0) for every tool; all hosts are loopback.

**Path-level discovery** (concrete paths that exist on the host; the only metric every tool can be scored on)

| Tool | Precision | Recall | F1 | Neg-host FPR | Runtime (s) | Hosts/s |
|---|---|---|---|---|---|---|
| api-surveyor | 1.000 | 0.837 | 0.911 | 0.000 | 38.94 | 1.54 |
| api-surveyor+wordlist | 0.324 | 0.967 | 0.486 | 0.667 | 45.29 | 1.32 |
| ffuf | 0.935 | 0.816 | 0.872 | 0.333 | 93.27 | 0.64 |
| kiterunner | 0.952 | 0.816 | 0.879 | 0.333 | 42.89 | 1.4 |
| nuclei | - | - | - | - | - | not run: nuclei-templates not installed (template repo not reachable from the benchmark host); see README |

**Endpoint inventory** (method + templated path, incl. GraphQL root fields) and **spec/GraphQL surface detection**

| Tool | Endpoint P | Endpoint R | Endpoint F1 | Surface P | Surface R | Surface F1 |
|---|---|---|---|---|---|---|
| api-surveyor | 1.000 | 0.817 | 0.899 | 1.000 | 0.885 | 0.939 |
| api-surveyor+wordlist | 0.643 | 0.842 | 0.729 | 1.000 | 0.885 | 0.939 |
| ffuf | n/a | n/a | n/a | n/a | n/a | n/a |
| kiterunner | n/a | n/a | n/a | n/a | n/a | n/a |

