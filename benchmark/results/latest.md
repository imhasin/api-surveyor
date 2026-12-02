Corpus `v1`: 60 hosts (12 negative), 1160 planted endpoints, 36 spec docs, 16 GraphQL endpoints. Python 3.13.18, 4 CPUs, throttle disabled (--throttle 0) for every tool; all hosts are loopback.

**Path-level discovery** (concrete paths that exist on the host; the only metric every tool can be scored on)

| Tool | Precision | Recall | F1 | Neg-host FPR | Runtime (s) | Hosts/s |
|---|---|---|---|---|---|---|
| api-surveyor | 1.000 | 0.837 | 0.911 | 0.000 | 43.18 | 1.39 |
| api-surveyor+wordlist | 0.944 | 0.967 | 0.956 | 0.333 | 50.14 | 1.2 |
| ffuf | - | - | - | - | - | not run: ffuf not on PATH |
| kiterunner | - | - | - | - | - | not run: kiterunner not on PATH |
| nuclei | - | - | - | - | - | not run: nuclei-templates not installed (template repo not reachable from the benchmark host); see README |

**Endpoint inventory** (method + templated path, incl. GraphQL root fields) and **spec/GraphQL surface detection**

| Tool | Endpoint P | Endpoint R | Endpoint F1 | Surface P | Surface R | Surface F1 |
|---|---|---|---|---|---|---|
| api-surveyor | 1.000 | 0.817 | 0.899 | 1.000 | 0.885 | 0.939 |
| api-surveyor+wordlist | 0.939 | 0.842 | 0.888 | 1.000 | 0.885 | 0.939 |

