# Manual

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
api-surveyor https://192.0.2.10:8443 --insecure --no-httpx --max-requests 100
```

Flags are grouped the same way across every tool in this set: target, spec discovery, wordlist, fingerprint, performance and safety, output.

## Flag reference

### target

| Flag | Default | Effect |
|---|---|---|
| `target` (positional) | — (required) | Base URL or bare host, e.g. `https://api.example.com` or `api.example.com` (scheme defaults to `https`). |
| `-H, --header 'Name: value'` | none | Extra request header, repeatable. Lands in argv/shell history/`ps` — prefer `--header-env` for secrets. |
| `--header-env VAR_NAME` | none | Read a `Name: value` header from environment variable `VAR_NAME` instead of argv. Repeatable. A missing or malformed variable is skipped with a warning on stderr, not a hard failure. |
| `-k, --insecure` | off | Skip TLS certificate verification. |

### spec discovery

| Flag | Default | Effect |
|---|---|---|
| `--no-probe-specs` | off (probing on) | Skip probing common OpenAPI/Swagger/docs-UI/actuator/route-index locations. |
| `--no-graphql` | off (probing on) | Skip probing common GraphQL locations entirely. |
| `--no-introspect` | off (introspection on) | Still detect a live GraphQL endpoint, but don't run introspection against it (and don't harvest field names via "Did you mean" suggestions either). |

### wordlist (opt-in, off by default)

| Flag | Default | Effect |
|---|---|---|
| `--wordlist FILE` | none (sweep off) | File of candidate paths to check for bare reachability, one per line, `#` comments allowed. Enables the sweep. |
| `--max-wordlist-paths N` | `2000` | Cap on wordlist entries actually requested. |
| `--probe-methods` | off | With `--wordlist`: when GET says 404, also ask OPTIONS (and, if that names no methods, send one empty-JSON POST) to find POST-only routes. Recorded only when the answer is `Allow` / 400 / 415 / 422. |

### fingerprint

| Flag | Default | Effect |
|---|---|---|
| `--no-fingerprint` | off (fingerprint on) | Skip host fingerprinting entirely. |
| `--no-httpx` | off (httpx used if present) | Don't shell out to the `httpx` CLI even if it's on `PATH`; use the built-in header/title fingerprint only. |

### performance & safety

| Flag | Default | Effect |
|---|---|---|
| `--throttle SEC` | `0.5` | Minimum delay between requests to the target. |
| `--timeout SEC` | `10` | Per-request read timeout (connect timeout is `min(timeout, 10)`). |
| `--max-requests N` | `500` | Hard cap on total requests made to the target this run, regardless of what else is configured. |
| `--allow-cross-host-redirects` | off (refused) | Follow a redirect to a different host/port. Default is to refuse, to avoid SSRF-via-redirect. Same-host redirects are always followed, up to 5 hops. |
| `--max-runtime SEC` | `300` | Hard wall-clock limit for the whole run; `0` disables it. The run also stops early after a few consecutive connection failures/timeouts. |

### output

| Flag | Default | Effect |
|---|---|---|
| `--json [FILE]` | off | Emit machine-readable JSON — to stdout if `FILE` is omitted or `-`. |
| `--report [FILE]` | off | Emit the Markdown report — to stdout if `FILE` is omitted or `-`. This is the default output when neither `--json` nor `--report` is passed. |
| `-q, --quiet` | off | Suppress the startup authorization/OpSec notice on stderr. |
| `--version` | — | Print the version and exit. |

`--json` and `--report` are independent and can both be passed (each can go to its own file, or either/both to stdout).

## Defaults

With no flags, every analysis step runs at full depth: all spec and GraphQL probes, full introspection, `$ref` resolution, request-body and input-object expansion, the fingerprint, and the complete evidence list on every finding. Flags only switch things off (`--no-probe-specs`, `--no-graphql`, `--no-introspect`, `--no-fingerprint`, `--no-httpx`).

The deeper analysis costs no extra requests: it reads more out of the same responses. The one step that would raise load on the target, the wordlist reachability sweep, stays opt-in, and the throttle (`--throttle`, 0.5 s) and request cap (`--max-requests`, 500) stay at their safe defaults. See [Scope and safety](scope.md) for what each default means for the target.

## Output

`--json` writes the machine-readable report, to stdout if no file is given. `--report` writes the Markdown report, to stdout if no file is given, and is the default output when neither flag is passed. `-q` suppresses the startup notice on stderr.

### JSON schema

`--json` emits one document:

| Field | Type | Meaning |
|---|---|---|
| `target` | string | Normalized base URL that was surveyed. |
| `started_at` / `finished_at` | string (ISO 8601, UTC) | Run start/end timestamps. |
| `throttle_seconds` | number | The `--throttle` value used. |
| `tool_version` | string | api-surveyor version that produced the report. |
| `spec_sources` | array | Every spec/docs/introspection location found: `url`, `kind` (`openapi`, `swagger`, `graphql-introspection`, `graphql-detected`, `graphql-suggestions`, `swagger-ui`, `redoc`, `rapidoc`, `graphiql`, `route-index`, `actuator`), `status`, `confidence`, `scope` (`target` or `host-root`). |
| `endpoints` | array | The deduped, ranked inventory: `method`, `path`, `source` (`openapi`, `graphql`, `wordlist`, `route-index`, `actuator`), `summary`, `parameters` (`name`, `location`, `required`, `type`), `auth` (scheme names) + `auth_details`, `status`, `content_type`, `tags`, `declared_path`, `scope`, `interest` (0–100 triage score), `interest_reasons`. |
| `findings` | array | Derived observations: `id`, `title`, `detail`, `severity` (`info`\|`low`\|`medium`\|`high`\|`critical`), `noise` (`passive`\|`low`\|`medium`\|`high` — how intrusive the *probe* was, independent of severity), `confidence` (0.0–1.0), `category`, `evidence`, `recommendation`. |
| `fingerprint` | object or `null` | `via` (`httpx`\|`headers`\|`none`), `server`, `powered_by`, `technologies`, `headers`, `title`, `status`. |
| `meta` | object | Run bookkeeping — see below. |

`meta` fields:

| Field | Meaning |
|---|---|
| `wordlist_used` | Whether `--wordlist` was passed. |
| `wordlist_count` | Reachable wordlist paths found (0 if not used). |
| `requests_made` | Total HTTP requests sent to the target. |
| `auth_supplied` | Whether any `-H`/`--header-env` header was set. |
| `max_requests` | The `--max-requests` value in effect. |
| `responses_received` | Total responses actually received (vs. sent). |
| `aborted` | Non-empty reason string if the run stopped early (e.g. too many consecutive connection failures, `--max-runtime` hit), else `""`. |
| `bases_probed` | The base URL(s) actually probed (target path, plus host-root if the target URL had a path). |
| `wordlist` | Present only when `--wordlist` was used: `available`, `requested`, `suppressed_as_not_found`, `catch_all_detected`, `capped_by`, `baseline_probes`. |

The Markdown report (`--report`) renders the same data: an OpSec summary of what was probed, the spec-sources table, the ranked endpoint inventory, the fingerprint, and the findings grouped by severity.

## Endpoint triage ranking

Every endpoint gets an `interest` score (0–100, capped) and the `interest_reasons` behind it; the inventory is sorted highest first. It is an offline heuristic over what discovery already returned (path words, parameter names, verb, declared auth): no extra requests, and a high score means "look here first", not "vulnerable". Endpoints scoring 40 or more (top 10) are also summarised in the `high-interest-endpoints` finding ("N endpoint(s) worth a first look").

| Signal | Weight | Matches on |
|---|---|---|
| command/code execution style name | 35 | path words `exec`, `cmd`, `shell`, `eval`, `run`, `ping`, `script`, ... |
| admin/internal surface | 30 | path words `admin`, `internal`, `manage`, `superuser`, `backoffice`, ... |
| debug/diagnostic surface | 30 | path words `debug`, `trace`, `console`, `phpinfo`, `actuator`, `heapdump`, `env`, `jolokia`, ... |
| file read/write/transfer | 30 | path words `file`, `upload`, `download`, `import`, `export`, `backup`, `log`, ... |
| credential/token handling | 25 | path words `login`, `auth`, `token`, `password`, `reset`, `session`, `jwt`, `sso`, ... |
| destructive operation | 20 | path words `delete`, `purge`, `drop`, `wipe`, `truncate`, ... |
| vpn/network config generation | 20 | path words `vpn`, `proxy`, `tunnel`, `webhook`, `callback` |
| system-level operation | 15 | path word `system` |
| user/account object | 12 | path words `user`, `account`, `profile`, `me`, `config`, ... |
| param looks like a command/query/markup | 25 | params `cmd`, `exec`, `query`, `sql`, `code`, `expr`, `template`, `filter`, `search`, ... |
| privilege-style field | 25 | params `is_admin`, `role(s)`, `superuser`, `permissions`, `scope`, `group`, `verified`, `active` |
| param takes a URL/host (SSRF-shaped) | 20 | params `url`, `host`, `callback`, `webhook`, `redirect`, `next`, `dest`, `image_url`, ... |
| param takes a path/file name | 20 | params `path`, `file`, `filename`, `dir`, `template`, `include`, `page`, ... |
| credential field | 12 | params `username`, `password`, `token`, `secret`, `apikey`, `otp` |
| update by id with a body (mass-assignment / IDOR candidate) | 20 | REST `PUT`/`PATCH` with an `{id}`-style path template and a body |
| state-changing op keyed by an object identifier (BOLA / IDOR candidate) | 20 | any `POST`/`PUT`/`PATCH`/`DELETE` or GraphQL `MUTATION` with 2+ args, one of which names the object acted on (`id`, `uid`, `uuid`, `pk`, `user`, `userId`, `username`, `account(Id)`, `customer(Id)`, `owner(Id)`, `email`, `slug`, any `*_id`) |
| state-changing with no declared auth | 10 | mutating verb / `MUTATION` from an OpenAPI spec or GraphQL schema with no auth scheme |
| sensitive-looking and no declared auth | 5 | OpenAPI `GET` already scoring 25+ with no auth scheme |
| framework management endpoint exposed | 10 | Spring `/actuator*` routes |
| found via GraphQL field suggestion; `Allow:`-header or POST-only signal | 3 each | `from-suggestion` tag; `allow-header` / `post-only` tag |

Path words are split on `/`, `_`, `-` and camelCase, and a trailing plural `s` is ignored, so `systemDebug`, `/_debug` and `/admin/files` all match. Each parameter counts toward at most one parameter rule. The two id rules are mutually exclusive (the REST path-template rule wins), as are the two no-declared-auth rules.

**BOLA / IDOR on GraphQL.** In GraphQL the identifier of the object being changed is an argument, not a path segment, so a REST-only "`{id}` in the path" check never fires on it. The object-identifier rule catches mutations like `updatePassword(username, password)`, `updateProfile(userId, bio)` or `deleteNote(id, reason)`: if the resolver trusts that argument without checking the caller owns the object, it is broken object-level authorization. Test it by sending the mutation as one user against another user's identifier.

## Environment variables

api-surveyor reads no fixed environment variables of its own. `--header-env VAR_NAME` reads whatever variable name you give it, so a secret header value never has to appear in argv or shell history.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — at least one response was received (even if nothing interesting was found). |
| `2` | Invalid target URL (unsupported scheme, no host, or another input error). |
| `3` | No response was received from the target at all (connection refused/timed out on every request) — nothing was surveyed. |

## Safety notice

Unless `-q`/`--quiet` is passed, every run prints an authorization reminder to stderr before making any request, plus a note if the target resolves to a private/loopback address.
