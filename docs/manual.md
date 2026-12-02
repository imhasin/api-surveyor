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
api-surveyor https://10.10.10.5:8443 --insecure --no-httpx --max-requests 100
```

The full flag reference is `api-surveyor --help`. Flags are grouped the same way across every tool in this set: target, spec discovery, wordlist, fingerprint, performance and safety, output.

## Defaults

With no flags, every analysis step runs at full depth: all spec and GraphQL probes, full introspection, `$ref` resolution, request-body and input-object expansion, the fingerprint, and the complete evidence list on every finding. Flags only switch things off (`--no-probe-specs`, `--no-graphql`, `--no-introspect`, `--no-fingerprint`, `--no-httpx`).

The deeper analysis costs no extra requests: it reads more out of the same responses. The one step that would raise load on the target, the wordlist reachability sweep, stays opt-in, and the throttle (`--throttle`, 0.5 s) and request cap (`--max-requests`, 500) stay at their safe defaults. See [Scope and safety](scope.md) for what each default means for the target.

## Output

`--json` writes the machine-readable report, to stdout if no file is given. `--report` writes the Markdown report, to stdout if no file is given, and is the default output when neither flag is passed. `-q` suppresses the startup notice on stderr.
