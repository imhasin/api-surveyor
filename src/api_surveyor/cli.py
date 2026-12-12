from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .httpclient import is_private_host
from .report import render_markdown, to_json
from .survey import SurveyOptions, run_survey
from urllib.parse import urlsplit


def _parse_header(raw: str) -> tuple[str, str]:
    if ":" not in raw:
        raise argparse.ArgumentTypeError(f"--header expects 'Name: value', got {raw!r}")
    name, _, value = raw.partition(":")
    return name.strip(), value.strip()


def _resolve_header_envs(names: list[str]) -> list[tuple[str, str]]:
    """Resolve --header-env NAME arguments into (header, value) pairs by
    reading NAME from the environment, so a secret like a bearer token
    never has to appear in argv/shell history/`ps` output. Missing/malformed
    entries are reported and skipped rather than failing the whole run."""
    resolved = []
    for name in names:
        raw = os.environ.get(name)
        if raw is None:
            print(f"warning: --header-env {name}: no such environment variable, skipping", file=sys.stderr)
            continue
        try:
            resolved.append(_parse_header(raw))
        except argparse.ArgumentTypeError:
            print(f"warning: --header-env {name}: value isn't 'Name: value', skipping", file=sys.stderr)
    return resolved


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="api-surveyor",
        description="Discover and document the API surface of a web service you're authorized to test: "
        "finds OpenAPI/Swagger/GraphQL specs, builds a normalized endpoint inventory, fingerprints the "
        "host, and emits a ranked JSON/Markdown report. Non-intrusive and low-rate by default.",
    )

    t = p.add_argument_group("target")
    t.add_argument("target", help="base URL or host of the API, e.g. https://api.example.com or api.example.com")
    t.add_argument("-H", "--header", action="append", default=[], type=_parse_header, metavar="'Name: value'",
                    help="extra request header, repeatable (e.g. -H 'Authorization: Bearer <token>'); "
                    "prefer --header-env for secrets, since this ends up in argv/shell history")
    t.add_argument("--header-env", action="append", default=[], metavar="VAR_NAME",
                    help="read a 'Name: value' header from environment variable VAR_NAME instead of argv, "
                    "e.g. VAR_NAME=API_SURVEYOR_AUTH with API_SURVEYOR_AUTH='Authorization: Bearer <token>'")
    t.add_argument("-k", "--insecure", action="store_true", help="skip TLS certificate verification")

    d = p.add_argument_group("spec discovery")
    d.add_argument("--no-probe-specs", action="store_true", help="skip probing common OpenAPI/Swagger locations")
    d.add_argument("--no-graphql", action="store_true", help="skip probing common GraphQL locations")
    d.add_argument("--no-introspect", action="store_true",
                    help="detect GraphQL endpoints but don't run introspection against them")

    w = p.add_argument_group("wordlist (opt-in, off by default)")
    w.add_argument("--wordlist", metavar="FILE",
                    help="file of candidate paths to check for bare reachability (one per line, '#' comments allowed)")
    w.add_argument("--max-wordlist-paths", type=int, default=2000, metavar="N",
                    help="cap on wordlist entries actually requested [2000]")

    w.add_argument("--probe-methods", action="store_true",
                    help="with --wordlist: when GET says 404, also ask OPTIONS (and, if that names no methods, send one "
                    "empty-JSON POST) to find POST-only routes; recorded only when the answer is Allow / 400 / 415 / 422")

    fp = p.add_argument_group("fingerprint")
    fp.add_argument("--no-fingerprint", action="store_true", help="skip host fingerprinting entirely")
    fp.add_argument("--no-httpx", action="store_true",
                     help="don't shell out to the httpx CLI even if it's on PATH; use the built-in header fingerprint only")

    perf = p.add_argument_group("performance & safety")
    perf.add_argument("--throttle", type=float, default=0.5, metavar="SEC",
                       help="minimum delay between requests to the target [0.5]")
    perf.add_argument("--timeout", type=float, default=10.0, metavar="SEC", help="per-request read timeout [10]")
    perf.add_argument("--max-requests", type=int, default=500, metavar="N",
                       help="hard cap on total requests made to the target this run [500]")
    perf.add_argument("--allow-cross-host-redirects", action="store_true",
                       help="follow a redirect to a different host/port (default: refuse, to avoid SSRF-via-redirect)")

    perf.add_argument("--max-runtime", type=float, default=300.0, metavar="SEC",
                       help="hard wall-clock limit for the whole run; 0 disables [300]. The run also stops early "
                       "after a few consecutive connection failures/timeouts")

    o = p.add_argument_group("output")
    o.add_argument("--json", nargs="?", const="-", default=None, metavar="FILE",
                    help="emit machine-readable JSON (to stdout if no FILE given)")
    o.add_argument("--report", nargs="?", const="-", default=None, metavar="FILE",
                    help="emit the Markdown report (to stdout if no FILE given); default output if neither "
                    "--json nor --report is passed")
    o.add_argument("-q", "--quiet", action="store_true", help="suppress the startup/OpSec notice on stderr")

    p.add_argument("--version", action="version", version=f"api-surveyor {__version__}")
    return p


def _write(content: str, destination: str) -> None:
    if destination == "-":
        print(content)
    else:
        # reports can describe non-public (credentialed) API surface: owner-only
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            if not content.endswith("\n"):
                fh.write("\n")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        # urlsplit raises ValueError on malformed input such as an unclosed IPv6 bracket
        parsed_host = urlsplit(args.target if "://" in args.target else f"//{args.target}").hostname
    except ValueError as exc:
        print(f"error: invalid target {args.target!r}: {exc}", file=sys.stderr)
        return 2

    all_headers = list(args.header) + _resolve_header_envs(args.header_env)
    headers = dict(all_headers) if all_headers else None
    options = SurveyOptions(
        throttle=args.throttle,
        timeout=args.timeout,
        max_requests=args.max_requests,
        max_runtime=args.max_runtime if args.max_runtime and args.max_runtime > 0 else None,
        probe_methods=args.probe_methods,
        verify_tls=not args.insecure,
        headers=headers,
        allow_cross_host_redirects=args.allow_cross_host_redirects,
        probe_specs=not args.no_probe_specs,
        probe_graphql=not args.no_graphql,
        introspect_graphql=not args.no_introspect,
        fingerprint=not args.no_fingerprint,
        use_httpx=not args.no_httpx,
        wordlist_path=args.wordlist,
        max_wordlist_paths=args.max_wordlist_paths,
    )

    if not args.quiet:
        hostname = parsed_host or args.target
        notice = (
            f"[*] api-surveyor: discovery-only run against {args.target} "
            f"(throttle={args.throttle}s, max-requests={args.max_requests}). "
            "Only run this against systems you're authorized to test."
        )
        print(notice, file=sys.stderr)
        if is_private_host(hostname):
            print(f"[*] note: {hostname} resolves to a private/loopback address (expected for a lab target).",
                  file=sys.stderr)

    try:
        result = run_survey(args.target, options)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    wrote_something = False
    if args.json is not None:
        _write(to_json(result), args.json)
        wrote_something = True
    if args.report is not None:
        _write(render_markdown(result), args.report)
        wrote_something = True
    if not wrote_something:
        _write(render_markdown(result), "-")

    if result.meta.get("responses_received") == 0:
        print(f"error: no response from {args.target} ({result.meta.get('aborted') or 'no reply'}); "
              "nothing was surveyed", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
