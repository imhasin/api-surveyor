"""
Opt-in wordlist reachability check: a simple "does this path respond" sweep
over user-supplied candidate paths. Off unless --wordlist is given, and
bounded by the same throttle/max-requests the rest of the tool uses - this
is explicitly *not* meant to be an aggressive brute-forcer.
"""

from __future__ import annotations

from urllib.parse import urljoin

from .httpclient import ThrottledClient, same_host
from .models import Endpoint

MAX_WORDLIST_LINES = 20_000  # sanity cap; a real content-discovery wordlist belongs in a dedicated tool
INTERESTING_STATUSES = {200, 201, 202, 204, 301, 302, 307, 308, 401, 403, 405, 500, 503}


def load_wordlist(path: str) -> list[str]:
    """Read candidate paths from a file: one per line, '#'-comments and
    blank lines skipped. Never raises on a hostile/odd file - returns
    whatever usable lines it can."""
    entries: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= MAX_WORDLIST_LINES:
                    break
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                entries.append(line if line.startswith("/") else f"/{line}")
    except OSError:
        return []
    return entries


def check_reachability(
    client: ThrottledClient, base_url: str, candidate_paths: list[str], max_paths: int = 2000
) -> list[Endpoint]:
    """GET every candidate path under base_url and keep the ones that don't
    404. Paths are resolved relative to base_url only - a wordlist entry
    that tries to redirect the scan to another host (e.g. a full URL) is
    dropped rather than followed."""
    found: list[Endpoint] = []
    for path in candidate_paths[:max_paths]:
        url = urljoin(base_url, path)
        if not same_host(base_url, url):
            continue
        resp = client.get(url)
        if resp is None or resp.status_code not in INTERESTING_STATUSES:
            continue
        found.append(
            Endpoint(
                method="GET",
                path=path,
                source="wordlist",
                status=resp.status_code,
                content_type=resp.headers.get("Content-Type"),
            )
        )
    return found
