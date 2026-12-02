"""
Opt-in wordlist reachability check: a "does this path respond" sweep over
user-supplied candidate paths. Off unless --wordlist is given, and bounded by
the same throttle/max-requests the rest of the tool uses - this is explicitly
*not* meant to be an aggressive brute-forcer.

Output is made trustworthy rather than merely short:

* Calibration first. A few random, certainly-absent paths are requested and
  their (status, normalized length, body hash) learned; any hit that looks
  like that is the application's catch-all (SPA index, JSON 500, gateway 401)
  and is suppressed. Without this an SPA or a framework that 500s on unknown
  routes makes every wordlist line "exist".
* Paths resolve under the target's own base path (not the host root).
* A 405 is a real route: the Allow header is read and recorded.
* Nothing is silently dropped at the request budget: how many entries were
  requested vs available is returned for the report.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from . import calibrate
from .httpclient import ThrottledClient, same_host
from .models import Endpoint

MAX_WORDLIST_LINES = 20_000  # sanity cap; a real content-discovery wordlist belongs in a dedicated tool
INTERESTING_STATUSES = {200, 201, 202, 204, 301, 302, 307, 308, 401, 403, 405, 500, 503}
RESERVED_REQUESTS = 6  # left for the fingerprint request that runs after the sweep
_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE")


@dataclass
class SweepResult:
    endpoints: list[Endpoint] = field(default_factory=list)
    available: int = 0  # usable entries in the wordlist
    requested: int = 0  # entries actually requested
    suppressed: int = 0  # hits identical to the target's "not found" answer
    catch_all: bool = False  # target answers unknown paths with something other than 404
    capped_by: str = ""  # "", "max-wordlist-paths", "request-budget" or "aborted: <reason>"
    baseline_probes: int = 0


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


def _usable(path: str) -> bool:
    # a wordlist line must stay a path under the target: no schemes, no
    # protocol-relative or authority tricks, no control characters
    return bool(path) and "://" not in path and not path.startswith("//") and "\\" not in path and path.isprintable()


def _allowed_methods(resp) -> list[str]:
    allow = next((str(v) for k, v in resp.headers.items() if k.lower() == "allow"), "")
    return [m for m in (x.strip().upper() for x in allow.split(",")) if m in _VERBS][:8]


def _prefixes(paths: list[str]) -> list[str]:
    """The most common first path segments (e.g. /api) - each gets its own
    not-found fingerprint because frameworks often answer differently there."""
    counts = Counter(p.strip("/").split("/", 1)[0] for p in paths if p.strip("/").count("/") >= 1)
    return [seg for seg, n in counts.most_common(calibrate.MAX_PREFIXES) if seg and n >= 3]


def sweep(
    client: ThrottledClient,
    base_url: str,
    candidate_paths: list[str],
    max_paths: int = 2000,
    probe_methods: bool = False,
) -> SweepResult:
    """Request candidate paths under ``base_url`` (its own path kept) and keep
    the ones that don't look like the target's "not found" answer."""
    result = SweepResult()
    usable = [p for p in candidate_paths if _usable(p)]
    result.available = len(usable)

    baseline = calibrate.learn(client, base_url, _prefixes(usable))
    result.baseline_probes = baseline.probes
    result.catch_all = baseline.catch_all

    budget = max(0, client.budget_left - RESERVED_REQUESTS)
    limit = min(max_paths, len(usable))
    todo = usable[:limit]
    if len(usable) > max_paths:
        result.capped_by = "max-wordlist-paths"

    for path in todo:
        if client.aborted_reason:
            result.capped_by = f"aborted: {client.aborted_reason}"
            break
        if client.budget_left <= RESERVED_REQUESTS:
            result.capped_by = "request-budget"
            break
        url = calibrate.join_path(base_url, path)
        if not same_host(base_url, url):
            continue
        resp = client.get(url)
        result.requested += 1
        if resp is None:
            continue
        if resp.status_code not in INTERESTING_STATUSES or baseline.matches(resp, path):
            if resp.status_code in INTERESTING_STATUSES:
                result.suppressed += 1
            elif probe_methods and resp.status_code == 404 and client.budget_left > RESERVED_REQUESTS:
                _probe_other_methods(client, url, path, result)
            continue
        ctype = resp.headers.get("Content-Type")
        allowed = _allowed_methods(resp) if resp.status_code == 405 else []
        if allowed:
            for verb in allowed:
                result.endpoints.append(
                    Endpoint(method=verb, path=path, source="wordlist", status=405, content_type=ctype,
                             tags=["allow-header"])
                )
        else:
            result.endpoints.append(Endpoint(method="GET", path=path, source="wordlist", status=resp.status_code, content_type=ctype))
    if not result.capped_by and result.requested < len(todo):
        result.capped_by = "request-budget"
    return result


def _probe_other_methods(client: ThrottledClient, url: str, path: str, result: SweepResult) -> None:
    """Opt-in (--probe-methods): a GET 404 does not mean the route is absent -
    many APIs only register POST. OPTIONS is asked first (read-only); only if
    it names no methods is a body-less POST tried, and it is only *recorded*
    when the answer is a 'wrong body' response (400/415/422), never as an
    exploit attempt."""
    resp = client.options(url)
    methods = _allowed_methods(resp) if resp is not None and resp.status_code in (200, 204, 405) else []
    if methods:
        for verb in methods:
            if verb not in ("OPTIONS", "HEAD"):
                result.endpoints.append(Endpoint(method=verb, path=path, source="wordlist", status=resp.status_code,
                                                 tags=["allow-header", "get-404"]))
        return
    post = client.post_json(url, {})
    if post is not None and post.status_code in (400, 415, 422):
        result.endpoints.append(Endpoint(method="POST", path=path, source="wordlist", status=post.status_code,
                                         tags=["post-only", "get-404"]))


def check_reachability(
    client: ThrottledClient, base_url: str, candidate_paths: list[str], max_paths: int = 2000
) -> list[Endpoint]:
    """Back-compat wrapper returning just the endpoints (see sweep())."""
    return sweep(client, base_url, candidate_paths, max_paths).endpoints
