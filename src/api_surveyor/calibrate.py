"""
Wildcard / soft-404 calibration.

Before trusting "this path answered", ask the target about a few paths that
cannot exist (random tokens) and learn what its "not found" looks like:
status, normalized body length and a body hash. A later hit that matches one
of those fingerprints is the application's catch-all (SPA index, JSON 500,
gateway 401...), not a real route. This is the same idea as ffuf's -ac, kept
dependency-free and bounded (a handful of requests per run).

The probed paths are random lowercase tokens, never derived from target
input, and only ever requested with GET through the throttled client.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from urllib.parse import quote

from .httpclient import SafeResponse, ThrottledClient

_BODY_HASH_LIMIT = 64 * 1024
MAX_PREFIXES = 6  # distinct path prefixes calibrated individually


def join_path(base_url: str, path: str) -> str:
    """Join an absolute-looking candidate path onto the target base URL,
    keeping the base's own path. (urljoin would let '/x' replace it.)"""
    return base_url.rstrip("/") + "/" + path.lstrip("/")


def _token() -> str:
    return "zz" + secrets.token_hex(6)


def normalize_body(text: str, path: str) -> str:
    """Strip reflections of the requested path so 'Cannot GET /zzabc' and
    'Cannot GET /zzdef' compare equal."""
    if not text:
        return ""
    body = text[:_BODY_HASH_LIMIT]
    for variant in {path, path.lstrip("/"), quote(path), quote(path.lstrip("/"))}:
        if variant and len(variant) >= 4:
            body = body.replace(variant, "\x00")
    return " ".join(body.split())


@dataclass(frozen=True)
class Fingerprint:
    status: int
    length: int
    digest: str


def fingerprint(resp: SafeResponse, path: str) -> Fingerprint:
    norm = normalize_body(resp.text, path)
    return Fingerprint(resp.status_code, len(norm), hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest())


@dataclass
class Baseline:
    prints: set = field(default_factory=set)
    statuses: set = field(default_factory=set)
    probes: int = 0

    def matches(self, resp: SafeResponse, path: str) -> bool:
        """True when ``resp`` is indistinguishable from the target's answer
        to a path that does not exist."""
        fp = fingerprint(resp, path)
        for known in self.prints:
            if known.status == fp.status and (known.digest == fp.digest or known.length == fp.length):
                return True
        return False

    def status_is_default(self, status: int) -> bool:
        """The target answers *unknown* paths with this status (e.g. a gateway
        that 401s everything)."""
        return status in self.statuses

    @property
    def catch_all(self) -> bool:
        """Unknown paths do not answer 404/410 - a wildcard is in play."""
        return any(s not in (404, 410) for s in self.statuses)


def learn(client: ThrottledClient, base_url: str, prefixes: list[str] | None = None) -> Baseline:
    """Request random non-existent paths (root, root with a .json suffix, and
    one under each of up to MAX_PREFIXES given prefixes) and record how the
    target says "no"."""
    base = Baseline()
    plan: list[str] = [f"/{_token()}", f"/{_token()}.json"]
    for prefix in (prefixes or [])[:MAX_PREFIXES]:
        prefix = "/" + prefix.strip("/")
        if prefix != "/":
            plan.append(f"{prefix}/{_token()}")
    for path in plan:
        resp = client.get(join_path(base_url, path))
        base.probes += 1
        if resp is None:
            continue
        base.statuses.add(resp.status_code)
        base.prints.add(fingerprint(resp, path))
    return base
