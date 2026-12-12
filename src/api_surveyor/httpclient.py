"""
Thin, safety-bounded HTTP wrapper used by every module that talks to the
target. Centralising it here means the SSRF/resource-exhaustion controls
only need to be reviewed in one place:

  * scheme allow-list (http/https only)
  * per-request timeout (connect + read)
  * response size cap (streamed, never buffers an unbounded body)
  * redirects are not followed automatically; the caller gets the redirect
    and decides, and cross-host redirects are refused unless explicitly
    allowed (a malicious/compromised target could otherwise redirect a
    "harmless" probe at an internal/metadata host)
  * a throttle (sleep before each request) and a hard request-count cap,
    so a bug in a probing loop can't hammer the target or spin forever
"""

from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

import requests

ALLOWED_SCHEMES = ("http", "https")
DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB cap per response body
DEFAULT_TIMEOUT = (5, 10)  # (connect, read) seconds
USER_AGENT = "api-surveyor/0.1 (+authorized API discovery; see --help)"


class UnsafeUrlError(ValueError):
    pass


def validate_url(url: str) -> str:
    """Reject anything that isn't a plain http(s) URL with a host."""
    parts = urlsplit(url)
    if parts.scheme not in ALLOWED_SCHEMES:
        raise UnsafeUrlError(f"unsupported URL scheme: {parts.scheme or '(none)'!r}")
    if not parts.hostname:
        raise UnsafeUrlError("URL has no host")
    return urlunsplit(parts)


def same_host(url_a: str, url_b: str) -> bool:
    a, b = urlsplit(url_a), urlsplit(url_b)
    return (a.hostname or "").lower() == (b.hostname or "").lower() and (a.port or _default_port(a.scheme)) == (
        b.port or _default_port(b.scheme)
    )


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def is_private_host(hostname: str) -> bool:
    """Best-effort check used only for the opt-in --warn-private-target notice,
    never to block requests (lab targets are routinely RFC1918/loopback)."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    return False


@dataclass
class SafeResponse:
    status_code: int
    headers: dict
    text: str
    url: str
    truncated: bool


class ThrottledClient:
    """Session wrapper enforcing the controls documented in the module docstring.

    Beyond the throttle and request cap it also fails fast: after a few
    consecutive transport failures (refused / timed out) or once the
    ``max_runtime`` deadline passes, the client latches into an "aborted"
    state and every later request returns None immediately, so a dead or
    tarpitting target costs seconds rather than minutes."""

    ABORT_AFTER_FAILURES_COLD = 3  # consecutive failures with no success yet
    ABORT_AFTER_FAILURES_WARM = 8  # consecutive failures after at least one success

    def __init__(
        self,
        throttle: float = 0.5,
        timeout: tuple = DEFAULT_TIMEOUT,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_requests: int = 500,
        verify_tls: bool = True,
        headers: Optional[dict] = None,
        allow_cross_host_redirects: bool = False,
        max_runtime: Optional[float] = None,
    ) -> None:
        self.throttle = max(0.0, float(throttle))
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.max_requests = max_requests
        self.allow_cross_host_redirects = allow_cross_host_redirects
        self.request_count = 0
        self.responses_received = 0
        self.consecutive_failures = 0
        self.aborted_reason: Optional[str] = None
        self._deadline = time.monotonic() + max_runtime if max_runtime and max_runtime > 0 else None
        self._last_request_at = 0.0
        self.session = requests.Session()
        self.session.verify = verify_tls
        self._user_header_names = list(headers) if headers else []
        self.session.headers["User-Agent"] = USER_AGENT
        if headers:
            self.session.headers.update(headers)

    def _throttle(self) -> None:
        if self.throttle <= 0:
            return
        elapsed = time.monotonic() - self._last_request_at
        remaining = self.throttle - elapsed
        if remaining > 0:
            time.sleep(remaining)

    @property
    def budget_left(self) -> int:
        return max(0, self.max_requests - self.request_count)

    def _may_send(self) -> bool:
        if self.aborted_reason:
            return False
        if self.request_count >= self.max_requests:
            return False
        if self._deadline is not None and time.monotonic() > self._deadline:
            self.aborted_reason = "max runtime reached"
            return False
        return True

    def _note_failure(self) -> None:
        self.consecutive_failures += 1
        limit = self.ABORT_AFTER_FAILURES_WARM if self.responses_received else self.ABORT_AFTER_FAILURES_COLD
        if self.consecutive_failures >= limit and not self.aborted_reason:
            self.aborted_reason = (
                "target not responding (connection refused / timed out)"
                if not self.responses_received
                else "target stopped responding"
            )

    def _send(self, method: str, url: str, **kwargs):
        """One bounded, throttled request, never following redirects.
        Returns the (still-open, streamed) response or None."""
        if not self._may_send():
            return None
        self._throttle()
        self.request_count += 1
        self._last_request_at = time.monotonic()
        try:
            resp = self.session.request(
                method, url, timeout=self.timeout, allow_redirects=False, stream=True, **kwargs
            )
        except requests.RequestException:
            self._note_failure()
            return None
        self.consecutive_failures = 0
        self.responses_received += 1
        return resp

    def post_json(self, url: str, payload: dict) -> Optional[SafeResponse]:
        """POST a JSON body (used by the GraphQL prober). No redirects are
        followed - a POST that gets redirected to a different host is not
        something we want to silently replay a request body into."""
        try:
            safe_url = validate_url(url)
        except UnsafeUrlError:
            return None
        resp = self._send("POST", safe_url, json=payload)
        if resp is None:
            return None
        with resp:
            if resp.is_redirect or resp.is_permanent_redirect:
                return None
            return _materialize(resp, safe_url, self.max_bytes)

    def options(self, url: str) -> Optional[SafeResponse]:
        """OPTIONS probe (never follows redirects); used to learn the Allow set."""
        try:
            safe_url = validate_url(url)
        except UnsafeUrlError:
            return None
        resp = self._send("OPTIONS", safe_url)
        if resp is None:
            return None
        with resp:
            return _materialize(resp, safe_url, self.max_bytes)

    def get(self, url: str, max_redirects: int = 5) -> Optional[SafeResponse]:
        """GET with redirects resolved manually (see module docstring).
        Returns None on any network/parsing failure instead of raising -
        callers must treat every target as hostile and keep going."""
        try:
            current = validate_url(url)
        except UnsafeUrlError:
            return None

        original = current
        for _ in range(max_redirects + 1):
            extra = {}
            if not same_host(original, current):
                # only reachable with --allow-cross-host-redirects: never forward the
                # caller's credentials/cookies to a host they didn't name
                extra["headers"] = {h: None for h in (*self._user_header_names, "Authorization", "Cookie")}
            resp = self._send("GET", current, **extra)
            if resp is None:
                return None

            with resp:
                if resp.is_redirect or resp.is_permanent_redirect:
                    location = resp.headers.get("Location")
                    if not location:
                        return _materialize(resp, current, self.max_bytes)
                    next_url = requests.compat.urljoin(current, location)
                    try:
                        next_url = validate_url(next_url)
                    except UnsafeUrlError:
                        return None
                    if not self.allow_cross_host_redirects and not same_host(original, next_url):
                        return None
                    current = next_url
                    continue
                return _materialize(resp, current, self.max_bytes)
        return None


def _materialize(resp: "requests.Response", url: str, max_bytes: int) -> SafeResponse:
    chunks = []
    total = 0
    truncated = False
    try:
        for chunk in resp.iter_content(chunk_size=8192):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                truncated = True
                break
            chunks.append(chunk)
    except (requests.RequestException, OSError):
        # connection dropped/reset mid-body: hostile or just a flaky target -
        # keep whatever was read instead of letting the whole run crash
        truncated = True
    body = b"".join(chunks)
    try:
        text = body.decode(resp.encoding or "utf-8", errors="replace")
    except (LookupError, TypeError):
        text = body.decode("utf-8", errors="replace")
    return SafeResponse(
        status_code=resp.status_code,
        headers=dict(resp.headers),
        text=text,
        url=url,
        truncated=truncated,
    )
