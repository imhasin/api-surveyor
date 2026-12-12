"""
Basic tech/server/header fingerprint of the API host.

If the ProjectDiscovery `httpx` CLI is on PATH it's used (richer tech
detection); otherwise we fall back to a plain header/title read through the
same throttled client used everywhere else. Both paths are entirely
optional and either one failing just means a thinner fingerprint, never a
crash.

httpx is invoked with an argv list (never a shell string) and only ever
receives the already-validated target URL and fixed flags - nothing
attacker- or user-controlled is interpolated into a shell command. Any
custom auth header the user configured for the scan is deliberately *not*
passed to the httpx subprocess (that would put it in `ps`/argv for other
local users to see); it's only ever sent over the wire by the in-process
fallback fetch below.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Optional

from .httpclient import ThrottledClient, validate_url
from .models import FingerprintResult

HTTPX_TIMEOUT_SECONDS = 10

_SERVER_TECH_HINTS = {
    "cloudflare": "Cloudflare",
    "nginx": "nginx",
    "apache": "Apache",
    "kestrel": "Kestrel/.NET",
    "envoy": "Envoy",
    "cowboy": "Cowboy (Erlang)",
    "gunicorn": "Gunicorn (Python)",
    "uvicorn": "Uvicorn (Python/ASGI)",
    "express": "Express (Node.js)",
    "istio": "Istio",
    "kong": "Kong Gateway",
    "openresty": "OpenResty",
    "iis": "Microsoft IIS",
    "akamaighost": "Akamai",
    "caddy": "Caddy",
}

_POWERED_BY_TECH_HINTS = {
    "express": "Express (Node.js)",
    "php": "PHP",
    "asp.net": "ASP.NET",
    "next.js": "Next.js",
}


def _tech_from_headers(headers: dict) -> list[str]:
    techs: set[str] = set()
    server = (headers.get("Server") or "").lower()
    for hint, label in _SERVER_TECH_HINTS.items():
        if hint in server:
            techs.add(label)
    powered_by = (headers.get("X-Powered-By") or "").lower()
    for hint, label in _POWERED_BY_TECH_HINTS.items():
        if hint in powered_by:
            techs.add(label)
    if "X-AspNet-Version" in headers or "X-AspNetMvc-Version" in headers:
        techs.add("ASP.NET")
    if headers.get("CF-Ray") or headers.get("cf-ray"):
        techs.add("Cloudflare")
    if any(k.lower().startswith("x-amzn-") for k in headers):
        techs.add("AWS")
    if headers.get("X-Rate-Limit-Limit") or headers.get("X-RateLimit-Limit"):
        techs.add("API gateway / rate limiting")
    return sorted(techs)


def _extract_title(html: str) -> Optional[str]:
    """Bounded, backtracking-free title extraction: plain substring search
    and slicing, deliberately not a regex, over a response body that's
    already size-capped by the http client."""
    lower = html.lower()
    start = lower.find("<title")
    if start == -1:
        return None
    gt = lower.find(">", start)
    if gt == -1:
        return None
    end = lower.find("</title", gt)
    if end == -1:
        end = min(len(html), gt + 1 + 300)
    title = html[gt + 1 : end].strip()
    return title[:300] if title else None


def header_fingerprint(client: ThrottledClient, url: str) -> Optional[FingerprintResult]:
    resp = client.get(url)
    if resp is None:
        return None
    return FingerprintResult(
        via="headers",
        server=resp.headers.get("Server"),
        powered_by=resp.headers.get("X-Powered-By"),
        technologies=_tech_from_headers(resp.headers),
        headers={k: v for k, v in resp.headers.items() if k.lower() not in ("set-cookie",)},
        title=_extract_title(resp.text) if resp.text else None,
        status=resp.status_code,
    )


def httpx_fingerprint(url: str, timeout: int = HTTPX_TIMEOUT_SECONDS) -> Optional[FingerprintResult]:
    binary = shutil.which("httpx")
    if not binary:
        return None
    try:
        safe_url = validate_url(url)
    except ValueError:
        return None

    argv = [
        binary,
        "-u", safe_url,
        "-silent",
        "-json",
        "-title",
        "-tech-detect",
        "-status-code",
        "-server",
        "-timeout", str(int(timeout)),
        "-no-color",
    ]
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout + 5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
        return None

    first_line = (proc.stdout or "").strip().splitlines()[:1]
    if not first_line:
        return None
    try:
        data = json.loads(first_line[0])
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None

    tech = data.get("tech")
    technologies = sorted({str(t) for t in tech}) if isinstance(tech, list) else []
    return FingerprintResult(
        via="httpx",
        server=str(data.get("webserver")) if data.get("webserver") else None,
        powered_by=None,
        technologies=technologies,
        headers={},
        title=str(data.get("title"))[:300] if data.get("title") else None,
        status=data.get("status_code") if isinstance(data.get("status_code"), int) else None,
    )


def fingerprint_host(client: ThrottledClient, url: str, use_httpx: bool = True) -> Optional[FingerprintResult]:
    if use_httpx:
        result = httpx_fingerprint(url)
        if result is not None:
            return result
    return header_fingerprint(client, url)
