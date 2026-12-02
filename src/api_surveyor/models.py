"""
Shared data schema for api-surveyor: the normalized endpoint inventory, the
finding/observation records, and the top-level survey result that --json and
--report both render from.

Severity mirrors the other OSCP-notes tools (bh-pathfinder, sharesift):
critical > high > medium > low > info.

``noise`` is this tool's OpSec label: how intrusive the *probe* that produced
a record was, independent of severity. A finding can be high severity
(exposed debug endpoint) but passive noise (seen in a spec you already had).
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
NOISE_LEVELS = ("passive", "low", "medium", "high")

_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_NOISE_RANK = {n: i for i, n in enumerate(NOISE_LEVELS)}


def sev_rank(sev: str) -> int:
    return _SEV_RANK.get(sev, 0)


def noise_rank(noise: str) -> int:
    return _NOISE_RANK.get(noise, 0)


@dataclass
class Parameter:
    name: str
    location: str = "query"  # "path" | "query" | "header" | "cookie" | "body"
    required: bool = False
    type: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Endpoint:
    method: str
    path: str
    source: str  # "openapi" | "graphql" | "wordlist" | "route-index" | "actuator"
    summary: str = ""
    parameters: list[Parameter] = field(default_factory=list)
    auth: list[str] = field(default_factory=list)
    status: Optional[int] = None
    content_type: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    # concrete auth detail behind the scheme names in ``auth``, e.g.
    # {"scheme": "apikey", "type": "apiKey", "in": "header", "name": "X-CRAFT-API-TOKEN"}
    auth_details: list[dict] = field(default_factory=list)
    declared_path: str = ""  # path as written in the spec, when a base path was prefixed
    scope: str = "target"  # "target" or "host-root" (found above the target's own path)
    interest: int = 0  # 0..100 triage score, see ranking.py
    interest_reasons: list[str] = field(default_factory=list)

    def key(self) -> tuple[str, str]:
        return (self.method.upper(), self.path)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["parameters"] = [p.to_dict() if isinstance(p, Parameter) else p for p in self.parameters]
        return d


@dataclass
class Finding:
    id: str
    title: str
    detail: str
    severity: str = "info"
    noise: str = "passive"
    confidence: float = 1.0
    category: str = "general"
    evidence: str = ""
    recommendation: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            self.severity = "info"
        if self.noise not in NOISE_LEVELS:
            self.noise = "passive"
        try:
            self.confidence = max(0.0, min(1.0, float(self.confidence)))
        except (TypeError, ValueError):
            self.confidence = 0.5

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FingerprintResult:
    via: str = "none"  # "httpx" | "headers" | "none"
    server: Optional[str] = None
    powered_by: Optional[str] = None
    technologies: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    title: Optional[str] = None
    status: Optional[int] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SpecSource:
    url: str
    kind: str  # "openapi" | "swagger" | "graphql-introspection" | "graphql-detected" | "graphql-suggestions" | "swagger-ui" | "redoc" | "graphiql" | "route-index" | "actuator"
    status: int
    confidence: float = 1.0
    scope: str = "target"  # "target" or "host-root"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SurveyResult:
    target: str
    started_at: str
    finished_at: str
    throttle: float
    tool_version: str
    spec_sources: list[SpecSource] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    fingerprint: Optional[FingerprintResult] = None
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "throttle_seconds": self.throttle,
            "tool_version": self.tool_version,
            "spec_sources": [s.to_dict() for s in self.spec_sources],
            "endpoints": [e.to_dict() for e in self.endpoints],
            "findings": [f.to_dict() for f in self.findings],
            "fingerprint": self.fingerprint.to_dict() if self.fingerprint else None,
            "meta": self.meta,
        }
