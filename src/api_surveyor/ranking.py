"""
Triage ranking: which endpoints deserve a human's first look.

Pure, offline heuristics over what the spec / introspection / sweep already
said: path words, parameter names, HTTP verb and declared auth. It never
sends a request and makes no claim of vulnerability - a high score means
"look here first", with the reasons spelled out.
"""

from __future__ import annotations

import re

from .models import Endpoint

# (reason, weight, words). Paths are split into lowercase words (camelCase,
# snake_case and '/' all separate), so "systemDebug", "/_debug" and
# "/admin/file" all match; a trailing plural 's' is ignored.
_PATH_RULES = (
    ("admin/internal surface", 30, frozenset("admin administrator internal manage management superuser root backoffice".split())),
    ("debug/diagnostic surface", 30, frozenset("debug diagnostic diagnostics trace console phpinfo actuator heapdump env jolokia metric mapping".split())),
    ("command/code execution style name", 35, frozenset("exec execute cmd command shell eval run ping script terminal".split())),
    ("system-level operation", 15, frozenset(["system"])),
    ("file read/write/transfer", 30, frozenset("file upload download import export backup read write ftp attachment document log".split())),
    ("credential/token handling", 25, frozenset("login logout auth oauth token register signup password passwd reset apikey secret session invite jwt sso".split())),
    ("user/account object", 12, frozenset("user account profile me customer member setting config configuration".split())),
    ("destructive operation", 20, frozenset("delete deleteall purge drop wipe truncate createdb".split())),
    ("vpn/network config generation", 20, frozenset("vpn proxy tunnel webhook callback".split())),
)
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_SPLIT = re.compile(r"[^a-z0-9]+")


def _words(text: str) -> set[str]:
    out: set[str] = set()
    for w in _SPLIT.split(_CAMEL.sub(r"\1 \2", text).lower()):
        if w:
            out.add(w)
            if w.endswith("s") and len(w) > 3:
                out.add(w[:-1])
    return out


# parameter names that commonly reach interpreters, filesystems or URL fetchers
_PARAM_RULES = (
    ("param takes a URL/host (SSRF-shaped)", 20, re.compile(r"^(?:url|uri|host|hostname|domain|callback|webhook|redirect|next|dest|target|link|endpoint|src|image_?url)$|\.(?:url|host)$")),
    ("param takes a path/file name", 20, re.compile(r"^(?:path|file|filename|filepath|dir|folder|name_of_file|template|include|page|doc)$|\.(?:path|file|filename)$")),
    ("param looks like a command/query/markup", 25, re.compile(r"^(?:cmd|command|exec|query|sql|code|script|expression|expr|html|xml|payload|template|filter|search)$")),
    ("privilege-style field", 25, re.compile(r"(?:^|[._])(?:is_?admin|isadmin|admin|role|roles|is_?superuser|superuser|privilege|permissions?|scope|group|verified|active)$")),
    ("credential field", 12, re.compile(r"^(?:username|password|passwd|token|secret|apikey|api_key|otp)$|\.(?:password|token|secret)$")),
)
_MUTATING = {"POST", "PUT", "PATCH", "DELETE", "MUTATION"}
_ID_PARAM = re.compile(r"\{[^}]*(?:id|user|name|uuid|guid)[^}]*\}", re.IGNORECASE)
# an *argument* (not a path template) that names the object being acted on - the
# tell for a broken-object-level-authorization / IDOR-shaped mutation such as a
# GraphQL updatePassword(username, ...) or deleteUser(id).
_ID_ARG = re.compile(r"^(?:id|uid|guid|uuid|pk|user|userid|username|account|accountid|customer|customerid|member|memberid|owner|ownerid|object|objectid|email|slug|[a-z0-9]+_id)$")


def score_endpoint(ep: Endpoint) -> tuple[int, list[str]]:
    reasons: list[str] = []
    score = 0
    words = _words(ep.path)
    for reason, weight, vocab in _PATH_RULES:
        if words & vocab:
            score += weight
            reasons.append(reason)
    for p in ep.parameters:
        name = p.name.lower()
        for reason, weight, rx in _PARAM_RULES:
            if rx.search(name):
                score += weight
                if reason not in reasons:
                    reasons.append(reason)
                break
    if ep.method.upper() in ("PUT", "PATCH") and _ID_PARAM.search(ep.path) and any(p.location == "body" for p in ep.parameters):
        score += 20
        reasons.append("update by id with a body (mass-assignment / IDOR candidate)")
    elif ep.method.upper() in _MUTATING and len(ep.parameters) >= 2 and any(_ID_ARG.match(p.name.lower()) for p in ep.parameters):
        # a state-changing op that takes an object identifier *and* other fields:
        # if the server trusts that identifier without checking the caller owns
        # the object, it is broken object-level authorization. Common in GraphQL
        # mutations, where the identifier is an argument, not a path segment.
        score += 20
        reasons.append("state-changing op keyed by an object identifier (broken-object-level-auth / IDOR candidate - verify the caller may act on that object)")
    if ep.method.upper() in _MUTATING and not ep.auth and ep.source in ("openapi", "graphql"):
        score += 10
        reasons.append("state-changing with no declared auth")
    elif ep.method.upper() == "GET" and not ep.auth and ep.source == "openapi" and score >= 25:
        score += 5
        reasons.append("sensitive-looking and no declared auth")
    if ep.source in ("actuator",) :
        score += 10
        reasons.append("framework management endpoint exposed")
    if "from-suggestion" in ep.tags:
        score += 3
    if "post-only" in ep.tags or "allow-header" in ep.tags:
        score += 3
    return min(score, 100), reasons


def rank(endpoints: list[Endpoint]) -> list[Endpoint]:
    """Annotate each endpoint with interest/interest_reasons and return them
    most-interesting first (ties keep path/method order)."""
    for ep in endpoints:
        ep.interest, ep.interest_reasons = score_endpoint(ep)
    return sorted(endpoints, key=lambda e: (-e.interest, e.path, e.method))
