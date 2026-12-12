"""Ranking: broken-object-level-authorization (IDOR) shaped mutations.

A GraphQL mutation that takes an object identifier as an *argument*
(updatePassword(username, ...), updateProfile(userId, ...)) and trusts it
without an ownership check is the classic GraphQL BOLA/IDOR. The existing
'update by id with a body' heuristic only looked at REST PUT/PATCH path
templates ({id}); these cover the argument-based form so such mutations get
surfaced in 'endpoints worth a first look'. Pure, offline scoring - no request.
"""

from api_surveyor.models import Endpoint, Parameter
from api_surveyor.ranking import score_endpoint

IDOR_REASON = "broken-object-level-auth"


def _p(name, typ="String"):
    return Parameter(name=name, location="body", required=False, type=typ)


def _mut(path, params):
    return Endpoint(method="MUTATION", path=path, source="graphql", parameters=params)


def test_mutation_keyed_by_identifier_is_flagged():
    score, reasons = score_endpoint(_mut("/updateProfile", [_p("userId", "ID"), _p("bio")]))
    assert any(IDOR_REASON in r for r in reasons)
    assert score >= 40  # crosses the "worth a first look" threshold


def test_snake_case_and_camel_identifiers_both_match():
    for ident in ("user_id", "account_id", "objectId", "customerId", "id", "username", "email"):
        _, reasons = score_endpoint(_mut("/doThing", [_p(ident, "ID"), _p("value")]))
        assert any(IDOR_REASON in r for r in reasons), ident


def test_non_identifier_args_do_not_trigger_idor():
    # 'valid', 'void', 'count' end in or look like ids but are not object keys
    for benign in ("valid", "void", "count", "limit", "message"):
        _, reasons = score_endpoint(_mut("/ping", [_p(benign, "Boolean"), _p("other")]))
        assert not any(IDOR_REASON in r for r in reasons), benign


def test_single_arg_mutation_not_flagged_as_idor():
    # a lone identifier arg isn't enough signal (needs other writable fields)
    _, reasons = score_endpoint(_mut("/node", [_p("id", "ID")]))
    assert not any(IDOR_REASON in r for r in reasons)


def test_rest_path_template_idor_still_works():
    ep = Endpoint(
        method="PUT", path="/users/{id}", source="openapi",
        parameters=[Parameter(name="role", location="body", required=False, type="string")],
    )
    _, reasons = score_endpoint(ep)
    assert any("IDOR candidate" in r for r in reasons)
