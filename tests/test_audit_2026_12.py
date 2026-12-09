"""Direct tests for the fixes of the 0.5.0 review (2026-12): the parts a vector
cannot express (a callback that raises, a pin store, the interpreter's own
timestamp parser), and the ones the main corpus pins with ``since: "0.5.0"``."""

from __future__ import annotations

import base64
import copy
from typing import Any

import pytest
from sm_arp import build_action, dat_digest

from sm_dat import (
    INDETERMINATE,
    SATISFIED,
    VIOLATED,
    AcceptanceRefused,
    Identity,
    RenewalRefused,
    accept_grant,
    build_grant,
    build_initial_bind,
    check_grant_signatures,
    parse_rfc3339,
    renew_grant,
    renewal_terms,
    sign_grant,
    verify_authority_chain,
    verify_authority_chain_accepted,
    verify_grant,
    withdraw_from_grant,
)

P = Identity.from_seed(b"\x01" * 32)   # principal
A = Identity.from_seed(b"\x02" * 32)   # agent
A2 = Identity.from_seed(b"\x03" * 32)  # sub-agent
WHEN = "2026-04-10T19:00:00Z"
NB, NA = "2026-04-01T00:00:00Z", "2026-06-30T23:59:59Z"
BUY = build_action(category="purchase", human_summary="x", amount_cents=2500, currency="USD")
REVOCABLE = {"type": "status_list", "uri": "https://example.com/status/1"}


def root(**over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(grantee_did=A.did, action_categories=["purchase"], not_before=NB,
                              not_after=NA, human_summary="root",
                              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000})
    kw.update(over)
    return sign_grant(P, build_grant(**kw))


def child(parent: dict[str, Any], **over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(grantee_did=A2.did, action_categories=["purchase"], not_before=NB,
                              not_after=NA, human_summary="child", parent_grant_id=parent["grant_id"],
                              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000})
    kw.update(over)
    return sign_grant(A, build_grant(**kw))


def receipt(leaf: dict[str, Any], issuer: Identity) -> dict[str, Any]:
    return {"issuer_did": issuer.did, "issued_at": WHEN, "authority_chain": [leaf["grant_id"]],
            "action": BUY}


def by_id(*gs: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {g["grant_id"]: g for g in gs}


# ── one signature, one spelling, one digest ───────────────────────────


def _respellings(sig: str) -> list[str]:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert sig.endswith("==")
    base = alphabet.index(sig[-3])
    return [sig[:-3] + alphabet[base | bits] + "==" for bits in range(1, 16)]


def test_a_grant_has_one_signature_text_and_so_one_digest() -> None:
    """A 64-byte signature has 16 base64 spellings that decode to the same bytes.
    The digest covers the signature text, so each one accepted would be another
    digest for the same grant: an acceptance, a renewal or a receipt's commitment
    could be made to miss it by anyone, with no key."""
    g = root()
    spellings = _respellings(g["signature"])
    assert len(set(spellings)) == 15
    digests = {dat_digest(g)}
    for other in spellings:
        respelled = {**g, "signature": other}
        assert base64.b64decode(other) == base64.b64decode(g["signature"])
        digests.add(dat_digest(respelled))
        assert check_grant_signatures(respelled).reason == "bad_signature"
        verdict = verify_grant(respelled, BUY, WHEN, agent_did=A.did)
        assert (verdict.status, verdict.reason) == (VIOLATED, "bad_signature")
    assert len(digests) == 16


def test_a_respelled_ancestor_does_not_verify_either() -> None:
    parent = root()
    kid = child(parent)
    respelled = {**parent, "signature": _respellings(parent["signature"])[0]}
    assert verify_authority_chain(receipt(kid, A2), by_id(parent, kid)).ok
    verdict = verify_authority_chain(receipt(kid, A2), {parent["grant_id"]: respelled, kid["grant_id"]: kid})
    assert (verdict.status, verdict.reason) == (VIOLATED, "bad_signature")


def test_nobody_signs_for_a_respelled_grant() -> None:
    g = root(renewal=renewal_terms(86400))
    respelled = {**g, "signature": _respellings(g["signature"])[3]}
    with pytest.raises(AcceptanceRefused):
        accept_grant(A, respelled)
    with pytest.raises(AcceptanceRefused):
        withdraw_from_grant(A, respelled, reason="ended")
    with pytest.raises(RenewalRefused):
        renew_grant(P, respelled, renewed_at=WHEN)


# ── a grant has no member outside its signature ───────────────────────


def test_a_grant_with_witness_signatures_is_malformed() -> None:
    """The canonical form leaves ``evidence.witness_signatures`` out of the signed
    bytes and of the digest. On a grant that would be free space under a valid
    signature."""
    g = root()
    for unsigned in ([], [{"anything": "at all"}], "text", None, {"deep": [[[]]]}):
        carrier = {**copy.deepcopy(g), "evidence": {"witness_signatures": unsigned}}
        assert dat_digest(carrier) == dat_digest(g)          # which is the problem
        checked = check_grant_signatures(carrier)
        assert (checked.status, checked.reason) == (VIOLATED, "malformed")
        assert verify_grant(carrier, BUY, WHEN, agent_did=A.did).reason == "malformed"
    kid = child(g)
    carrier = {**g, "evidence": {"witness_signatures": []}}
    verdict = verify_authority_chain(receipt(kid, A2), {g["grant_id"]: carrier, kid["grant_id"]: kid})
    assert (verdict.status, verdict.reason) == (VIOLATED, "malformed")


def test_other_evidence_on_a_grant_is_signed_like_any_member() -> None:
    body = {k: v for k, v in root().items() if k != "signature"}
    signed = sign_grant(P, {**body, "evidence": {"note": "signed"}})
    assert check_grant_signatures(signed).ok
    edited = {**signed, "evidence": {"note": "edited"}}
    assert check_grant_signatures(edited).reason == "bad_signature"


# ── a revocation checker that fails has not answered ──────────────────


class Unreachable(ConnectionError):
    pass


def _down(_grant_id: str, _issued_at: str) -> bool:
    raise Unreachable("status service unreachable")


def test_a_failing_checker_is_unknown_not_a_refusal_and_not_an_exception() -> None:
    g = root(revocation=REVOCABLE)
    verdict = verify_grant(g, BUY, WHEN, agent_did=A.did, revocation_checker=_down)
    assert (verdict.status, verdict.reason) == (INDETERMINATE, "revocation_unknown")
    assert "Unreachable" in verdict.detail and "unreachable" in verdict.detail
    chain = verify_authority_chain(receipt(g, A), by_id(g), revocation_checker=_down)
    assert (chain.status, chain.reason) == (INDETERMINATE, "revocation_unknown")


def test_a_failing_checker_on_an_ancestor_is_unknown_too() -> None:
    parent = root(revocation=REVOCABLE)
    kid = child(parent)
    verdict = verify_authority_chain(receipt(kid, A2), by_id(parent, kid), revocation_checker=_down)
    assert (verdict.status, verdict.reason) == (INDETERMINATE, "revocation_unknown")
    assert verdict.detail.startswith("ancestor: checker failed")


def test_a_checker_is_not_asked_about_a_grant_without_a_source() -> None:
    assert verify_grant(root(), BUY, WHEN, agent_did=A.did, revocation_checker=_down).ok


# ── an initial-bind grant lends nothing ───────────────────────────────


def test_nothing_is_delegated_from_an_initial_bind_grant() -> None:
    """§3.0: it authorizes nothing. Signed with a real scope it still does not,
    as a leaf or as the grant a child points to."""
    plain_bind = sign_grant(P, build_initial_bind(grantee_did=A.did, not_before=NB, not_after=NA))
    scoped = {k: v for k, v in root().items() if k != "signature"}
    scoped_bind = sign_grant(P, {**scoped, "initial_bind": True})
    for bind in (plain_bind, scoped_bind):
        assert check_grant_signatures(bind).ok
        alone = verify_grant(bind, BUY, WHEN, agent_did=A.did)
        assert (alone.status, alone.reason) == (VIOLATED, "initial_bind_authorizes_nothing")
        kid = child(bind)
        verdict = verify_authority_chain(receipt(kid, A2), by_id(bind, kid))
        assert verdict.status == VIOLATED
    kid = child(scoped_bind)
    verdict = verify_authority_chain(receipt(kid, A2), by_id(scoped_bind, kid))
    assert (verdict.status, verdict.reason) == (VIOLATED, "initial_bind_authorizes_nothing")


def test_an_initial_bind_entry_next_to_a_real_grant_is_still_neutral() -> None:
    bind = sign_grant(P, build_initial_bind(grantee_did=A.did, not_before=NB, not_after=NA))
    g = root()
    r = {**receipt(g, A), "authority_chain": [bind["grant_id"], g["grant_id"]]}
    assert verify_authority_chain(r, by_id(bind, g)).ok


# ── timestamps do not depend on the interpreter ───────────────────────


@pytest.mark.parametrize("text", [
    "2026-04-10T24:00:00Z", "2026-04-10T19:60:00Z", "2026-04-10T19:00:60Z", "2026-04-10T23:59:60Z",
    "2026-04-10T19:00:00+24:00", "2026-04-10T19:00:00-00:60", "2026-04-10T99:00:00Z",
    "2026-04-10t19:00:00z", "2026-04-10T19:00:00Z\n", "2026-04-10T19:00:00", "2026-04-10 19:00:00Z",
])
def test_out_of_range_fields_are_refused_by_the_pattern_itself(text: str) -> None:
    assert parse_rfc3339(text) is None


@pytest.mark.parametrize("text", [
    "2026-04-10T00:00:00Z", "2026-04-10T23:59:59Z", "2026-04-10T19:00:00.5Z",
    "2026-04-10T19:00:00.123456789Z", "2026-04-10T19:00:00+23:59", "2026-04-10T19:00:00-00:00",
])
def test_every_in_range_timestamp_still_parses(text: str) -> None:
    assert parse_rfc3339(text) is not None


def test_instants_are_held_to_the_microsecond() -> None:
    assert parse_rfc3339("2026-04-10T19:00:00.0000009Z") == parse_rfc3339("2026-04-10T19:00:00Z")
    assert parse_rfc3339("2026-04-10T19:00:00.000001Z") > parse_rfc3339("2026-04-10T19:00:00Z")  # type: ignore[operator]


# ── signing-side: nothing is left behind by a refusal ─────────────────


def test_statuses_are_the_three() -> None:
    assert (SATISFIED, VIOLATED, INDETERMINATE) == ("SATISFIED", "VIOLATED", "INDETERMINATE")


def test_the_accepted_chain_agrees_with_the_plain_chain_on_every_signature_option() -> None:
    parent = root()
    kid = child(parent)
    held = [accept_grant(A, parent, accepted_at=NB), accept_grant(A2, kid, accepted_at=NB)]
    for options in ({}, {"pq_policy": "classical"}, {"pq_policy": "auto"}):
        plain = verify_authority_chain(receipt(kid, A2), by_id(parent, kid), **options)
        accepted = verify_authority_chain_accepted(receipt(kid, A2), by_id(parent, kid), held, **options)
        assert plain.ok and accepted == plain


def test_post_quantum_argument_errors_raise_before_anything_is_verified() -> None:
    """The same programming errors the plain verifier raises for, whatever the
    chain would have said."""
    parent = root()
    over_cap = {**receipt(parent, A), "action": build_action(
        category="purchase", human_summary="x", amount_cents=999999, currency="USD")}
    for r in (receipt(parent, A), over_cap):
        with pytest.raises(ValueError, match="pq_binding_store"):
            verify_authority_chain_accepted(r, by_id(parent), [], pq_pin_new=True)
        with pytest.raises(TypeError, match="bool"):
            verify_authority_chain_accepted(r, by_id(parent), [], pq_pin_new="yes")
        with pytest.raises(ValueError):
            verify_authority_chain_accepted(r, by_id(parent), [], pq_policy="strict")
    for sign in (lambda: accept_grant(A, parent, pq_pin_new=True),
                 lambda: withdraw_from_grant(A, parent, reason="ended", pq_pin_new=True),
                 lambda: renew_grant(P, root(renewal=renewal_terms(60)), renewed_at=NB, pq_pin_new=True)):
        with pytest.raises(ValueError, match="pq_binding_store"):
            sign()
