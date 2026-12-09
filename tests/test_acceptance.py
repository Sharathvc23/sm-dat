"""Grantee acceptance (SPEC §6.3).

VECTORS     the corpus in vectors/dat/0.1-acceptance/ reaches its pinned verdicts
ACCEPT      accept_grant checks the grant and who it is made out to before signing
BINDING     an acceptance belongs to one exact grant and one grantee
CHAIN       a chain verdict is unchanged unless it is SATISFIED; then every grant
            it rests on needs an acceptance made before the action
HOSTILE     junk is a verdict, never an error
UNTOUCHED   a grant, its digest and its verdict are the same with or without one
"""

from __future__ import annotations

import base64
import copy
import json
import pathlib

import pytest
from sm_arp import Identity, build_action, canonical_bytes, dat_digest

from sm_dat import (
    ACCEPTANCE_VERSION,
    INDETERMINATE,
    SATISFIED,
    VIOLATED,
    AcceptanceRefused,
    accept_grant,
    build_grant,
    grant_digest,
    sign_grant,
    verify_acceptance,
    verify_authority_chain,
    verify_authority_chain_accepted,
)

VEC = pathlib.Path(__file__).parent.parent / "vectors" / "dat" / "0.1-acceptance"
FILES = sorted(VEC.glob("*.json"))

P = Identity.from_seed(b"\x11" * 32)
A = Identity.from_seed(b"\x12" * 32)
B = Identity.from_seed(b"\x13" * 32)
X = Identity.from_seed(b"\x14" * 32)
WINDOW = dict(not_before="2026-04-01T00:00:00Z", not_after="2026-06-30T23:59:59Z")
ACCEPTED = "2026-04-01T00:05:00Z"
ACTED = "2026-04-10T19:00:00Z"


def _grant(grantor=P, grantee=A, **over):
    kw = dict(grantee_did=grantee.did, action_categories=["purchase"],
              human_summary="Buy tickets, <=$50 each.",
              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000}, **WINDOW)
    kw.update(over)
    return sign_grant(grantor, build_grant(**kw))


def _receipt(leaf, issuer, cents=2500):
    return {"issuer_did": issuer.did, "issued_at": ACTED, "authority_chain": [leaf["grant_id"]],
            "action": build_action(category="purchase", human_summary="2 tickets",
                                   amount_cents=cents, currency="USD")}


def _resign(signer, acceptance):
    body = {k: v for k, v in acceptance.items() if k != "signature"}
    body["signature"] = base64.b64encode(
        signer.sign(canonical_bytes(body, include_signature=False))).decode("ascii")
    return body


# ── VECTORS ───────────────────────────────────────────────────────────


def test_corpus_is_present_and_covers_every_reason():
    assert len(FILES) == 24
    reasons = {tuple(json.loads(p.read_text())["expect"]) for p in FILES}
    assert {("SATISFIED", "ok"), ("VIOLATED", "acceptance_malformed"),
            ("VIOLATED", "acceptance_grant_mismatch"), ("VIOLATED", "acceptance_bad_signature"),
            ("VIOLATED", "acceptance_not_yet"), ("INDETERMINATE", "acceptance_unknown")} <= reasons


@pytest.mark.parametrize("path", FILES, ids=[p.stem for p in FILES])
def test_vector(path):
    v = json.loads(path.read_text())
    if v["kind"] == "acceptance":
        verdict = verify_acceptance(v["acceptance"], v["grant"], at=v["at"])
    elif v["kind"] == "accepted_chain":
        grants = {g["grant_id"]: g for g in v["grants"]}
        verdict = verify_authority_chain_accepted(v["receipt"], grants, v["acceptances"])
        # Acceptance only ever narrows: the plain chain verdict is at least as permissive.
        plain = verify_authority_chain(v["receipt"], grants)
        if verdict.status == SATISFIED:
            assert plain.status == SATISFIED
        if plain.status != SATISFIED:
            assert (verdict.status, verdict.reason) == (plain.status, plain.reason)
    else:
        pytest.fail(f"unknown vector kind {v['kind']!r}")
    assert [verdict.status, verdict.reason] == v["expect"], f"{path.stem}: {verdict.detail}"


def test_every_grant_in_the_corpus_is_an_ordinary_grant():
    """The corpus adds nothing to a grant: no member, no extension."""
    for path in FILES:
        v = json.loads(path.read_text())
        for g in v.get("grants", [v.get("grant")]):
            assert "acceptance" not in json.dumps(g)


# ── ACCEPT ────────────────────────────────────────────────────────────


def test_accept_grant_signs_the_six_members_over_the_grant_digest():
    g = _grant()
    acc = accept_grant(A, g, accepted_at=ACCEPTED)
    assert acc == _resign(A, {
        "version": ACCEPTANCE_VERSION, "grant_id": g["grant_id"], "grant_digest": dat_digest(g),
        "grantee_did": A.did, "accepted_at": ACCEPTED, "signature": ""})
    assert grant_digest(g) == dat_digest(g)
    assert verify_acceptance(acc, g).ok
    # Deterministic: the same acceptance twice is the same bytes.
    assert accept_grant(A, g, accepted_at=ACCEPTED) == acc


def test_accept_grant_defaults_accepted_at_to_now():
    acc = accept_grant(A, _grant())
    assert verify_acceptance(acc, _grant()).ok


def test_accept_grant_refuses_a_grant_made_out_to_someone_else():
    with pytest.raises(AcceptanceRefused) as refused:
        accept_grant(X, _grant())
    assert (refused.value.verdict.status, refused.value.verdict.reason) == (VIOLATED, "grantee_mismatch")


def test_accept_grant_refuses_a_grant_that_does_not_verify():
    forged = _grant()
    forged["human_summary"] = "Buy anything."
    with pytest.raises(AcceptanceRefused) as refused:
        accept_grant(A, forged)
    assert refused.value.verdict.reason == "bad_signature"
    for junk in (None, "grant", [], {}):
        with pytest.raises(AcceptanceRefused) as refused:
            accept_grant(A, junk)
        assert refused.value.verdict.reason == "malformed"


def test_accept_grant_rejects_a_timestamp_without_an_offset():
    with pytest.raises(ValueError, match="accepted_at"):
        accept_grant(A, _grant(), accepted_at="2026-04-01T00:05:00")


# ── BINDING ───────────────────────────────────────────────────────────


def test_an_acceptance_does_not_carry_over_to_a_regranted_id():
    """The grantor signs different terms under the grant_id the grantee accepted.
    The acceptance commits to the digest, which covers the grantor's signature."""
    g = _grant()
    acc = accept_grant(A, g, accepted_at=ACCEPTED)
    wider = sign_grant(P, {**{k: v for k, v in g.items() if k != "signature"},
                           "human_summary": "Buy anything, any amount."})
    assert wider["grant_id"] == g["grant_id"]
    verdict = verify_acceptance(acc, wider)
    assert (verdict.status, verdict.reason) == (VIOLATED, "acceptance_grant_mismatch")


def test_only_the_grantee_named_in_the_grant_accepts_it():
    g = _grant()
    acc = accept_grant(A, g, accepted_at=ACCEPTED)
    assert verify_acceptance(_resign(X, acc), g).reason == "acceptance_bad_signature"
    assert verify_acceptance(_resign(X, {**acc, "grantee_did": X.did}), g).reason == \
        "acceptance_grant_mismatch"
    # The grantor cannot accept on the grantee's behalf either.
    assert verify_acceptance(_resign(P, acc), g).reason == "acceptance_bad_signature"


def test_an_acceptance_signature_has_one_spelling():
    g = _grant()
    acc = accept_grant(A, g, accepted_at=ACCEPTED)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sig = acc["signature"]
    respelled = sig[:-3] + alphabet[alphabet.index(sig[-3]) | 1] + "=="
    assert respelled != sig and base64.b64decode(respelled) == base64.b64decode(sig)
    assert verify_acceptance({**acc, "signature": respelled}, g).reason == "acceptance_bad_signature"


def test_the_instant_is_compared_as_an_instant():
    g = _grant()
    at_the_action = accept_grant(A, g, accepted_at="2026-04-10T21:00:00+02:00")
    assert verify_acceptance(at_the_action, g, at=ACTED).ok
    one_second_late = accept_grant(A, g, accepted_at="2026-04-10T19:00:01Z")
    assert verify_acceptance(one_second_late, g, at=ACTED).reason == "acceptance_not_yet"
    assert verify_acceptance(one_second_late, g).ok
    bad_at = verify_acceptance(at_the_action, g, at="2026-04-10 19:00")
    assert (bad_at.status, bad_at.reason) == (VIOLATED, "malformed")


# ── CHAIN ─────────────────────────────────────────────────────────────


def _delegation():
    parent = _grant()
    child = _grant(A, B, parent_grant_id=parent["grant_id"],
                   stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000})
    grants = {parent["grant_id"]: parent, child["grant_id"]: child}
    acceptances = {parent["grant_id"]: accept_grant(A, parent, accepted_at=ACCEPTED),
                   child["grant_id"]: accept_grant(B, child, accepted_at=ACCEPTED)}
    return parent, child, grants, acceptances


def test_a_chain_needs_every_grant_accepted():
    parent, child, grants, acceptances = _delegation()
    receipt = _receipt(child, B)
    assert verify_authority_chain(receipt, grants).ok
    assert verify_authority_chain_accepted(receipt, grants, acceptances).ok

    for missing in (parent, child):
        held = {k: v for k, v in acceptances.items() if k != missing["grant_id"]}
        verdict = verify_authority_chain_accepted(receipt, grants, held)
        assert (verdict.status, verdict.reason, verdict.grant_id) == \
            (INDETERMINATE, "acceptance_unknown", missing["grant_id"])


def test_an_acceptance_filed_under_the_wrong_grant_does_not_count():
    parent, child, grants, acceptances = _delegation()
    swapped = {parent["grant_id"]: acceptances[child["grant_id"]],
               child["grant_id"]: acceptances[parent["grant_id"]]}
    verdict = verify_authority_chain_accepted(_receipt(child, B), grants, swapped)
    assert (verdict.status, verdict.reason) == (VIOLATED, "acceptance_grant_mismatch")


def test_the_chain_verdict_is_returned_unchanged_when_it_is_not_satisfied():
    _parent, child, grants, acceptances = _delegation()
    over_cap = _receipt(child, B, cents=4000)
    plain = verify_authority_chain(over_cap, grants)
    assert plain.status == VIOLATED
    for held in (acceptances, {}, {"junk": 7}):
        assert verify_authority_chain_accepted(over_cap, grants, held) == plain


def test_the_satisfied_verdict_keeps_the_chains_signature_report():
    _parent, child, grants, acceptances = _delegation()
    receipt = _receipt(child, B)
    accepted = verify_authority_chain_accepted(receipt, grants, acceptances, pq_policy="classical")
    plain = verify_authority_chain(receipt, grants, pq_policy="classical")
    assert accepted == plain and accepted.pq_reason == plain.pq_reason == "policy-classical"
    assert len(accepted.pq_grants) == len(plain.pq_grants) == 2


def test_chain_options_are_passed_through():
    _parent, child, grants, acceptances = _delegation()
    verdict = verify_authority_chain_accepted(
        _receipt(child, B), grants, acceptances, trusted_grantors={X.did})
    assert (verdict.status, verdict.reason) == (VIOLATED, "untrusted_grantor")


def test_acceptances_must_be_a_mapping():
    _parent, child, grants, acceptances = _delegation()
    with pytest.raises(TypeError, match="mapping"):
        verify_authority_chain_accepted(_receipt(child, B), grants, list(acceptances.values()))


# ── HOSTILE ───────────────────────────────────────────────────────────


def test_junk_acceptances_are_a_verdict_not_an_error():
    g = _grant()
    acc = accept_grant(A, g, accepted_at=ACCEPTED)
    for junk in (None, "accepted", 7, [], {}, {"version": ACCEPTANCE_VERSION},
                 {**acc, "signature": 7}, {**acc, "grant_id": ["x"]}, {**acc, "accepted_at": None},
                 {**acc, "grant_digest": acc["grant_digest"].upper()},
                 {**acc, "grant_digest": acc["grant_digest"][7:]},
                 {**acc, "grantee_did": {"did": A.did}}):
        verdict = verify_acceptance(junk, g, at=ACTED)
        assert (verdict.status, verdict.reason) == (VIOLATED, "acceptance_malformed"), junk
    for bad_sig in ("", "AA==", "not base64!", "A" * 5000):
        assert verify_acceptance({**acc, "signature": bad_sig}, g).reason == "acceptance_bad_signature"
    oversized_did = _resign(A, {**acc, "grantee_did": "did:key:z" + "1" * 5000})
    assert verify_acceptance(oversized_did, g).status == VIOLATED


def test_junk_grants_are_a_verdict_not_an_error():
    acc = accept_grant(A, _grant(), accepted_at=ACCEPTED)
    for junk in (None, "grant", [], {}, {"grant_id": "x"}):
        verdict = verify_acceptance(acc, junk)
        assert (verdict.status, verdict.reason) == (VIOLATED, "malformed")


# ── UNTOUCHED ─────────────────────────────────────────────────────────


def test_accepting_changes_nothing_about_the_grant():
    g = _grant()
    before = copy.deepcopy(g)
    digest = dat_digest(g)
    accept_grant(A, g, accepted_at=ACCEPTED)
    assert g == before and dat_digest(g) == digest
