"""Grantee acceptance and withdrawal (SPEC §6.3).

VECTORS     the corpus in vectors/dat/0.1-acceptance/ reaches its pinned verdicts
ACCEPT      accept_grant checks the grant and who it is made out to before signing
BINDING     an acceptance belongs to one exact grant and one grantee
CHAIN       a chain verdict is unchanged unless it is SATISFIED; then every grant
            it rests on needs an acceptance made before the action
WITHDRAW    a grantee ends a grant from its side: from that instant on, for good,
            and nobody else can do it for it
ORDER       a refusal on one grant outranks "unknown" on another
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
    WITHDRAWAL_REASONS,
    WITHDRAWAL_VERSION,
    AcceptanceRefused,
    accept_grant,
    build_grant,
    grant_digest,
    sign_grant,
    verify_acceptance,
    verify_authority_chain,
    verify_authority_chain_accepted,
    verify_withdrawal,
    withdraw_from_grant,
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
    assert len(FILES) == 59
    reasons = {tuple(json.loads(p.read_text())["expect"]) for p in FILES}
    assert {("SATISFIED", "ok"), ("VIOLATED", "acceptance_malformed"),
            ("VIOLATED", "acceptance_grant_mismatch"), ("VIOLATED", "acceptance_bad_signature"),
            ("VIOLATED", "acceptance_not_yet"), ("INDETERMINATE", "acceptance_unknown"),
            ("VIOLATED", "acceptance_instant_malformed"), ("INDETERMINATE", "revocation_unknown"),
            ("VIOLATED", "withdrawal_malformed"), ("VIOLATED", "withdrawal_grant_mismatch"),
            ("VIOLATED", "withdrawal_bad_signature"),
            ("VIOLATED", "acceptance_withdrawn")} <= reasons


@pytest.mark.parametrize("path", FILES, ids=[p.stem for p in FILES])
def test_vector(path):
    v = json.loads(path.read_text())
    if v["kind"] == "acceptance":
        verdict = verify_acceptance(v["acceptance"], v["grant"], at=v["at"])
    elif v["kind"] == "withdrawal":
        verdict = verify_withdrawal(v["withdrawal"], v["grant"])
    elif v["kind"] == "accepted_chain":
        grants = {g["grant_id"]: g for g in v["grants"]}
        verdict = verify_authority_chain_accepted(
            v["receipt"], grants, v["acceptances"], withdrawals=v.get("withdrawals"))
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


def test_accept_grant_refuses_a_grant_to_oneself():
    own = sign_grant(A, build_grant(grantee_did=A.did, action_categories=["purchase"],
                                    human_summary="To myself.", **WINDOW))
    for sign in (lambda: accept_grant(A, own), lambda: withdraw_from_grant(A, own, reason="ended")):
        with pytest.raises(AcceptanceRefused) as refused:
            sign()
        assert refused.value.verdict.reason == "self_grant"


def test_an_empty_timestamp_is_not_now():
    g = _grant()
    for empty in ("", 0, False):
        with pytest.raises(ValueError, match="RFC 3339"):
            accept_grant(A, g, accepted_at=empty)
        with pytest.raises(ValueError, match="RFC 3339"):
            withdraw_from_grant(A, g, reason="ended", withdrawn_at=empty)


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
    assert (bad_at.status, bad_at.reason) == (VIOLATED, "acceptance_instant_malformed")
    for unreadable in ("", "2026-04-10", 0, False, 20260410):
        assert verify_acceptance(at_the_action, g, at=unreadable).reason == "acceptance_instant_malformed"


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


def test_how_acceptances_are_filed_carries_no_meaning():
    """Each acceptance names its grant and that is what is checked: the key it
    is filed under is the verifier's own business."""
    parent, child, grants, acceptances = _delegation()
    receipt = _receipt(child, B)
    acc_parent, acc_child = acceptances[parent["grant_id"]], acceptances[child["grant_id"]]
    for held in ({parent["grant_id"]: acc_child, child["grant_id"]: acc_parent},
                 {"x": acc_parent, "y": acc_child}, [acc_child, acc_parent], (acc_parent, acc_child),
                 {"x": acc_parent, "y": acc_child}.values(),
                 {child["grant_id"]: [acc_child, acc_parent]}):
        assert verify_authority_chain_accepted(receipt, grants, held).ok


def test_one_grantees_acceptance_does_not_stand_in_for_anothers():
    parent, child, grants, acceptances = _delegation()
    acc_parent = acceptances[parent["grant_id"]]
    offered = {parent["grant_id"]: acc_parent, child["grant_id"]: acc_parent}
    verdict = verify_authority_chain_accepted(_receipt(child, B), grants, offered)
    assert (verdict.status, verdict.reason, verdict.grant_id) == \
        (INDETERMINATE, "acceptance_unknown", child["grant_id"])
    assert verdict.detail == "no acceptance is held for this grant"


def test_any_acceptance_made_before_the_action_is_enough():
    """A grantee may accept again later. Which copy the verifier lists first, or
    whether it kept the later one too, does not change the answer."""
    parent, child, grants, acceptances = _delegation()
    receipt = _receipt(child, B)
    first = acceptances[child["grant_id"]]
    again = accept_grant(B, child, accepted_at="2026-04-20T00:00:00Z")
    root = acceptances[parent["grant_id"]]
    for held in ([root, first, again], [again, root, first], {child["grant_id"]: [again, first], "r": root}):
        assert verify_authority_chain_accepted(receipt, grants, held).ok
    only_later = verify_authority_chain_accepted(receipt, grants, [root, again])
    assert (only_later.status, only_later.reason) == (INDETERMINATE, "acceptance_unknown")
    assert "after this instant" in only_later.detail


def test_what_does_not_count_is_passed_over_never_a_refusal():
    """Nobody can turn "unknown" into a refusal, or hide a genuine acceptance, by
    handing the verifier something forged."""
    parent, child, grants, acceptances = _delegation()
    receipt = _receipt(child, B)
    root, leaf = acceptances[parent["grant_id"]], acceptances[child["grant_id"]]
    junk = [None, 7, "x", [], {}, _resign(X, leaf), {**leaf, "accepted_at": "2026-04-01T00:00:00Z"},
            {k: v for k, v in leaf.items() if k != "signature"}]
    for one in junk:
        verdict = verify_authority_chain_accepted(receipt, grants, [root, one])
        assert (verdict.status, verdict.reason) == (INDETERMINATE, "acceptance_unknown"), one
        assert verify_authority_chain_accepted(receipt, grants, [one, root, leaf, one]).ok
    assert verify_authority_chain_accepted(receipt, grants, {child["grant_id"]: None, "r": root}).reason \
        == "acceptance_unknown"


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


def test_acceptances_are_never_text_whatever_the_chain_says():
    _parent, child, grants, _acceptances = _delegation()
    for receipt in (_receipt(child, B), _receipt(child, B, cents=4000)):   # satisfied, and over the cap
        for text in ("acceptances", b"acceptances"):
            with pytest.raises(TypeError, match="not text"):
                verify_authority_chain_accepted(receipt, grants, text)
    for none in (None, [], {}, ()):
        assert verify_authority_chain_accepted(_receipt(child, B), grants, none).reason == "acceptance_unknown"


# ── WITHDRAW ──────────────────────────────────────────────────────────

WITHDRAWN = "2026-04-05T00:00:00Z"


def test_withdraw_from_grant_signs_the_seven_members_over_the_grant_digest():
    g = _grant()
    wd = withdraw_from_grant(A, g, reason="ended", withdrawn_at=WITHDRAWN)
    assert set(wd) == {"version", "grant_id", "grant_digest", "grantee_did", "withdrawn_at",
                       "reason", "signature"}
    assert wd["version"] == WITHDRAWAL_VERSION == "dat-withdrawal/0.1"
    assert wd["grant_digest"] == grant_digest(g) and wd["grantee_did"] == A.did
    assert verify_withdrawal(wd, g) == verify_withdrawal(copy.deepcopy(wd), g)
    assert verify_withdrawal(wd, g).ok


def test_every_reason_signs_and_verifies_and_no_other_does():
    g = _grant()
    assert WITHDRAWAL_REASONS == ("declined", "ended", "key_compromise", "superseded",
                                  "terms_disputed")
    for reason in WITHDRAWAL_REASONS:
        assert verify_withdrawal(withdraw_from_grant(A, g, reason=reason, withdrawn_at=WITHDRAWN), g).ok
    for bad in ("", "Ended", "revoked", None, 7):
        with pytest.raises(ValueError, match="reason must be one of"):
            withdraw_from_grant(A, g, reason=bad, withdrawn_at=WITHDRAWN)


def test_withdraw_from_grant_defaults_withdrawn_at_to_now():
    g = _grant()
    assert verify_withdrawal(withdraw_from_grant(A, g, reason="ended"), g).ok


def test_withdraw_from_grant_refuses_what_accept_grant_refuses():
    g = _grant()
    with pytest.raises(AcceptanceRefused) as other:
        withdraw_from_grant(X, g, reason="declined")
    assert other.value.verdict.reason == "grantee_mismatch"
    with pytest.raises(AcceptanceRefused) as grantor:
        withdraw_from_grant(P, g, reason="ended")
    assert grantor.value.verdict.reason == "grantee_mismatch"
    with pytest.raises(AcceptanceRefused) as forged:
        withdraw_from_grant(A, {**g, "human_summary": "Buy anything."}, reason="ended")
    assert forged.value.verdict.reason == "bad_signature"
    with pytest.raises(ValueError, match="RFC 3339"):
        withdraw_from_grant(A, g, reason="ended", withdrawn_at="2026-04-05")


def test_a_withdrawal_ends_the_grant_from_that_instant_on():
    _parent, child, grants, acceptances = _delegation()
    wd = withdraw_from_grant(B, child, reason="ended", withdrawn_at=WITHDRAWN)

    def at(issued_at):
        receipt = {**_receipt(child, B), "issued_at": issued_at}
        return verify_authority_chain_accepted(receipt, grants, acceptances, withdrawals=[wd])

    before = at("2026-04-04T23:59:59Z")
    assert before.ok
    for issued_at in (WITHDRAWN, "2026-04-05T02:00:00+02:00", "2026-04-05T00:00:01Z", ACTED):
        verdict = at(issued_at)
        assert (verdict.status, verdict.reason, verdict.grant_id) == \
            (VIOLATED, "acceptance_withdrawn", child["grant_id"]), issued_at
        assert "ended" in verdict.detail


def test_a_withdrawal_in_the_middle_ends_what_was_delegated_onward():
    parent, child, grants, acceptances = _delegation()
    wd = withdraw_from_grant(A, parent, reason="key_compromise", withdrawn_at=WITHDRAWN)
    verdict = verify_authority_chain_accepted(_receipt(child, B), grants, acceptances, withdrawals=[wd])
    assert (verdict.status, verdict.reason, verdict.grant_id) == \
        (VIOLATED, "acceptance_withdrawn", parent["grant_id"])


def test_a_withdrawal_is_final():
    _parent, child, grants, acceptances = _delegation()
    wd = withdraw_from_grant(B, child, reason="ended", withdrawn_at=WITHDRAWN)
    again = {**acceptances, child["grant_id"]: accept_grant(B, child, accepted_at="2026-04-06T00:00:00Z")}
    verdict = verify_authority_chain_accepted(_receipt(child, B), grants, again, withdrawals=[wd])
    assert (verdict.status, verdict.reason) == (VIOLATED, "acceptance_withdrawn")


def test_declining_on_the_record_is_a_refusal_not_unknown():
    parent, child, grants, acceptances = _delegation()
    only_root = {parent["grant_id"]: acceptances[parent["grant_id"]]}
    receipt = _receipt(child, B)
    assert verify_authority_chain_accepted(receipt, grants, only_root).reason == "acceptance_unknown"
    declined = withdraw_from_grant(B, child, reason="declined", withdrawn_at=ACCEPTED)
    verdict = verify_authority_chain_accepted(receipt, grants, only_root, withdrawals=[declined])
    assert (verdict.status, verdict.reason) == (VIOLATED, "acceptance_withdrawn")


def test_nobody_else_can_withdraw_a_grantee():
    parent, child, grants, acceptances = _delegation()
    receipt = _receipt(child, B)
    wd = withdraw_from_grant(B, child, reason="ended", withdrawn_at=WITHDRAWN)
    other_grant = _grant(human_summary="Another grant.")
    not_counting = [
        _resign(X, wd),                                           # the grantee's name, another key
        _resign(X, {**wd, "grantee_did": X.did}),                 # a third party in its own name
        _resign(A, {**wd, "grantee_did": A.did}),                 # the grantor of the child
        _resign(P, {**wd, "grantee_did": P.did}),                 # the principal
        withdraw_from_grant(A, other_grant, reason="ended", withdrawn_at=WITHDRAWN),
        _resign(B, {**wd, "grant_digest": grant_digest(parent)}),  # right id, another grant's digest
        _resign(B, {**wd, "reason": "bored"}),
        _resign(B, {**wd, "withdrawn_at": "2026-04-05"}),
        {**wd, "withdrawn_at": "2026-04-01T00:00:00Z"},           # moved earlier without re-signing
    ]
    for withdrawal in not_counting:
        assert not verify_withdrawal(withdrawal, child).ok
        assert verify_authority_chain_accepted(
            receipt, grants, acceptances, withdrawals=[withdrawal]).ok, withdrawal
    assert verify_authority_chain_accepted(receipt, grants, acceptances, withdrawals=not_counting).ok
    hidden = verify_authority_chain_accepted(
        receipt, grants, acceptances, withdrawals=[*not_counting, wd])
    assert hidden.reason == "acceptance_withdrawn"


def test_a_withdrawal_does_not_carry_over_to_a_regranted_id():
    g = _grant()
    wd = withdraw_from_grant(A, g, reason="ended", withdrawn_at=WITHDRAWN)
    regranted = sign_grant(P, {**{k: v for k, v in g.items() if k != "signature"},
                               "human_summary": "Buy tickets, <=$50 each, again."})
    assert regranted["grant_id"] == g["grant_id"]
    verdict = verify_withdrawal(wd, regranted)
    assert (verdict.status, verdict.reason) == (VIOLATED, "withdrawal_grant_mismatch")
    acceptances = {regranted["grant_id"]: accept_grant(A, regranted, accepted_at=ACCEPTED)}
    assert verify_authority_chain_accepted(
        _receipt(regranted, A), {regranted["grant_id"]: regranted}, acceptances, withdrawals=[wd]).ok


def test_a_withdrawal_signature_has_one_spelling():
    g = _grant()
    wd = withdraw_from_grant(A, g, reason="ended", withdrawn_at=WITHDRAWN)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sig = wd["signature"]
    respelled = sig[:-3] + alphabet[alphabet.index(sig[-3]) | 1] + "=="
    assert base64.b64decode(respelled) == base64.b64decode(sig) and respelled != sig
    assert verify_withdrawal({**wd, "signature": respelled}, g).reason == "withdrawal_bad_signature"
    assert verify_withdrawal({**wd, "signature": sig.rstrip("=")}, g).reason == "withdrawal_bad_signature"


def test_withdrawals_are_held_as_a_list_or_a_mapping_never_text():
    _parent, child, grants, acceptances = _delegation()
    receipt = _receipt(child, B)
    wd = withdraw_from_grant(B, child, reason="ended", withdrawn_at=WITHDRAWN)
    for held in ([wd], (wd,), {child["grant_id"]: wd}, {"any key": [wd]}, wd):
        assert verify_authority_chain_accepted(
            receipt, grants, acceptances, withdrawals=held).reason == "acceptance_withdrawn"
    # A one-shot iterator would be empty on a second call, and the withdrawal
    # would go unseen there. Refused on the first use too.
    for one_shot in (iter([wd]), (w for w in [wd]), iter({"k": wd}.values())):
        with pytest.raises(TypeError, match="one-shot iterator"):
            verify_authority_chain_accepted(
                receipt, grants, acceptances, withdrawals=one_shot)
    with pytest.raises(TypeError, match="one-shot iterator"):
        verify_authority_chain_accepted(receipt, grants, iter(list(acceptances.values())))
    with pytest.raises(TypeError):
        verify_authority_chain_accepted(receipt, grants, acceptances, withdrawals=7)
    for none in (None, [], {}, ()):
        assert verify_authority_chain_accepted(receipt, grants, acceptances, withdrawals=none).ok
    for text in ("withdrawals", b"withdrawals"):
        with pytest.raises(TypeError, match="not text"):
            verify_authority_chain_accepted(receipt, grants, acceptances, withdrawals=text)


def test_a_withdrawal_never_rescues_a_chain_that_is_not_satisfied():
    _parent, child, grants, acceptances = _delegation()
    over_cap = _receipt(child, B, cents=4000)
    wd = withdraw_from_grant(B, child, reason="ended", withdrawn_at=WITHDRAWN)
    plain = verify_authority_chain(over_cap, grants)
    assert verify_authority_chain_accepted(over_cap, grants, acceptances, withdrawals=[wd]) == plain


# ── ORDER ─────────────────────────────────────────────────────────────


def test_a_refusal_on_one_grant_outranks_unknown_on_another():
    parent, child, grants, acceptances = _delegation()
    receipt = _receipt(child, B)
    root_withdrawn = withdraw_from_grant(A, parent, reason="ended", withdrawn_at=WITHDRAWN)
    for held in ({}, [acceptances[child["grant_id"]]], [acceptances[parent["grant_id"]]]):
        verdict = verify_authority_chain_accepted(receipt, grants, held, withdrawals=[root_withdrawn])
        assert (verdict.status, verdict.reason, verdict.grant_id) == \
            (VIOLATED, "acceptance_withdrawn", parent["grant_id"])


def test_unknown_is_reported_for_the_first_grant_missing_leaf_first():
    _parent, child, grants, _acceptances = _delegation()
    verdict = verify_authority_chain_accepted(_receipt(child, B), grants, {})
    assert (verdict.status, verdict.reason, verdict.grant_id) == \
        (INDETERMINATE, "acceptance_unknown", child["grant_id"])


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


def test_junk_withdrawals_are_a_verdict_not_an_error():
    g = _grant()
    wd = withdraw_from_grant(A, g, reason="ended", withdrawn_at=WITHDRAWN)
    for junk in (None, "withdrawn", 7, [], {}, {"version": WITHDRAWAL_VERSION},
                 {**wd, "signature": 7}, {**wd, "reason": ["ended"]}, {**wd, "withdrawn_at": None},
                 {**wd, "grant_digest": wd["grant_digest"].upper()},
                 {**wd, "grantee_did": {"did": A.did}}):
        verdict = verify_withdrawal(junk, g)
        assert (verdict.status, verdict.reason) == (VIOLATED, "withdrawal_malformed"), junk
    for bad_sig in ("", "AA==", "not base64!", "A" * 5000):
        assert verify_withdrawal({**wd, "signature": bad_sig}, g).reason == "withdrawal_bad_signature"
    oversized_did = _resign(A, {**wd, "grantee_did": "did:key:z" + "1" * 5000})
    assert verify_withdrawal(oversized_did, g).status == VIOLATED
    for junk in (None, "grant", [], {}, {"grant_id": "x"}):
        verdict = verify_withdrawal(wd, junk)
        assert (verdict.status, verdict.reason) == (VIOLATED, "malformed")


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
