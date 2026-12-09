"""Generate the grantee acceptance and withdrawal conformance corpus (SPEC §6.3, §12.2).

Deterministic: fixed seeds and timestamps, and Ed25519 signing has no randomness,
so re-running reproduces identical vectors (CI checks this). Each vector pins an
expected ``[status, reason]``:

``kind: "acceptance"``      ``verify_acceptance(acceptance, grant, at=at)``
``kind: "withdrawal"``      ``verify_withdrawal(withdrawal, grant)``
``kind: "accepted_chain"``  ``verify_authority_chain_accepted(receipt, grants, acceptances,
                            withdrawals=withdrawals)``, ``grants`` keyed by ``grant_id``
                            and ``withdrawals`` absent when none is held. ``acceptances``
                            is passed as written: an object keyed by anything, whose
                            values are acceptances or lists of them, or a list

Kept apart from ``vectors/dat/0.1/``: a verifier that does not implement
acceptance is not asked to run these, and that corpus is unchanged.

Run: ``python vectors/_generate_acceptance.py``
"""

from __future__ import annotations

import base64
import copy
import json
import pathlib

from sm_arp import Identity, build_action, canonical_bytes

from sm_dat import accept_grant, build_grant, build_initial_bind, sign_grant, withdraw_from_grant

OUT = pathlib.Path(__file__).parent / "dat" / "0.1-acceptance"

P = Identity.from_seed(b"\x01" * 32)   # principal / root grantor
A = Identity.from_seed(b"\x02" * 32)   # the principal's own agent
B = Identity.from_seed(b"\x03" * 32)   # another owner's agent, hired by A
X = Identity.from_seed(b"\x04" * 32)   # a third party

ACCEPTED = "2026-04-01T00:05:00Z"
PURCHASE = "2026-04-10T19:00:00Z"
WINDOW = dict(not_before="2026-04-01T00:00:00Z", not_after="2026-06-30T23:59:59Z")

vectors: list[dict] = []


def add(name, **v):
    v["name"] = name
    vectors.append(v)


def resign(signer: Identity, acceptance: dict) -> dict:
    """Sign ``acceptance`` (or a withdrawal) as it stands, whatever it says."""
    body = {k: v for k, v in acceptance.items() if k != "signature"}
    body["signature"] = base64.b64encode(
        signer.sign(canonical_bytes(body, include_signature=False))
    ).decode("ascii")
    return body


def root(**over):
    kw = dict(grantee_did=A.did, action_categories=["purchase"],
              human_summary="Buy movie tickets, <=$50 each, AMC only.",
              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000,
                         "counterparty_allowlist": ["domain:amctheatres.com"]},
              **WINDOW)
    kw.update(over)
    return sign_grant(P, build_grant(**kw))


def child(parent, **over):
    kw = dict(grantee_did=B.did, action_categories=["purchase"],
              human_summary="Sub: <=$30 each, AMC only.",
              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000,
                         "counterparty_allowlist": ["domain:amctheatres.com"]},
              parent_grant_id=parent["grant_id"], **WINDOW)
    kw.update(over)
    return sign_grant(A, build_grant(**kw))


def receipt(leaf, issuer, *, cents=2500, chain=None):
    return {"issuer_did": issuer.did, "issued_at": PURCHASE,
            "authority_chain": chain or [leaf["grant_id"]],
            "action": build_action(category="purchase", human_summary="2 tickets",
                                   amount_cents=cents, currency="USD",
                                   counterparty_label="domain:amctheatres.com")}


def by_id(*acceptances):
    return {a["grant_id"]: a for a in acceptances}


# --- one acceptance, one grant -------------------------------------------
G = root()
ACC = accept_grant(A, G, accepted_at=ACCEPTED)

add("acceptance_valid", kind="acceptance", grant=G, acceptance=ACC, at=PURCHASE,
    expect=["SATISFIED", "ok"])

add("acceptance_without_instant", kind="acceptance", grant=G, acceptance=ACC, at=None,
    expect=["SATISFIED", "ok"])

# The grantee's name, someone else's key.
add("acceptance_signed_by_another_key", kind="acceptance", grant=G, acceptance=resign(X, ACC),
    at=PURCHASE, expect=["VIOLATED", "acceptance_bad_signature"])

# A third party accepts a grant that was not made out to it. Its signature is real.
add("acceptance_by_a_third_party", kind="acceptance", grant=G,
    acceptance=resign(X, {**ACC, "grantee_did": X.did}), at=PURCHASE,
    expect=["VIOLATED", "acceptance_grant_mismatch"])

# Same grant_id, different terms: the grantor re-signed a wider grant under the id
# the grantee accepted. Only the digest tells the two apart.
G_WIDER = sign_grant(P, {**{k: v for k, v in G.items() if k != "signature"},
                        "human_summary": "Buy anything, any amount."})
assert G_WIDER["grant_id"] == G["grant_id"] and G_WIDER["signature"] != G["signature"]
add("acceptance_of_another_version_of_the_grant", kind="acceptance", grant=G_WIDER,
    acceptance=ACC, at=PURCHASE, expect=["VIOLATED", "acceptance_grant_mismatch"])

G_OTHER = root(human_summary="A different grant.")
add("acceptance_of_another_grant", kind="acceptance", grant=G_OTHER, acceptance=ACC,
    at=PURCHASE, expect=["VIOLATED", "acceptance_grant_mismatch"])

add("acceptance_after_the_instant", kind="acceptance", grant=G,
    acceptance=accept_grant(A, G, accepted_at="2026-04-11T00:00:00Z"), at=PURCHASE,
    expect=["VIOLATED", "acceptance_not_yet"])

# Accepted at the very instant asked about, written with an offset.
add("acceptance_at_the_instant_with_offset", kind="acceptance", grant=G,
    acceptance=accept_grant(A, G, accepted_at="2026-04-10T21:00:00+02:00"), at=PURCHASE,
    expect=["SATISFIED", "ok"])

add("acceptance_wrong_version", kind="acceptance", grant=G,
    acceptance=resign(A, {**ACC, "version": "dat-acceptance/9.9"}), at=PURCHASE,
    expect=["VIOLATED", "acceptance_malformed"])

add("acceptance_extra_member", kind="acceptance", grant=G,
    acceptance=resign(A, {**ACC, "note": "on condition that"}), at=PURCHASE,
    expect=["VIOLATED", "acceptance_malformed"])

add("acceptance_missing_member", kind="acceptance", grant=G,
    acceptance={k: v for k, v in ACC.items() if k != "accepted_at"}, at=PURCHASE,
    expect=["VIOLATED", "acceptance_malformed"])

add("acceptance_accepted_at_without_offset", kind="acceptance", grant=G,
    acceptance=resign(A, {**ACC, "accepted_at": "2026-04-01T00:05:00"}), at=PURCHASE,
    expect=["VIOLATED", "acceptance_malformed"])

# The grant itself does not verify: its verdict is the answer, not the acceptance's.
G_FORGED = copy.deepcopy(G)
G_FORGED["human_summary"] = "Buy anything."
add("acceptance_of_a_grant_that_does_not_verify", kind="acceptance", grant=G_FORGED,
    acceptance=ACC, at=PURCHASE, expect=["VIOLATED", "bad_signature"])

# The same 64 signature bytes in another base64 spelling: the last character
# before the padding carries four unused bits, set here. One signature, one spelling.
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_sig = ACC["signature"]
assert _sig.endswith("==") and _B64.index(_sig[-3]) & 0b1111 == 0
ACC_RESPELLED = {**ACC, "signature": _sig[:-3] + _B64[_B64.index(_sig[-3]) | 0b0001] + "=="}
assert base64.b64decode(ACC_RESPELLED["signature"]) == base64.b64decode(_sig)
add("acceptance_signature_in_another_base64_spelling", kind="acceptance", grant=G,
    acceptance=ACC_RESPELLED, at=PURCHASE, expect=["VIOLATED", "acceptance_bad_signature"])

# The instant asked about is not RFC 3339 with an offset: nothing can be compared.
add("acceptance_instant_unreadable", kind="acceptance", grant=G, acceptance=ACC,
    at="2026-04-10 19:00", expect=["VIOLATED", "acceptance_instant_malformed"])

# --- a chain whose grants must all be accepted ---------------------------
CHILD = child(G)
ACC_CHILD = accept_grant(B, CHILD, accepted_at=ACCEPTED)
RCPT = receipt(CHILD, B)

add("accepted_chain_all_accepted", kind="accepted_chain", receipt=RCPT, grants=[G, CHILD],
    acceptances=by_id(ACC, ACC_CHILD), expect=["SATISFIED", "ok"])

add("accepted_chain_root_only", kind="accepted_chain", receipt=receipt(G, A), grants=[G],
    acceptances=by_id(ACC), expect=["SATISFIED", "ok"])

# The verifier was not given the leaf's acceptance. It cannot tell: not a refusal.
add("accepted_chain_leaf_acceptance_not_held", kind="accepted_chain", receipt=RCPT,
    grants=[G, CHILD], acceptances=by_id(ACC), expect=["INDETERMINATE", "acceptance_unknown"])

add("accepted_chain_ancestor_acceptance_not_held", kind="accepted_chain", receipt=RCPT,
    grants=[G, CHILD], acceptances=by_id(ACC_CHILD),
    expect=["INDETERMINATE", "acceptance_unknown"])

# What is held for the leaf does not count, so nothing is held for it. A genuine
# acceptance may still exist: forging one cannot turn "unknown" into a refusal.
add("accepted_chain_leaf_acceptance_forged", kind="accepted_chain", receipt=RCPT,
    grants=[G, CHILD], acceptances=by_id(ACC, resign(X, ACC_CHILD)),
    expect=["INDETERMINATE", "acceptance_unknown"])

# The only acceptance held for the leaf was made after the action. B may have
# accepted before as well (accepting again is allowed), so this is "unknown".
add("accepted_chain_accepted_after_the_action", kind="accepted_chain", receipt=RCPT,
    grants=[G, CHILD],
    acceptances=by_id(ACC, accept_grant(B, CHILD, accepted_at="2026-04-10T19:00:01Z")),
    expect=["INDETERMINATE", "acceptance_unknown"])

# The chain itself refuses the action (over the child's cap). Acceptances do not
# enter into it: the chain's verdict is returned unchanged.
add("accepted_chain_underlying_violation_unchanged", kind="accepted_chain",
    receipt=receipt(CHILD, B, cents=4000), grants=[G, CHILD],
    acceptances=by_id(ACC, ACC_CHILD), expect=["VIOLATED", "amount_cap_exceeded"])

# ...even when no acceptance is held at all.
add("accepted_chain_underlying_violation_without_acceptances", kind="accepted_chain",
    receipt=receipt(CHILD, B, cents=4000), grants=[G, CHILD], acceptances={},
    expect=["VIOLATED", "amount_cap_exceeded"])

# An initial-bind grant authorizes nothing and needs no acceptance.
BIND = sign_grant(P, build_initial_bind(grantee_did=A.did, **WINDOW))
add("accepted_chain_initial_bind_needs_no_acceptance", kind="accepted_chain",
    receipt=receipt(G, A, chain=[BIND["grant_id"], G["grant_id"]]), grants=[BIND, G],
    acceptances=by_id(ACC), expect=["SATISFIED", "ok"])


# --- one withdrawal, one grant -------------------------------------------
# Appended after the acceptance vectors so those keep their file names.
WITHDRAWN = "2026-04-05T00:00:00Z"
WD = withdraw_from_grant(A, G, reason="ended", withdrawn_at=WITHDRAWN)


def withdrawal_case(name, grant, withdrawal, expect):
    add(name, kind="withdrawal", grant=grant, withdrawal=withdrawal, expect=expect)


withdrawal_case("withdrawal_valid", G, WD, ["SATISFIED", "ok"])
withdrawal_case("withdrawal_signed_by_another_key", G, resign(X, WD),
                ["VIOLATED", "withdrawal_bad_signature"])
# A third party withdraws someone else's grantee. Its signature is real.
withdrawal_case("withdrawal_by_a_third_party", G, resign(X, {**WD, "grantee_did": X.did}),
                ["VIOLATED", "withdrawal_grant_mismatch"])
# The grantor cannot withdraw for the grantee; ending a grant from its side is revocation (§7).
withdrawal_case("withdrawal_by_the_grantor", G, resign(P, {**WD, "grantee_did": P.did}),
                ["VIOLATED", "withdrawal_grant_mismatch"])
withdrawal_case("withdrawal_of_another_version_of_the_grant", G_WIDER, WD,
                ["VIOLATED", "withdrawal_grant_mismatch"])
withdrawal_case("withdrawal_of_another_grant", G_OTHER, WD,
                ["VIOLATED", "withdrawal_grant_mismatch"])
withdrawal_case("withdrawal_wrong_version", G, resign(A, {**WD, "version": "dat-withdrawal/9.9"}),
                ["VIOLATED", "withdrawal_malformed"])
withdrawal_case("withdrawal_unknown_reason", G, resign(A, {**WD, "reason": "bored"}),
                ["VIOLATED", "withdrawal_malformed"])
withdrawal_case("withdrawal_extra_member", G, resign(A, {**WD, "until": "2026-05-01T00:00:00Z"}),
                ["VIOLATED", "withdrawal_malformed"])
withdrawal_case("withdrawal_missing_member", G, {k: v for k, v in WD.items() if k != "reason"},
                ["VIOLATED", "withdrawal_malformed"])
withdrawal_case("withdrawal_withdrawn_at_without_offset", G,
                resign(A, {**WD, "withdrawn_at": "2026-04-05T00:00:00"}),
                ["VIOLATED", "withdrawal_malformed"])
withdrawal_case("withdrawal_of_a_grant_that_does_not_verify", G_FORGED, WD,
                ["VIOLATED", "bad_signature"])
_wsig = WD["signature"]
assert _wsig.endswith("==") and _B64.index(_wsig[-3]) & 0b1111 == 0
withdrawal_case("withdrawal_signature_in_another_base64_spelling", G,
                {**WD, "signature": _wsig[:-3] + _B64[_B64.index(_wsig[-3]) | 0b0001] + "=="},
                ["VIOLATED", "withdrawal_bad_signature"])

# --- a chain, with withdrawals held --------------------------------------
def withdrawn_chain(name, withdrawals, expect, *, acceptances=None, rcpt=RCPT, grants=(G, CHILD)):
    add(name, kind="accepted_chain", receipt=rcpt, grants=list(grants),
        acceptances=by_id(ACC, ACC_CHILD) if acceptances is None else acceptances,
        withdrawals=withdrawals, expect=expect)


WD_CHILD = withdraw_from_grant(B, CHILD, reason="ended", withdrawn_at=WITHDRAWN)
withdrawn_chain("accepted_chain_leaf_withdrawn_before_the_action", [WD_CHILD],
                ["VIOLATED", "acceptance_withdrawn"])
# The grantee in the middle withdrew: what it delegated onward ends with it.
withdrawn_chain("accepted_chain_ancestor_withdrawn_before_the_action", [WD],
                ["VIOLATED", "acceptance_withdrawn"])
withdrawn_chain("accepted_chain_withdrawn_at_the_instant_of_the_action",
                [withdraw_from_grant(B, CHILD, reason="ended", withdrawn_at="2026-04-10T21:00:00+02:00")],
                ["VIOLATED", "acceptance_withdrawn"])
# What was done before the withdrawal stays authorized.
withdrawn_chain("accepted_chain_withdrawn_after_the_action",
                [withdraw_from_grant(B, CHILD, reason="superseded", withdrawn_at="2026-04-10T19:00:01Z")],
                ["SATISFIED", "ok"])
# Declined on the record: never accepted, and withdrawn from. A refusal, not "unknown".
withdrawn_chain("accepted_chain_declined_never_accepted",
                [withdraw_from_grant(B, CHILD, reason="declined", withdrawn_at=ACCEPTED)],
                ["VIOLATED", "acceptance_withdrawn"], acceptances=by_id(ACC))
# A withdrawal is final: accepting the same grant again afterwards changes nothing.
withdrawn_chain("accepted_chain_accepted_again_after_withdrawing", [WD_CHILD],
                ["VIOLATED", "acceptance_withdrawn"],
                acceptances=by_id(ACC, accept_grant(B, CHILD, accepted_at="2026-04-06T00:00:00Z")))
# Withdrawals that do not count are passed over: nobody else can end the grant.
withdrawn_chain("accepted_chain_withdrawal_signed_by_another_key", [resign(X, WD_CHILD)],
                ["SATISFIED", "ok"])
withdrawn_chain("accepted_chain_withdrawal_by_the_grantor",
                [resign(A, {**WD_CHILD, "grantee_did": A.did})], ["SATISFIED", "ok"])
withdrawn_chain("accepted_chain_withdrawal_of_another_grant",
                [withdraw_from_grant(A, G_OTHER, reason="ended", withdrawn_at=WITHDRAWN)],
                ["SATISFIED", "ok"])
# ...and junk next to a real withdrawal does not hide it.
withdrawn_chain("accepted_chain_junk_among_the_withdrawals", [None, 7, "x", {}, resign(X, WD_CHILD), WD],
                ["VIOLATED", "acceptance_withdrawn"])
# A refusal on one grant outranks "unknown" on another (§5.3): no acceptance is
# held for the leaf, and the root's grantee has withdrawn.
withdrawn_chain("accepted_chain_refusal_outranks_unknown", [WD],
                ["VIOLATED", "acceptance_withdrawn"], acceptances=by_id(ACC))
# The chain itself refuses: withdrawals do not enter into it.
withdrawn_chain("accepted_chain_underlying_violation_with_a_withdrawal", [WD_CHILD],
                ["VIOLATED", "amount_cap_exceeded"], rcpt=receipt(CHILD, B, cents=4000))

# --- how acceptances are held --------------------------------------------
def held_chain(name, acceptances, expect, *, rcpt=RCPT, grants=(G, CHILD)):
    add(name, kind="accepted_chain", receipt=rcpt, grants=list(grants),
        acceptances=acceptances, expect=expect)


# B accepted, and accepted again later. Any one made before the action is enough,
# whichever the verifier happens to list first.
ACC_CHILD_AGAIN = accept_grant(B, CHILD, accepted_at="2026-04-20T00:00:00Z")
held_chain("accepted_chain_accepted_twice_as_lists",
           {G["grant_id"]: [ACC], CHILD["grant_id"]: [ACC_CHILD_AGAIN, ACC_CHILD]},
           ["SATISFIED", "ok"])
held_chain("accepted_chain_acceptances_as_a_list", [ACC_CHILD_AGAIN, ACC, ACC_CHILD],
           ["SATISFIED", "ok"])
# How the verifier files them carries no meaning: each acceptance names its grant.
held_chain("accepted_chain_filed_under_other_keys", {"a": ACC_CHILD, "b": ACC},
           ["SATISFIED", "ok"])
# Forged and junk entries next to the genuine ones change nothing.
held_chain("accepted_chain_junk_next_to_the_genuine",
           [None, 7, "x", {}, resign(X, ACC_CHILD), resign(X, ACC), ACC_CHILD, ACC],
           ["SATISFIED", "ok"])
held_chain("accepted_chain_nothing_held", [], ["INDETERMINATE", "acceptance_unknown"])
# One grantee's acceptance does not stand in for another's.
held_chain("accepted_chain_root_acceptance_offered_for_the_leaf",
           {CHILD["grant_id"]: ACC, G["grant_id"]: ACC},
           ["INDETERMINATE", "acceptance_unknown"])

# A receipt that cites two grants rests on both: each needs its acceptance.
RCPT_TWO = receipt(G, A, chain=[G["grant_id"], G_OTHER["grant_id"]])
ACC_OTHER = accept_grant(A, G_OTHER, accepted_at=ACCEPTED)
held_chain("accepted_chain_two_cited_grants_both_accepted", [ACC, ACC_OTHER], ["SATISFIED", "ok"],
           rcpt=RCPT_TWO, grants=(G, G_OTHER))
held_chain("accepted_chain_two_cited_grants_one_accepted", [ACC],
           ["INDETERMINATE", "acceptance_unknown"], rcpt=RCPT_TWO, grants=(G, G_OTHER))

# The chain itself cannot be decided (the grant names a revocation source and the
# replay supplies no checker): that verdict is returned unchanged.
G_REVOCABLE = root(human_summary="Revocable.",
                   revocation={"type": "status_list", "uri": "https://example.com/status/1"})
held_chain("accepted_chain_underlying_indeterminate_unchanged",
           [accept_grant(A, G_REVOCABLE, accepted_at=ACCEPTED)],
           ["INDETERMINATE", "revocation_unknown"], rcpt=receipt(G_REVOCABLE, A),
           grants=(G_REVOCABLE,))

add("acceptance_member_not_a_string", kind="acceptance", grant=G,
    acceptance={**ACC, "accepted_at": 20260401}, at=PURCHASE,
    expect=["VIOLATED", "acceptance_malformed"])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for f in OUT.glob("*.json"):
        f.unlink()
    for i, v in enumerate(vectors):
        (OUT / f"{i:02d}-{v['name']}.json").write_text(json.dumps(v, indent=2, sort_keys=True))
    print(f"wrote {len(vectors)} vectors to {OUT}")


if __name__ == "__main__":
    main()
