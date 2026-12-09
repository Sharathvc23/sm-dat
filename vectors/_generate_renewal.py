"""Generate the renewal conformance corpus (SPEC §7.1, §12.3).

Deterministic: fixed seeds and timestamps, and Ed25519 signing has no randomness,
so re-running reproduces identical vectors (CI checks this). Each vector pins an
expected ``[status, reason]``:

``kind: "renewal"``        ``verify_renewal(renewal, grant)``
``kind: "renewed_grant"``  ``verify_grant(grant, action, issued_at, agent_did=agent_did, renewals=renewals)``
``kind: "renewed_chain"``  ``verify_authority_chain(receipt, grants, renewals=renewals)``,
                           ``grants`` keyed by ``grant_id``

Kept apart from ``vectors/dat/0.1/``: that corpus is unchanged, and no grant in
it carries renewal terms.

Run: ``python vectors/_generate_renewal.py``
"""

from __future__ import annotations

import json
import pathlib

from sm_arp import Identity, build_action

from sm_dat import build_grant, renew_grant, renewal_terms, sign_grant
from sm_dat.grant import sign_detached

OUT = pathlib.Path(__file__).parent / "dat" / "0.1-renewal"

P = Identity.from_seed(b"\x01" * 32)   # principal / root grantor
A = Identity.from_seed(b"\x02" * 32)   # the principal's agent
B = Identity.from_seed(b"\x03" * 32)   # an agent A delegates to
X = Identity.from_seed(b"\x04" * 32)   # a third party

DAY, HOUR = 86400, 3600
WINDOW = dict(not_before="2026-04-01T00:00:00Z", not_after="2026-06-30T23:59:59Z")

vectors: list[dict] = []


def add(name, **v):
    v["name"] = name
    vectors.append(v)


def resign(signer: Identity, renewal: dict) -> dict:
    """Sign ``renewal`` as it stands, whatever it says."""
    return sign_detached(signer, renewal)


def root(*, renewal=renewal_terms(DAY, HOUR), **over):
    kw = dict(grantee_did=A.did, action_categories=["purchase"],
              human_summary="Buy movie tickets, <=$50 each, renewed daily.",
              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000},
              renewal=renewal, **WINDOW)
    kw.update(over)
    return sign_grant(P, build_grant(**kw))


def with_terms(raw) -> dict:
    """A grant whose renewal terms are ``raw``, signed as it stands."""
    g = root(renewal=None)
    body = {k: v for k, v in g.items() if k != "signature"}
    body["extensions"] = {"stellarminds.ai.renewal": raw}
    return sign_grant(P, body)


BUY = build_action(category="purchase", human_summary="2 tickets", amount_cents=2500, currency="USD")


def grant_case(name, grant, issued_at, renewals, expect, *, agent=A):
    add(name, kind="renewed_grant", grant=grant, action=BUY, issued_at=issued_at,
        agent_did=agent.did, renewals=renewals, expect=expect)


G = root()
# Renewed late on day one: reaches one interval further.
R1 = renew_grant(P, G, renewed_at="2026-04-01T23:00:00Z")
assert R1["valid_until"] == "2026-04-02T23:00:00Z"
R2 = renew_grant(P, G, renewed_at="2026-04-02T22:00:00Z")

# --- the grant against time, with and without renewals --------------------
grant_case("first_interval_needs_no_renewal", G, "2026-04-01T12:00:00Z", [], ["SATISFIED", "ok"])
grant_case("at_the_first_deadline", G, "2026-04-02T00:00:00Z", [], ["SATISFIED", "ok"])
grant_case("inside_the_grace_period", G, "2026-04-02T00:59:59Z", [], ["SATISFIED", "ok"])
grant_case("at_the_end_of_grace_with_offset", G, "2026-04-02T03:00:00+02:00", [], ["SATISFIED", "ok"])
grant_case("past_grace_no_renewal_held", G, "2026-04-02T01:00:01Z", [],
           ["INDETERMINATE", "renewal_unknown"])
grant_case("past_grace_renewals_not_supplied", G, "2026-04-02T01:00:01Z", None,
           ["INDETERMINATE", "renewal_unknown"])
grant_case("renewed", G, "2026-04-02T12:00:00Z", [R1], ["SATISFIED", "ok"])
grant_case("renewed_inside_the_grace_after_it", G, "2026-04-02T23:59:59Z", [R1], ["SATISFIED", "ok"])
grant_case("past_the_renewal_and_its_grace", G, "2026-04-03T00:00:01Z", [R1],
           ["INDETERMINATE", "renewal_unknown"])
grant_case("renewed_twice", G, "2026-04-03T12:00:00Z", [R1, R2], ["SATISFIED", "ok"])

# A renewal signed after the action does not reach back to it.
R_LATER = renew_grant(P, G, renewed_at="2026-04-02T06:00:00Z")
grant_case("renewal_signed_after_the_action", G, "2026-04-02T02:00:00Z", [R_LATER],
           ["INDETERMINATE", "renewal_unknown"])

# After a gap the grant stands again from the renewal on.
R_GAP = renew_grant(P, G, renewed_at="2026-04-05T00:00:00Z")
grant_case("after_a_gap_a_renewal_revives_it", G, "2026-04-05T12:00:00Z", [R_GAP], ["SATISFIED", "ok"])
grant_case("the_gap_itself_stays_uncovered", G, "2026-04-04T12:00:00Z", [R_GAP],
           ["INDETERMINATE", "renewal_unknown"])

# Renewal never outlasts the grant's own window.
R_END = renew_grant(P, G, renewed_at="2026-06-30T12:00:00Z")
assert R_END["valid_until"] == "2026-06-30T23:59:59Z"
grant_case("renewed_but_past_not_after", G, "2026-07-01T00:00:00Z", [R_END], ["VIOLATED", "expired"])

# --- renewals that do not count are passed over ---------------------------
FORGED = resign(X, R1)
grant_case("renewal_signed_by_another_key", G, "2026-04-02T12:00:00Z", [FORGED],
           ["INDETERMINATE", "renewal_unknown"])
BY_GRANTEE = resign(A, {**R1, "grantor_did": A.did})
grant_case("renewal_by_the_grantee", G, "2026-04-02T12:00:00Z", [BY_GRANTEE],
           ["INDETERMINATE", "renewal_unknown"])
TOO_LONG = resign(P, {**R1, "valid_until": "2026-04-30T00:00:00Z"})
grant_case("renewal_reaching_past_one_interval", G, "2026-04-10T00:00:00Z", [TOO_LONG],
           ["INDETERMINATE", "renewal_unknown"])
G_OTHER = root(human_summary="Another grant, renewed daily.")
R_OTHER = renew_grant(P, G_OTHER, renewed_at="2026-04-01T23:00:00Z")
grant_case("renewal_of_another_grant", G, "2026-04-02T12:00:00Z", [R_OTHER],
           ["INDETERMINATE", "renewal_unknown"])
grant_case("junk_among_the_renewals_changes_nothing", G, "2026-04-02T12:00:00Z",
           [None, 7, "x", {}, FORGED, R1], ["SATISFIED", "ok"])

# --- terms ----------------------------------------------------------------
G_PLAIN = root(renewal=None)
grant_case("a_grant_without_terms_needs_no_renewal", G_PLAIN, "2026-05-15T00:00:00Z", None,
           ["SATISFIED", "ok"])
for label, raw in [
    ("not_an_object", "daily"),
    ("missing_grace", {"v": 1, "interval_seconds": DAY}),
    ("extra_member", {"v": 1, "interval_seconds": DAY, "grace_seconds": 0, "unit": "s"}),
    ("unknown_version", {"v": 2, "interval_seconds": DAY, "grace_seconds": 0}),
    ("zero_interval", {"v": 1, "interval_seconds": 0, "grace_seconds": 0}),
    ("negative_grace", {"v": 1, "interval_seconds": DAY, "grace_seconds": -1}),
    ("fractional_interval", {"v": 1, "interval_seconds": 1.5, "grace_seconds": 0}),
    ("boolean_interval", {"v": 1, "interval_seconds": True, "grace_seconds": 0}),
    ("interval_too_large", {"v": 1, "interval_seconds": 10**9 + 1, "grace_seconds": 0}),
    ("null", None),
]:
    grant_case(f"terms_{label}", with_terms(raw), "2026-04-01T12:00:00Z", [],
               ["VIOLATED", "renewal_terms_malformed"])

# --- one renewal, one grant -----------------------------------------------
def renewal_case(name, grant, renewal, expect):
    add(name, kind="renewal", grant=grant, renewal=renewal, expect=expect)


renewal_case("renewal_valid", G, R1, ["SATISFIED", "ok"])
renewal_case("renewal_forged", G, FORGED, ["VIOLATED", "renewal_bad_signature"])
renewal_case("renewal_not_by_the_grantor", G, BY_GRANTEE, ["VIOLATED", "renewal_grant_mismatch"])
renewal_case("renewal_for_another_grant", G, R_OTHER, ["VIOLATED", "renewal_grant_mismatch"])
# Same grant_id, other terms: the grantor re-signed the grant with a longer interval.
G_RESIGNED = sign_grant(P, {**{k: v for k, v in G.items() if k != "signature"},
                           "extensions": {"stellarminds.ai.renewal": renewal_terms(30 * DAY)}})
assert G_RESIGNED["grant_id"] == G["grant_id"]
renewal_case("renewal_of_another_version_of_the_grant", G_RESIGNED, R1,
             ["VIOLATED", "renewal_grant_mismatch"])
renewal_case("renewal_too_long", G, TOO_LONG, ["VIOLATED", "renewal_exceeds_interval"])
renewal_case("renewal_valid_until_not_after_renewed_at", G,
             resign(P, {**R1, "valid_until": R1["renewed_at"]}),
             ["VIOLATED", "renewal_exceeds_interval"])
renewal_case("renewal_wrong_version", G, resign(P, {**R1, "version": "dat-renewal/9.9"}),
             ["VIOLATED", "renewal_malformed"])
renewal_case("renewal_extra_member", G, resign(P, {**R1, "note": "x"}),
             ["VIOLATED", "renewal_malformed"])
renewal_case("renewal_missing_member", G, {k: v for k, v in R1.items() if k != "valid_until"},
             ["VIOLATED", "renewal_malformed"])
renewal_case("renewal_timestamp_without_offset", G,
             resign(P, {**R1, "renewed_at": "2026-04-01T23:00:00"}),
             ["VIOLATED", "renewal_malformed"])
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_sig = R1["signature"]
assert _sig.endswith("==")
_last = _B64.index(_sig[-3])
renewal_case("renewal_signature_in_another_base64_spelling", G,
             {**R1, "signature": _sig[:-3] + _B64[_last ^ 0b0001] + "=="},
             ["VIOLATED", "renewal_bad_signature"])
renewal_case("renewal_of_a_grant_without_terms", G_PLAIN,
             resign(P, {**R1, "grant_id": G_PLAIN["grant_id"]}),
             ["VIOLATED", "renewal_not_required"])
renewal_case("renewal_of_a_grant_with_malformed_terms", with_terms("daily"), R1,
             ["VIOLATED", "renewal_terms_malformed"])
G_BROKEN = {**G, "human_summary": "Buy anything."}
renewal_case("renewal_of_a_grant_that_does_not_verify", G_BROKEN, R1, ["VIOLATED", "bad_signature"])

# --- chains: an ancestor that must be renewed -----------------------------
def child(parent, **over):
    kw = dict(grantee_did=B.did, action_categories=["purchase"],
              human_summary="Sub: <=$30 each.",
              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000},
              parent_grant_id=parent["grant_id"], **WINDOW)
    kw.update(over)
    return sign_grant(A, build_grant(**kw))


def receipt(leaf, issuer, issued_at):
    return {"issuer_did": issuer.did, "issued_at": issued_at,
            "authority_chain": [leaf["grant_id"]], "action": BUY}


def chain_case(name, leaf, issuer, issued_at, grants, renewals, expect):
    add(name, kind="renewed_chain", receipt=receipt(leaf, issuer, issued_at), grants=grants,
        renewals=renewals, expect=expect)


CHILD = child(G)                                       # no terms of its own
chain_case("chain_root_inside_its_first_interval", CHILD, B, "2026-04-01T12:00:00Z",
           [G, CHILD], [], ["SATISFIED", "ok"])
chain_case("chain_root_lapsed", CHILD, B, "2026-04-02T12:00:00Z", [G, CHILD], [],
           ["INDETERMINATE", "renewal_unknown"])
chain_case("chain_root_renewed", CHILD, B, "2026-04-02T12:00:00Z", [G, CHILD], [R1],
           ["SATISFIED", "ok"])
# The delegating agent cannot renew the principal's grant for itself.
chain_case("chain_root_renewed_by_the_delegating_agent", CHILD, B, "2026-04-02T12:00:00Z",
           [G, CHILD], [resign(A, {**R1, "grantor_did": A.did})],
           ["INDETERMINATE", "renewal_unknown"])
# Both links carry terms; each needs its own grantor's renewal.
CHILD_T = child(G, renewal=renewal_terms(DAY, HOUR), human_summary="Sub, renewed daily.")
RC = renew_grant(A, CHILD_T, renewed_at="2026-04-01T23:30:00Z")
chain_case("chain_both_links_renewed", CHILD_T, B, "2026-04-02T12:00:00Z", [G, CHILD_T],
           [R1, RC], ["SATISFIED", "ok"])
chain_case("chain_leaf_renewed_root_not", CHILD_T, B, "2026-04-02T12:00:00Z", [G, CHILD_T],
           [RC], ["INDETERMINATE", "renewal_unknown"])
chain_case("chain_root_renewed_leaf_not", CHILD_T, B, "2026-04-02T12:00:00Z", [G, CHILD_T],
           [R1], ["INDETERMINATE", "renewal_unknown"])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for f in OUT.glob("*.json"):
        f.unlink()
    for i, v in enumerate(vectors):
        (OUT / f"{i:02d}-{v['name']}.json").write_text(json.dumps(v, indent=2, sort_keys=True))
    print(f"wrote {len(vectors)} vectors to {OUT}")


if __name__ == "__main__":
    main()
