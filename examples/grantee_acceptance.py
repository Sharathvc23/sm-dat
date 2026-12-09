"""Two owners, one grant: the grantee signs that it accepts it (SPEC §6.3).

A principal's agent hires another owner's agent and sub-delegates part of its
authority. The grant is signed by the one who gives it. The acceptance is signed
by the one who takes it, over the digest of the exact grant it saw.

  1. the principal grants its agent; the agent grants the hired agent less;
  2. each grantee accepts its grant;
  3. the hired agent buys tickets -> SATISFIED, and every grant was accepted;
  4. a verifier that was not given the hired agent's acceptance ->
     INDETERMINATE(acceptance_unknown): missing data, not a refusal;
  5. the hiring agent re-signs wider terms under the same grant id ->
     VIOLATED(acceptance_grant_mismatch): the acceptance is for other bytes;
  6. a third party cannot accept a grant made out to someone else.

Run:  python examples/grantee_acceptance.py
"""

from __future__ import annotations

from sm_arp import build_action

from sm_dat import (
    AcceptanceRefused,
    Identity,
    accept_grant,
    build_grant,
    sign_grant,
    verify_acceptance,
    verify_authority_chain_accepted,
)

PRINCIPAL = Identity.from_seed(b"\x01" * 32)
AGENT = Identity.from_seed(b"\x02" * 32)     # the principal's own agent
HIRED = Identity.from_seed(b"\x03" * 32)     # another owner's agent
OTHER = Identity.from_seed(b"\x04" * 32)

WINDOW = {"not_before": "2026-04-01T00:00:00Z", "not_after": "2026-06-30T23:59:59Z"}
ACCEPTED = "2026-04-01T00:05:00Z"
WHEN = "2026-04-10T19:00:00Z"


def main() -> None:
    root = sign_grant(PRINCIPAL, build_grant(
        grantee_did=AGENT.did,
        action_categories=["purchase"],
        human_summary="Buy movie tickets, <=$50 each, AMC only.",
        stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000,
                   "counterparty_allowlist": ["domain:amctheatres.com"]},
        **WINDOW,
    ))
    sub = sign_grant(AGENT, build_grant(
        grantee_did=HIRED.did,
        action_categories=["purchase"],
        human_summary="Sub: <=$30 each, AMC only.",
        stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000,
                   "counterparty_allowlist": ["domain:amctheatres.com"]},
        parent_grant_id=root["grant_id"],
        **WINDOW,
    ))
    grants = {root["grant_id"]: root, sub["grant_id"]: sub}

    root_ok = accept_grant(AGENT, root, accepted_at=ACCEPTED)
    sub_ok = accept_grant(HIRED, sub, accepted_at=ACCEPTED)
    v = verify_acceptance(sub_ok, sub, at=WHEN)
    print("hired agent accepts :", v.status, f"({v.reason})")
    assert v.status == "SATISFIED"

    receipt = {
        "issuer_did": HIRED.did,
        "issued_at": WHEN,
        "authority_chain": [sub["grant_id"]],
        "action": build_action(category="purchase", human_summary="2 tickets",
                               amount_cents=2500, currency="USD",
                               counterparty_label="domain:amctheatres.com"),
    }
    both = {root["grant_id"]: root_ok, sub["grant_id"]: sub_ok}
    v = verify_authority_chain_accepted(receipt, grants, both)
    print("both accepted       :", v.status, f"({v.reason})")
    assert v.status == "SATISFIED"

    v = verify_authority_chain_accepted(receipt, grants, {root["grant_id"]: root_ok})
    print("one not held        :", v.status, f"({v.reason})")
    assert (v.status, v.reason) == ("INDETERMINATE", "acceptance_unknown")

    unsigned = {k: v for k, v in sub.items() if k != "signature"}
    wider = sign_grant(AGENT, {**unsigned, "human_summary": "Sub: buy anything."})
    assert wider["grant_id"] == sub["grant_id"]
    v = verify_acceptance(sub_ok, wider, at=WHEN)
    print("terms swapped       :", v.status, f"({v.reason})")
    assert (v.status, v.reason) == ("VIOLATED", "acceptance_grant_mismatch")

    try:
        accept_grant(OTHER, sub)
    except AcceptanceRefused as refused:
        print("third party accepts : refused", f"({refused.verdict.reason})")
    else:
        raise AssertionError("a third party accepted a grant made out to someone else")


if __name__ == "__main__":
    main()
