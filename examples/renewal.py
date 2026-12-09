"""A grant that must be kept alive (SPEC §7.1).

Revocation only works if it reaches the verifier. Here the principal instead
gives its agent a grant that stands one day at a time: every day the principal
signs a renewal, and the day it stops, the grant runs out by itself.

  1. the principal grants its agent, with renewal terms (daily, one hour grace);
  2. day one needs no renewal -> SATISFIED;
  3. day two, nothing renewed -> INDETERMINATE(renewal_unknown): the verifier
     cannot tell whether the principal renewed, so it does not say yes;
  4. the principal renews -> day two is SATISFIED for a verifier that holds it;
  5. the agent cannot renew its own grant: its "renewal" is passed over;
  6. the principal stops renewing -> day four is INDETERMINATE again.

Run:  python examples/renewal.py
"""

from __future__ import annotations

from sm_arp import build_action

from sm_dat import (
    Identity,
    build_grant,
    grant_stands_until,
    renew_grant,
    renewal_terms,
    sign_grant,
    verify_grant,
    verify_renewal,
)
from sm_dat.grant import sign_detached

PRINCIPAL = Identity.from_seed(b"\x01" * 32)
AGENT = Identity.from_seed(b"\x02" * 32)

DAY, HOUR = 86400, 3600
BUY = build_action(category="purchase", human_summary="2 tickets", amount_cents=2500, currency="USD")


def main() -> None:
    grant = sign_grant(PRINCIPAL, build_grant(
        grantee_did=AGENT.did,
        action_categories=["purchase"],
        human_summary="Buy movie tickets, <=$50 each, renewed daily.",
        stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000},
        not_before="2026-04-01T00:00:00Z",
        not_after="2026-06-30T23:59:59Z",
        renewal=renewal_terms(interval_seconds=DAY, grace_seconds=HOUR),
    ))

    def check(label: str, issued_at: str, renewals: list[dict]) -> tuple[str, str]:
        v = verify_grant(grant, BUY, issued_at, agent_did=AGENT.did, renewals=renewals)
        print(f"{label:<28}:", v.status, f"({v.reason})")
        return v.status, v.reason

    assert check("day one, nothing renewed", "2026-04-01T12:00:00Z", []) == ("SATISFIED", "ok")
    assert check("day two, nothing renewed", "2026-04-02T12:00:00Z", []) == \
        ("INDETERMINATE", "renewal_unknown")

    # The principal renews late on day one. One renewal reaches one interval.
    first = renew_grant(PRINCIPAL, grant, renewed_at="2026-04-01T23:00:00Z")
    assert verify_renewal(first, grant).ok and first["valid_until"] == "2026-04-02T23:00:00Z"
    assert check("day two, renewed", "2026-04-02T12:00:00Z", [first]) == ("SATISFIED", "ok")
    print("renew again by              :",
          grant_stands_until(grant, [first], at="2026-04-02T12:00:00Z"))

    # The agent signs a "renewal" of its own grant. It does not count, so nothing changes.
    by_agent = sign_detached(AGENT, {**first, "grantor_did": AGENT.did,
                                     "renewed_at": "2026-04-03T00:00:00Z",
                                     "valid_until": "2026-04-04T00:00:00Z"})
    assert verify_renewal(by_agent, grant).reason == "renewal_grant_mismatch"
    second = renew_grant(PRINCIPAL, grant, renewed_at="2026-04-02T22:00:00Z")
    assert check("day three, renewed", "2026-04-03T12:00:00Z", [first, second, by_agent]) == \
        ("SATISFIED", "ok")

    # The principal stops. No revocation is published and none is needed.
    assert check("day four, principal stopped", "2026-04-04T12:00:00Z", [first, second, by_agent]) == \
        ("INDETERMINATE", "renewal_unknown")


if __name__ == "__main__":
    main()
