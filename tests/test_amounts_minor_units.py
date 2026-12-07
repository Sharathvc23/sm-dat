"""Amounts are non-negative integers in the minor unit (SPEC §4.3), wherever the
verifier reads them: the action, prior receipts and ledger entries.

Before this check a float amount went uncounted by the per-period sum, and a
negative one offset later spend, so a 100/day cap admitted unlimited spend.
Anything other than a non-negative ``int`` is now a verdict (``malformed`` for
the action, ``accounting_required`` for a ledger it cannot count) and is never
skipped. The RFC 3339 parser also no longer raises ``OverflowError`` for an
instant past year 9999.
"""

from __future__ import annotations

import os
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sm_dat import (
    INDETERMINATE, SATISFIED, VIOLATED, Identity, StaticRevocationList, build_grant, parse_rfc3339,
    sign_grant, verify_authority_chain, verify_grant,
)
from sm_dat.ledger import LedgerAmountError, LedgerContext

EXAMPLES = int(os.environ.get("SM_DAT_PROPERTY_EXAMPLES", "300"))
P = Identity.from_seed(b"\x21" * 32)
A = Identity.from_seed(b"\x22" * 32)
A2 = Identity.from_seed(b"\x23" * 32)
NB, NA = "2026-03-01T00:00:00Z", "2026-06-01T00:00:00Z"
DAY = "2026-03-10"
CAP = 100
BAD_AMOUNTS = [99.0, 0.5, -1, -1000, True, False, "99", None, [99], {"v": 99}]


def grant(signer: Identity = P, grantee: Identity = A, parent: dict[str, Any] | None = None,
          *, sl: dict[str, Any] | None = None, sf: dict[str, Any] | None = None) -> dict[str, Any]:
    return sign_grant(signer, build_grant(
        grantee_did=grantee.did, action_categories=["purchase"], not_before=NB, not_after=NA,
        issued_at=NB, human_summary="amounts", stateless=sl, stateful=sf,
        parent_grant_id=parent["grant_id"] if parent else None))


PERIOD = grant(sl={"amount_currency": "USD"}, sf={"amount_cents_per_period_max": CAP, "period": "day"})
PER_ACTION = grant(sl={"amount_currency": "USD", "amount_cents_per_action_max": CAP})


def act(cents: Any, currency: str = "USD") -> dict[str, Any]:
    return {"category": "purchase", "amount": {"cents": cents, "currency": currency}}


def at(hour: int, minute: int = 0) -> str:
    return f"{DAY}T{hour:02d}:{minute:02d}:00Z"


def entry(cents: Any, hour: int, currency: Any = "USD", rid: str | None = None) -> dict[str, Any]:
    return {"issued_at": at(hour), "receipt_id": rid or f"r{hour:02d}", "amount_cents": cents, "currency": currency}


def period(cents: Any, ledger: list[dict[str, Any]], when: str = at(12), rid: str = "r-now"):
    return verify_grant(PERIOD, act(cents), when, agent_did=A.did, receipt_id=rid,
                        ledger_context=LedgerContext(ledger))


def receipt(cents: Any, hour: int, grant_id: str = PERIOD["grant_id"]) -> dict[str, Any]:
    return {"receipt_id": f"r{hour:02d}", "issued_at": at(hour), "authority_chain": [grant_id],
            "action": act(cents)}


# ── the action's own amount ──────────────────────────────────────────


@pytest.mark.parametrize("cents", [c for c in BAD_AMOUNTS if c is not None])
def test_period_cap_refuses_an_action_amount_that_is_not_minor_units(cents: Any) -> None:
    v = period(cents, [])
    assert (v.status, v.reason) == (VIOLATED, "malformed")


def test_period_cap_refuses_a_bad_action_amount_even_without_a_ledger() -> None:
    v = verify_grant(PERIOD, act(-1000), at(12), agent_did=A.did, receipt_id="r")
    assert (v.status, v.reason) == (VIOLATED, "malformed")


def test_period_cap_refuses_an_amount_object_without_cents() -> None:
    a = {"category": "purchase", "amount": {"currency": "USD"}}
    v = verify_grant(PERIOD, a, at(12), agent_did=A.did, receipt_id="r", ledger_context=LedgerContext([]))
    assert (v.status, v.reason) == (VIOLATED, "malformed")


@pytest.mark.parametrize("cents", [-1, -5000, True, 99.0, 0.5, "1"])
def test_per_action_cap_refuses_an_amount_that_is_not_minor_units(cents: Any) -> None:
    v = verify_grant(PER_ACTION, act(cents), at(12), agent_did=A.did)
    assert (v.status, v.reason) == (VIOLATED, "malformed")


def test_per_action_cap_still_refuses_an_action_with_no_amount() -> None:
    v = verify_grant(PER_ACTION, {"category": "purchase"}, at(12), agent_did=A.did)
    assert (v.status, v.reason) == (VIOLATED, "amount_cap_exceeded")


# ── prior receipts and ledger entries ────────────────────────────────


@pytest.mark.parametrize("cents", [c for c in BAD_AMOUNTS if c is not None] + [None])
def test_period_sum_raises_for_an_entry_it_cannot_count(cents: Any) -> None:
    led = LedgerContext([entry(cents, 9)])
    with pytest.raises(LedgerAmountError):
        led.period_sum(period="day", anchor="calendar", as_of=at(12), currency="USD")


@pytest.mark.parametrize("currency", [None, 840, ["USD"]])
def test_period_sum_raises_for_an_amount_without_a_readable_currency(currency: Any) -> None:
    led = LedgerContext([entry(50, 9, currency=currency)])
    with pytest.raises(LedgerAmountError):
        led.period_sum(period="day", anchor="calendar", as_of=at(12), currency="USD")


def test_ledger_amount_error_is_a_value_error() -> None:
    # The ledger is the verifier's own data; bad data in it raises ValueError,
    # as a bad timestamp in it already did.
    assert issubclass(LedgerAmountError, ValueError)


def test_an_entry_outside_the_window_is_still_refused_not_skipped() -> None:
    led = LedgerContext([{"issued_at": "2026-02-01T00:00:00Z", "receipt_id": "old",
                          "amount_cents": -10_000, "currency": "USD"}])
    with pytest.raises(LedgerAmountError):
        led.period_sum(period="day", anchor="calendar", as_of=at(12), currency="USD")


@pytest.mark.parametrize("cents", [99.0, -1000, True])
def test_a_bad_prior_entry_makes_the_verdict_indeterminate(cents: Any) -> None:
    v = period(1, [entry(cents, 9)])
    assert (v.status, v.reason) == (INDETERMINATE, "accounting_required")


@pytest.mark.parametrize("bad", [99.0, -1000, "99", [1]])
def test_from_receipts_never_skips_a_receipt_with_an_unreadable_amount(bad: Any) -> None:
    receipts = [receipt(bad, 9)]
    if isinstance(bad, list):  # the amount itself is not an object
        receipts[0]["action"]["amount"] = bad
    lc = LedgerContext.from_receipts(receipts, PERIOD["grant_id"])
    v = verify_grant(PERIOD, act(1), at(12), agent_did=A.did, receipt_id="r-now", ledger_context=lc)
    assert (v.status, v.reason) == (INDETERMINATE, "accounting_required")


def test_a_chain_with_a_bad_ledger_is_indeterminate() -> None:
    parent = grant(sl={"amount_currency": "USD"}, sf={"amount_cents_per_period_max": CAP, "period": "day"})
    child = grant(A, A2, parent, sl={"amount_currency": "USD"},
                  sf={"amount_cents_per_period_max": CAP, "period": "day"})
    rc = {"receipt_id": "r-now", "issuer_did": A2.did, "issued_at": at(12),
          "authority_chain": [child["grant_id"]], "action": act(10)}
    lcs = {child["grant_id"]: LedgerContext([entry(-1000, 9)]), parent["grant_id"]: LedgerContext([])}
    v = verify_authority_chain(rc, {g["grant_id"]: g for g in (parent, child)}, ledger_contexts=lcs)
    assert v.status == INDETERMINATE and v.reason == "accounting_required"


# ── the review's unlimited-spend cases ───────────────────────────────


def test_a_negative_receipt_cannot_offset_later_spend() -> None:
    v = period(1000, [entry(-1000, 11)])
    assert v.status != SATISFIED
    v = period(-1000, [])
    assert v.status != SATISFIED


def test_float_receipts_are_not_skipped_by_the_window_sum() -> None:
    ledger = [entry(99.0, h) for h in range(11)]  # 1,089 cents already spent today
    assert period(99, ledger).status != SATISFIED
    lc = LedgerContext.from_receipts([receipt(99.0, h) for h in range(11)], PERIOD["grant_id"])
    v = verify_grant(PERIOD, act(99), at(12), agent_did=A.did, receipt_id="r-now", ledger_context=lc)
    assert v.status != SATISFIED


def _spend(amounts: list[Any]) -> tuple[list[Any], int]:
    """An agent tries ``amounts`` in turn, one a minute, under the 100/day cap.
    The verifier's ledger is built from every receipt the agent has issued so
    far, admitted or not, because the agent controls its own receipt log.
    Returns the admitted amounts and the money they moved."""
    issued: list[dict[str, Any]] = []
    admitted: list[Any] = []
    for i, cents in enumerate(amounts):
        when = f"{DAY}T10:{i % 60:02d}:{i // 60:02d}Z"
        lc = LedgerContext.from_receipts(issued, PERIOD["grant_id"])
        v = verify_grant(PERIOD, act(cents), when, agent_did=A.did, receipt_id=f"r{i:04d}", ledger_context=lc)
        if v.status == SATISFIED:
            admitted.append(cents)
        issued.append({"receipt_id": f"r{i:04d}", "issued_at": when,
                       "authority_chain": [PERIOD["grant_id"]], "action": act(cents)})
    return admitted, sum(c for c in admitted if isinstance(c, (int, float)) and c > 0)


def test_alternating_minus_and_plus_1000_is_bounded_by_the_cap() -> None:
    admitted, moved = _spend([-1000, 1000] * 10)
    assert admitted == [] and moved == 0


def test_repeated_float_99s_are_bounded_by_the_cap() -> None:
    admitted, moved = _spend([99.0] * 20 + [99] * 5)
    assert moved <= CAP


amounts = st.one_of(
    st.integers(-2000, 2000), st.integers(0, 120),
    st.floats(-2000, 2000, allow_nan=False), st.booleans(), st.none(),
)


@settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(amounts, max_size=25))
def test_no_sequence_of_amounts_moves_more_than_the_cap(seq: list[Any]) -> None:
    admitted, moved = _spend(seq)
    assert moved <= CAP
    # Every admitted amount is minor units, or an action with no amount at all.
    assert all(c is None or (type(c) is int and c >= 0) for c in admitted)


# ── legitimate ledgers are unchanged ─────────────────────────────────


def test_integer_ledgers_sum_as_before() -> None:
    ledger = [entry(40, 9), entry(40, 10), entry(500, 11, currency="EUR"),
              {"issued_at": at(11), "receipt_id": "msg", "amount_cents": None, "currency": None},
              {"issued_at": at(11), "receipt_id": "msg2"}]
    lc = LedgerContext(ledger)
    assert lc.period_sum(period="day", anchor="calendar", as_of=at(12), currency="USD") == 80
    assert period(20, ledger).status == SATISFIED
    v = period(21, ledger)
    assert (v.status, v.reason) == (VIOLATED, "period_cap_exceeded")


def test_from_receipts_skips_receipts_that_carry_no_amount() -> None:
    no_amount = {"receipt_id": "m1", "issued_at": at(9), "authority_chain": [PERIOD["grant_id"]],
                 "action": {"category": "message_sent"}}
    lc = LedgerContext.from_receipts([no_amount, receipt(30, 10)], PERIOD["grant_id"])
    assert lc.period_sum(period="day", anchor="calendar", as_of=at(12), currency="USD") == 30


def test_an_action_with_no_amount_still_counts_as_zero() -> None:
    v = verify_grant(PERIOD, {"category": "purchase"}, at(12), agent_did=A.did, receipt_id="r",
                     ledger_context=LedgerContext([entry(100, 9)]))
    assert v.status == SATISFIED


def test_zero_is_an_amount() -> None:
    assert period(0, [entry(100, 9)]).status == SATISFIED


# ── RFC 3339 instants past year 9999 ─────────────────────────────────

FAR = "9999-12-31T23:59:59-01:00"  # year 10000 in UTC


def test_parse_rfc3339_returns_none_rather_than_overflowing() -> None:
    assert parse_rfc3339(FAR) is None
    assert parse_rfc3339("9999-12-31T23:59:59+01:00") is not None


def test_an_action_timestamp_past_year_9999_is_malformed() -> None:
    v = verify_grant(PER_ACTION, act(1), FAR, agent_did=A.did)
    assert (v.status, v.reason) == (VIOLATED, "malformed")


def test_a_grant_timestamp_past_year_9999_is_malformed() -> None:
    g = dict(PER_ACTION, not_after=FAR)
    v = verify_grant(g, act(1), at(12), agent_did=A.did)
    assert (v.status, v.reason) == (VIOLATED, "malformed")


def test_verifier_data_past_year_9999_raises_value_error() -> None:
    with pytest.raises(ValueError, match="RFC 3339"):
        StaticRevocationList([{"grant_id": "g", "revoked_at": FAR}], fetched_at=at(0))
    with pytest.raises(ValueError, match="RFC 3339"):
        LedgerContext([entry(1, 9) | {"issued_at": FAR}]).period_sum(
            period="day", anchor="calendar", as_of=at(12), currency="USD")
