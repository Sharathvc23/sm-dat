"""Edges found by the 2026-12 verification pass: attenuation dimensions that a
child could drop, the grant currency, the order of same-instant receipts, the
RFC 3339 grammar, time-zone independence of verifier-supplied data, and grantor
keys that identify nobody."""

from __future__ import annotations

import base64
import os
import time
from typing import Any

import base58
import pytest
from sm_arp import build_action

from sm_dat import (
    Identity, StaticRevocationList, build_grant, check_attenuation, parse_rfc3339, sign_grant,
    verify_authority_chain, verify_grant, verify_grant_signature,
)
from sm_dat.grant import ed25519_key_problem
from sm_dat.ledger import LedgerContext

P = Identity.from_seed(b"\x11" * 32)
A = Identity.from_seed(b"\x12" * 32)
A2 = Identity.from_seed(b"\x13" * 32)
NB, NA, WHEN = "2026-04-01T00:00:00Z", "2026-06-30T23:59:59Z", "2026-04-10T19:00:00Z"


def grant(signer: Identity, grantee: Identity, parent: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
    return sign_grant(signer, build_grant(
        grantee_did=grantee.did, action_categories=kw.pop("cats", ["purchase"]), not_before=NB, not_after=NA,
        human_summary="g", parent_grant_id=parent["grant_id"] if parent else None, **kw))


def action(**kw: Any) -> dict[str, Any]:
    jur = kw.pop("jurisdiction", None)
    a = build_action(category="purchase", human_summary="Bought.", **kw)
    if jur:
        a["jurisdiction"] = jur
    return a


def chain(parent: dict[str, Any], child: dict[str, Any], act: dict[str, Any], **kw: Any) -> str:
    rc = {"issuer_did": A2.did, "issued_at": WHEN, "receipt_id": "r1",
          "authority_chain": [child["grant_id"]], "action": act}
    return verify_authority_chain(rc, {g["grant_id"]: g for g in (parent, child)}, **kw).reason


# ── attenuation: a dimension the parent restricts stays restricted ───


@pytest.mark.parametrize("dim,value,act_kw", [
    ("counterparty_allowlist", ["domain:a.example"], {"counterparty_label": "domain:b.example"}),
    ("jurisdictions", ["US-CA"], {"jurisdiction": "US-TX"}),
])
@pytest.mark.parametrize("child_value", [None, []])
def test_child_cannot_drop_or_empty_a_list_the_parent_sets(
    dim: str, value: list[str], act_kw: dict[str, Any], child_value: list[str] | None,
) -> None:
    parent = grant(P, A, stateless={dim: value})
    child = grant(A, A2, parent, stateless={} if child_value is None else {dim: child_value})
    att = check_attenuation(child, parent)
    assert (att.status, att.reason) == ("VIOLATED", "attenuation_breach")
    assert chain(parent, child, action(**act_kw)) == "attenuation_breach"
    narrower = grant(A, A2, parent, stateless={dim: value})
    assert check_attenuation(narrower, parent).ok


@pytest.mark.parametrize("child_sf", [
    {"amount_cents_per_period_max": 100, "period": "day"},              # shorter window
    {"amount_cents_per_period_max": 100, "period": "month", "period_anchor": "calendar"},
    {"amount_cents_per_period_max": 101, "period": "month", "period_anchor": "rolling"},
    {},
])
def test_child_period_cap_must_use_the_parents_window(child_sf: dict[str, Any]) -> None:
    parent = grant(P, A, stateful={"amount_cents_per_period_max": 100, "period": "month", "period_anchor": "rolling"})
    child = grant(A, A2, parent, stateful=child_sf)
    assert check_attenuation(child, parent).reason == "attenuation_breach"


def test_same_window_and_lower_cap_is_narrower() -> None:
    parent = grant(P, A, stateful={"amount_cents_per_period_max": 100, "period": "month"})
    child = grant(A, A2, parent, stateful={"amount_cents_per_period_max": 100, "period": "month",
                                           "period_anchor": "calendar"})
    assert check_attenuation(child, parent).ok  # absent anchor means calendar


def test_parent_month_cap_is_not_bypassed_by_a_daily_child() -> None:
    """The counterexample: 90 spent earlier this month, 50 now."""
    parent = grant(P, A, stateless={"amount_currency": "USD"},
                   stateful={"amount_cents_per_period_max": 100, "period": "month"})
    child = grant(A, A2, parent, stateless={"amount_currency": "USD"},
                  stateful={"amount_cents_per_period_max": 100, "period": "day"})
    hist = [{"issued_at": "2026-04-02T10:00:00Z", "receipt_id": "p", "amount_cents": 90, "currency": "USD"}]
    led = {child["grant_id"]: LedgerContext(hist), parent["grant_id"]: LedgerContext(hist)}
    assert chain(parent, child, action(amount_cents=50, currency="USD"), ledger_contexts=led) == "attenuation_breach"


# ── one currency per grant ──────────────────────────────────────────


def test_amount_in_another_currency_is_not_bounded_by_the_period_cap() -> None:
    g = grant(P, A, stateless={"amount_currency": "USD"},
              stateful={"amount_cents_per_period_max": 100, "period": "month"})
    hist = [{"issued_at": "2026-04-02T10:00:00Z", "receipt_id": "p", "amount_cents": 100, "currency": "EUR"}]
    v = verify_grant(g, action(amount_cents=100, currency="EUR"), WHEN, agent_did=A.did, receipt_id="r",
                     ledger_context=LedgerContext(hist))
    assert (v.status, v.reason) == ("VIOLATED", "amount_currency_mismatch")
    ok = verify_grant(g, action(amount_cents=100, currency="USD"), WHEN, agent_did=A.did, receipt_id="r",
                      ledger_context=LedgerContext([]))
    assert ok.ok
    no_amount = verify_grant(grant(P, A, stateless={"amount_currency": "USD"}), action(), WHEN, agent_did=A.did)
    assert no_amount.ok


# ── the total order needs the action's receipt_id ───────────────────


def test_missing_receipt_id_with_a_same_instant_peer_is_indeterminate() -> None:
    g = grant(P, A, stateless={"amount_currency": "USD"},
              stateful={"amount_cents_per_period_max": 100, "period": "day"})
    peer = LedgerContext([{"issued_at": WHEN, "receipt_id": "q", "amount_cents": 60, "currency": "USD"}])
    act = action(amount_cents=60, currency="USD")
    v = verify_grant(g, act, WHEN, agent_did=A.did, ledger_context=peer)
    assert (v.status, v.reason) == ("INDETERMINATE", "accounting_required")
    assert verify_grant(g, act, WHEN, agent_did=A.did, receipt_id="z", ledger_context=peer).reason == (
        "period_cap_exceeded")
    assert verify_grant(g, act, WHEN, agent_did=A.did, receipt_id="a", ledger_context=peer).ok
    other = LedgerContext([{"issued_at": "2026-04-10T18:59:59Z", "receipt_id": "q", "amount_cents": 60,
                            "currency": "USD"}])
    assert verify_grant(g, act, WHEN, agent_did=A.did, ledger_context=other).reason == "period_cap_exceeded"


# ── RFC 3339 ────────────────────────────────────────────────────────


@pytest.mark.parametrize("ts", [
    "20260410T190000Z", "2026-04-10 19:00:00Z", "2026-04-10T19:00Z", "2026-W15-5T19:00:00Z",
    "2026-04-10T19:00:00+05", "2026-04-10T19:00:00,5Z", "2026-04-10T19:00:00", "2016-12-31T23:59:60Z",
])
def test_timestamps_that_are_not_rfc3339_are_refused(ts: str) -> None:
    assert parse_rfc3339(ts) is None
    g = grant(P, A)
    assert verify_grant(g, action(), ts, agent_did=A.did).reason == "malformed"
    with pytest.raises(ValueError):
        build_grant(grantee_did=A.did, action_categories=["purchase"], not_after=ts, human_summary="x",
                    not_before=NB)


@pytest.mark.parametrize("ts", ["2026-04-10T19:00:00Z", "2026-04-10T21:00:00+02:00", "2026-04-10T19:00:00.5Z"])
def test_rfc3339_forms_are_accepted(ts: str) -> None:
    assert parse_rfc3339(ts) is not None


def test_grant_window_is_inclusive_at_both_ends() -> None:
    g = grant(P, A)
    for ts, reason in [(NB, "ok"), (NA, "ok"), ("2026-03-31T23:59:59Z", "not_yet_valid"),
                       ("2026-06-30T23:59:59.000001Z", "expired")]:
        assert verify_grant(g, action(), ts, agent_did=A.did).reason == reason


# ── verifier-supplied data does not depend on the local time zone ───


@pytest.mark.parametrize("bad", ["2026-04-10T12:00:00", "20260410T120000Z"])
def test_naive_or_iso8601_ledger_and_revocation_timestamps_raise(bad: str) -> None:
    with pytest.raises(ValueError, match="RFC 3339"):
        StaticRevocationList([{"grant_id": "g", "revoked_at": bad}], fetched_at="2026-04-10T00:00:00Z")
    with pytest.raises(ValueError, match="RFC 3339"):
        StaticRevocationList([], fetched_at=bad)
    led = LedgerContext([{"issued_at": bad, "receipt_id": "x", "amount_cents": 1, "currency": "USD"}])
    with pytest.raises(ValueError, match="RFC 3339"):
        led.period_sum(period="day", anchor="calendar", as_of=WHEN, currency="USD")


def test_revocation_verdict_is_the_same_in_every_time_zone() -> None:
    old = os.environ.get("TZ")
    results = set()
    try:
        for tz in ("UTC", "America/Los_Angeles", "Asia/Tokyo"):
            os.environ["TZ"] = tz
            time.tzset()
            rl = StaticRevocationList([{"grant_id": "g", "revoked_at": "2026-04-10T12:00:00+00:00"}],
                                      fetched_at="2026-04-10T00:00:00Z")
            results.add((rl("g", "2026-04-10T15:00:00Z"), rl("g", "2026-04-10T11:59:59Z")))
    finally:
        if old is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old
        time.tzset()
    assert results == {(True, False)}


def test_revocation_boundaries() -> None:
    rl = StaticRevocationList([{"grant_id": "g", "revoked_at": "2026-04-10T00:30:00Z"}],
                              fetched_at="2026-04-10T00:00:00Z", max_age_seconds=3600)
    assert rl("g", "2026-04-10T00:30:00Z") is True       # revoked_at == issued_at: revoked
    assert rl("g", "2026-04-10T00:29:59Z") is False
    assert rl("x", "2026-04-10T01:00:00Z") is False      # list age == max: still fresh
    assert rl("x", "2026-04-10T01:00:01Z") is None       # older: unknown


# ── grantor keys that identify nobody ───────────────────────────────

_SMALL_ORDER = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "0000000000000000000000000000000000000000000000000000000000000080",
]


@pytest.mark.parametrize("key_hex", _SMALL_ORDER)
def test_constant_signature_under_a_small_order_grantor_key_verifies_nothing(key_hex: str) -> None:
    key = bytes.fromhex(key_hex)
    assert ed25519_key_problem(key) is not None
    did = "did:key:z" + base58.b58encode(b"\xed\x01" + key).decode()
    for i in range(20):
        g = build_grant(grantee_did=A.did, action_categories=["purchase"], not_after=NA, not_before=NB,
                        human_summary=f"anything {os.urandom(4).hex()}", grantor_did=did, grant_id=f"g{i}")
        g["signature"] = base64.b64encode((1).to_bytes(32, "little") + bytes(32)).decode()
        assert verify_grant_signature(g) is False


def test_non_canonical_keys_and_real_keys() -> None:
    p = 2**255 - 19
    for y in range(p, 2**255):
        assert ed25519_key_problem(y.to_bytes(32, "little")) is not None
    for seed in range(50):
        pub = Identity.from_seed(bytes([seed]) * 32)
        assert ed25519_key_problem(base58.b58decode(pub.did[9:])[2:]) is None


def test_signature_must_be_canonical_base64() -> None:
    g = grant(P, A)
    s = g["signature"]
    assert verify_grant_signature(g)
    for bad in (s[:20] + "\n" + s[20:], s[:20] + "!" + s[20:], s.rstrip("=")):
        assert verify_grant_signature({**g, "signature": bad}) is False


# ── boundaries (each pinned by a mutation that otherwise survived) ──


def test_category_order_does_not_matter_and_extra_category_breaches() -> None:
    parent = grant(P, A, cats=["purchase", "message_sent"])
    assert check_attenuation(grant(A, A2, parent, cats=["message_sent", "purchase"]), parent).ok
    assert check_attenuation(grant(A, A2, parent, cats=["purchase", "data_shared"]), parent).reason == (
        "attenuation_breach")


def _child_window(parent: dict[str, Any], nb: str, na: str, **kw: Any) -> dict[str, Any]:
    return sign_grant(A, build_grant(grantee_did=A2.did, action_categories=["purchase"], not_before=nb,
                                     not_after=na, human_summary="c", parent_grant_id=parent["grant_id"], **kw))


def test_child_window_edges_are_exact() -> None:
    parent = grant(P, A)
    assert check_attenuation(_child_window(parent, NB, NA), parent).ok
    assert check_attenuation(_child_window(parent, "2026-03-31T23:59:59Z", NA), parent).reason == "attenuation_breach"
    assert check_attenuation(_child_window(parent, NB, "2026-07-01T00:00:00Z"), parent).reason == "attenuation_breach"


def test_max_depth_may_equal_but_not_exceed_the_parent() -> None:
    parent = grant(P, A, max_depth=2)
    assert check_attenuation(grant(A, A2, parent, max_depth=2), parent).ok
    assert check_attenuation(grant(A, A2, parent, max_depth=3), parent).reason == "attenuation_breach"


def test_ancestor_expiry_edge() -> None:
    parent = sign_grant(P, build_grant(grantee_did=A.did, action_categories=["purchase"], not_before=NB,
                                       not_after=WHEN, human_summary="p"))
    child = _child_window(parent, NB, WHEN)
    rc = {"issuer_did": A2.did, "receipt_id": "r", "authority_chain": [child["grant_id"]], "action": action()}
    grants = {g["grant_id"]: g for g in (parent, child)}
    assert verify_authority_chain({**rc, "issued_at": WHEN}, grants).ok
    late = verify_authority_chain({**rc, "issued_at": "2026-04-10T19:00:00.000001Z"}, grants)
    assert late.reason == "ancestor_expired"  # ancestors are checked before the leaf


def test_per_action_cap_is_inclusive() -> None:
    g = grant(P, A, stateless={"amount_currency": "USD", "amount_cents_per_action_max": 100})
    assert verify_grant(g, action(amount_cents=100, currency="USD"), WHEN, agent_did=A.did).ok
    assert verify_grant(g, action(amount_cents=101, currency="USD"), WHEN, agent_did=A.did).reason == (
        "amount_cap_exceeded")


def _sum(entries: list[tuple[str, str]], as_of: str, period: str, anchor: str, rid: str = "m") -> int:
    led = LedgerContext([{"issued_at": t, "receipt_id": r, "amount_cents": 1, "currency": "USD"} for t, r in entries])
    return led.period_sum(period=period, anchor=anchor, as_of=as_of, currency="USD", as_of_receipt_id=rid)


def test_window_starts_are_inclusive_and_exact() -> None:
    as_of = "2026-04-15T12:00:00Z"  # a Wednesday
    # rolling: [as_of - period, as_of]
    assert _sum([("2026-04-14T12:00:00Z", "a")], as_of, "day", "rolling") == 1
    assert _sum([("2026-04-14T11:59:59Z", "a")], as_of, "day", "rolling") == 0
    assert _sum([("2026-03-16T12:00:00Z", "a")], as_of, "month", "rolling") == 1  # 30 days
    assert _sum([("2026-03-16T11:59:59Z", "a")], as_of, "month", "rolling") == 0
    # calendar, UTC: day from midnight, week from Monday, month from the 1st
    assert _sum([("2026-04-15T00:00:00Z", "a"), ("2026-04-14T23:59:59Z", "a")], as_of, "day", "calendar") == 1
    assert _sum([("2026-04-13T00:00:00Z", "a"), ("2026-04-12T23:59:59Z", "a")], as_of, "week", "calendar") == 1
    assert _sum([("2026-04-01T00:00:00Z", "a"), ("2026-03-31T23:59:59Z", "a")], as_of, "month", "calendar") == 1


def test_total_order_tiebreak_is_strict() -> None:
    as_of = "2026-04-15T12:00:00Z"
    assert _sum([(as_of, "a")], as_of, "day", "calendar", rid="m") == 1
    assert _sum([(as_of, "m")], as_of, "day", "calendar", rid="m") == 0  # the action itself
    assert _sum([(as_of, "z")], as_of, "day", "calendar", rid="m") == 0
