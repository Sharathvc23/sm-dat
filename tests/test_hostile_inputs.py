"""Every verify function returns a verdict, never raises, for wrong-typed or
hostile values anywhere in a grant, an action or a receipt — fields that
existed before 0.4.0 included (SPEC §5.1 step 1, §8.1.7).

Each field of a fully populated grant (and of the action, and of the receipt) is
replaced in turn by values of every JSON type, an oversized string and a deeply
nested list, and fed to ``verify_grant``, ``check_grant_signatures``,
``check_attenuation`` and the chain walk. Runs with and without the ``pq`` extra;
with it, the grant is a hybrid one.

The guards only turn what used to be an exception into ``VIOLATED(malformed)``;
``test_degenerate_values_that_used_to_verify_still_do`` pins that they reject
nothing that used to be decided.
"""

from __future__ import annotations

import copy
from collections.abc import Iterator
from typing import Any

import pytest
from pq_support import A, A2, P, WHEN, buy, pq_usable
from sm_arp import VerifyResult, build_action

from sm_dat import (
    LedgerContext,
    StaticRevocationList,
    build_grant,
    check_attenuation,
    check_grant_signatures,
    make_dat_verifier,
    sign_grant,
    verify_authority_chain,
    verify_grant,
)


def _deep(n: int) -> Any:
    out: Any = []
    for _ in range(n):
        out = [out]
    return out


HOSTILE: list[Any] = [None, 0, -1, 2**70, 1.5, True, "", "x" * 200_000, [], [{}], {}, {"a": [None]},
                      ["x", {"y": 1}], _deep(3000)]
LIVE = StaticRevocationList([], fetched_at=WHEN)
LEDGER = LedgerContext([])


def _grant() -> dict[str, Any]:
    signer = None
    if pq_usable() is None:
        from sm_signing import SigAlg, load_signer

        signer = load_signer(SigAlg.ML_DSA_65, b"\x31" * 32)
    return sign_grant(P, build_grant(
        grantee_did=A.did, action_categories=["purchase"], not_before="2026-04-01T00:00:00Z",
        not_after="2026-06-30T23:59:59Z", human_summary="Office supplies.",
        stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000,
                   "counterparty_allowlist": ["domain:stationery.example"], "jurisdictions": ["US-MA"]},
        stateful={"amount_cents_per_period_max": 9000, "period": "month"},
        revocation={"revocation_lookup_uri": "https://x.example/r"}), pq_signer=signer)


G = _grant()
ACTION = buy(100)
ACTION["jurisdiction"] = "US-MA"


def _paths(obj: Any, pre: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield (*pre, k)
            yield from _paths(v, (*pre, k))


def _set(obj: Any, path: tuple[str, ...], value: Any) -> Any:
    out = copy.deepcopy(obj)
    target = out
    for k in path[:-1]:
        target = target[k]
    target[path[-1]] = value
    return out


GRANT_PATHS = [p for p in _paths(G) if "signatures" not in p] + [("unknown_member",)]
ACTION_PATHS = list(_paths(ACTION)) + [("unknown_member",)]


@pytest.mark.parametrize("path", GRANT_PATHS, ids=[".".join(p) for p in GRANT_PATHS])
def test_hostile_grant_fields_give_verdicts(path: tuple[str, ...]) -> None:
    child = sign_grant(A, build_grant(
        grantee_did=A2.did, action_categories=["purchase"], not_before="2026-04-01T00:00:00Z",
        not_after="2026-06-30T23:59:59Z", human_summary="sub", parent_grant_id=G["grant_id"],
        stateless={"amount_currency": "USD", "amount_cents_per_action_max": 100,
                   "counterparty_allowlist": ["domain:stationery.example"], "jurisdictions": ["US-MA"]}))
    rc = {"issuer_did": A2.did, "issued_at": WHEN, "receipt_id": "r", "authority_chain": [child["grant_id"]],
          "action": ACTION}
    for value in HOSTILE:
        g = _set(G, path, value)
        for policy in ("classical", "auto", "pq-required"):
            v = verify_grant(g, ACTION, WHEN, agent_did=A.did, ledger_context=LEDGER, revocation_checker=LIVE,
                             pq_policy=policy, pq_key_resolver=None if policy == "classical" else (lambda *a: None))
            assert v.status in ("SATISFIED", "VIOLATED", "INDETERMINATE")
            assert len(v.detail) < 2000
        assert check_grant_signatures(g).status in ("SATISFIED", "VIOLATED")
        assert check_attenuation(child, g).status in ("SATISFIED", "VIOLATED")
        gid = g.get("grant_id") if isinstance(g.get("grant_id"), str) else G["grant_id"]
        v = verify_authority_chain(rc, {gid: g, child["grant_id"]: child}, revocation_checker=LIVE,
                                   ledger_contexts={child["grant_id"]: LEDGER})
        assert v.status in ("SATISFIED", "VIOLATED", "INDETERMINATE")


@pytest.mark.parametrize("path", ACTION_PATHS, ids=[".".join(p) for p in ACTION_PATHS])
def test_hostile_action_fields_give_verdicts(path: tuple[str, ...]) -> None:
    for value in HOSTILE:
        v = verify_grant(G, _set(ACTION, path, value), WHEN, agent_did=A.did, ledger_context=LEDGER,
                         revocation_checker=LIVE)
        assert v.status in ("SATISFIED", "VIOLATED", "INDETERMINATE")


def test_hostile_arguments_and_receipts_give_verdicts() -> None:
    rc = {"issuer_did": A.did, "issued_at": WHEN, "authority_chain": [G["grant_id"]], "action": ACTION}
    peer = LedgerContext([{"issued_at": WHEN, "receipt_id": "q", "amount_cents": 1, "currency": "USD"}])
    for value in HOSTILE:
        for kw in ({"issued_at": value}, {"agent_did": value}, {"action": value}, {"grant": value}):
            args: dict[str, Any] = {"grant": G, "action": ACTION, "issued_at": WHEN, "agent_did": A.did, **kw}
            v = verify_grant(args["grant"], args["action"], args["issued_at"], agent_did=args["agent_did"],
                             ledger_context=LEDGER, revocation_checker=LIVE)
            assert v.status in ("SATISFIED", "VIOLATED", "INDETERMINATE")
        v = verify_grant(G, ACTION, WHEN, agent_did=A.did, receipt_id=value, ledger_context=peer,
                         revocation_checker=LIVE)
        # No receipt_id at all leaves the order against the same-instant peer
        # undefined (SPEC §5.4 O3): INDETERMINATE, not a guessed order.
        assert v.status in (("INDETERMINATE",) if not value else ("SATISFIED", "VIOLATED"))
        for key in ("issuer_did", "issued_at", "authority_chain", "action", "receipt_id"):
            v = verify_authority_chain({**rc, key: value}, {G["grant_id"]: G}, revocation_checker=LIVE,
                                       ledger_contexts={G["grant_id"]: LEDGER})
            assert v.status in ("SATISFIED", "VIOLATED", "INDETERMINATE")
        assert verify_authority_chain(value, {G["grant_id"]: G}).status == "VIOLATED"
        assert verify_authority_chain(rc, value).status == "VIOLATED"


def test_wrong_types_that_used_to_raise_are_malformed() -> None:
    for path, value in [(("scope", "stateless"), ["amount_cents_per_action_max"]),
                        (("scope", "stateless", "amount_cents_per_action_max"), "lots"),
                        (("scope", "stateless", "counterparty_allowlist"), [{"unhashable": 1}]),
                        (("scope", "stateful", "period"), "fortnight"),
                        (("scope", "stateful"), 5)]:
        plain = {k: x for k, x in G.items() if k not in ("signature", "extensions")}
        g = sign_grant(P, _set(plain, path, value))  # validly signed: the scope check is reached
        v = verify_grant(g, ACTION, WHEN, agent_did=A.did, ledger_context=LEDGER, revocation_checker=LIVE)
        assert (v.status, v.reason) == ("VIOLATED", "malformed"), path
    v = verify_grant(G, ["not", "an", "object"], WHEN, agent_did=A.did)  # type: ignore[arg-type]
    assert (v.status, v.reason) == ("VIOLATED", "malformed")


def test_degenerate_values_that_used_to_verify_still_do() -> None:
    """The guards reject nothing 0.3.0 decided: an unknown period_anchor still
    reads as calendar, a string action.amount is ignored when no cap reads it,
    and a non-string receipt_id is fine when no tie needs it."""
    plain = {k: v for k, v in G.items() if k not in ("signature", "extensions")}
    anchor = sign_grant(P, {**plain, "scope": {**plain["scope"], "stateful": {
        "amount_cents_per_period_max": 9000, "period": "month", "period_anchor": "fiscal"}}})
    assert verify_grant(anchor, ACTION, WHEN, agent_did=A.did, ledger_context=LEDGER, revocation_checker=LIVE).ok
    nocap = sign_grant(P, {**plain, "scope": {"action_categories": ["purchase"], "stateless": {}, "stateful": {},
                                              "predicate": None}})
    odd = build_action(category="purchase", human_summary="x")
    odd["amount"] = "junk"
    assert verify_grant(nocap, odd, WHEN, agent_did=A.did, revocation_checker=LIVE).ok
    assert verify_grant(G, ACTION, WHEN, agent_did=A.did, receipt_id=7, ledger_context=LEDGER,  # type: ignore[arg-type]
                        revocation_checker=LIVE).ok


def test_the_bridge_callback_returns_a_failure_instead_of_raising() -> None:
    """sm-arp calls the bridge with whatever DAT and receipt it was given; a
    hostile one is a failed check, never an exception (SPEC §8.1.7)."""
    callback = make_dat_verifier(ledger_contexts={G["grant_id"]: LEDGER}, revocation_checker=LIVE)
    rc = {"principal_did": P.did, "issuer_did": A.did, "issued_at": WHEN, "receipt_id": "r", "action": ACTION}
    assert callback(G, rc).ok  # the well-formed case passes
    for value in HOSTILE:
        for dat, receipt in ((value, rc), (G, value)):
            res = callback(dat, receipt)
            assert isinstance(res, VerifyResult) and not res.ok
            if not isinstance(value, dict):  # an object is a DAT / receipt, just a wrong one
                assert res.detail == "violated:malformed"
        for key in ("issuer_did", "issued_at", "action", "receipt_id", "principal_did"):
            res = callback(G, {**rc, key: value})
            assert isinstance(res, VerifyResult)
        for key in ("grant_id", "grantor_did"):
            res = callback({**G, key: value}, rc)
            assert isinstance(res, VerifyResult) and not res.ok
    for missing in ("action", "issued_at"):
        res = callback(G, {k: v for k, v in rc.items() if k != missing})
        assert (res.ok, res.detail) == (False, "violated:malformed")
    res = callback({**G, "grant_id": ["unhashable"]}, rc)  # used to raise TypeError in the ledger lookup
    assert (res.ok, res.detail) == (False, "violated:malformed")
