"""A grant's ``jurisdictions`` limit reads the ARP receipt's ``jurisdiction.action_locus``.

ARP carries the jurisdiction of an action on the receipt (ARP §8), not inside
``action``, and a current ARP verifier rejects an ``action`` with a member its
schema does not define. These tests use receipts that sm-arp itself accepts.
"""

from __future__ import annotations

import base64

import pytest
from sm_arp import (
    build_action,
    canonical_bytes,
    dat_grant_payload,
    issue_receipt,
    verify_receipt,
)
from sm_arp import verify_authority_chain as arp_verify_authority_chain

from sm_dat import (
    SATISFIED,
    VIOLATED,
    Identity,
    build_grant,
    make_dat_verifier,
    receipt_action_locus,
    sign_grant,
    verify_authority_chain,
    verify_grant,
)

P = Identity.from_seed(b"\x01" * 32)
A = Identity.from_seed(b"\x02" * 32)
WHEN = "2026-04-10T19:00:00Z"

DAT = sign_grant(P, build_grant(
    grantee_did=A.did, action_categories=["purchase"],
    not_before="2026-04-01T00:00:00Z", not_after="2026-06-30T23:59:59Z",
    human_summary="Buy tickets in MA or NY.",
    stateless={"jurisdictions": ["US-MA", "US-NY"]},
))


def _purchase(**extra):
    return build_action(category="purchase", human_summary="tickets", amount_cents=3000,
                        currency="USD", counterparty_label="domain:amctheatres.com", **extra)


def _receipt(locus=None, **action_extra):
    """An ARP receipt citing DAT; ``locus`` goes in ``jurisdiction.action_locus``."""
    rec = issue_receipt(A, principal_did=P.did, issued_at=WHEN, action=_purchase(**action_extra),
                        authority_chain=[DAT["grant_id"]])
    if locus is not None:
        rec = {k: v for k, v in rec.items() if k != "signature"}
        rec["jurisdiction"] = {"action_locus": locus}
        rec["signature"] = base64.b64encode(
            A.sign(canonical_bytes(rec, include_signature=False))).decode("ascii")
    return rec


def _chain(rec):
    return verify_authority_chain(rec, {DAT["grant_id"]: DAT})


def test_receipt_with_action_locus_is_a_valid_arp_receipt():
    assert verify_receipt(_receipt("US-MA")).ok


@pytest.mark.parametrize("locus", ["US-MA", "US-NY"])
def test_action_locus_in_the_set_satisfies(locus):
    v = _chain(_receipt(locus))
    assert (v.status, v.reason) == (SATISFIED, "ok")


def test_action_locus_outside_the_set_is_violated():
    v = _chain(_receipt("US-CA"))
    assert (v.status, v.reason) == (VIOLATED, "jurisdiction_not_allowed")
    assert "US-CA" in v.detail


def test_no_jurisdiction_stated_is_violated():
    v = _chain(_receipt())
    assert (v.status, v.reason) == (VIOLATED, "jurisdiction_not_allowed")


def test_verify_grant_reads_action_locus():
    rec = _receipt("US-NY")
    v = verify_grant(DAT, rec["action"], rec["issued_at"], agent_did=A.did,
                     action_locus=receipt_action_locus(rec))
    assert v.status == SATISFIED
    v = verify_grant(DAT, rec["action"], rec["issued_at"], agent_did=A.did)
    assert (v.status, v.reason) == (VIOLATED, "jurisdiction_not_allowed")


def test_action_member_written_before_arp_rejected_it_is_still_read():
    action = {**_purchase(), "jurisdiction": "US-MA"}
    assert verify_grant(DAT, action, WHEN, agent_did=A.did).status == SATISFIED


@pytest.mark.parametrize(("locus", "legacy"), [("US-CA", "US-MA"), ("US-MA", "US-CA")])
def test_every_stated_jurisdiction_must_be_in_the_set(locus, legacy):
    action = {**_purchase(), "jurisdiction": legacy}
    v = verify_grant(DAT, action, WHEN, agent_did=A.did, action_locus=locus)
    assert (v.status, v.reason) == (VIOLATED, "jurisdiction_not_allowed")
    assert "US-CA" in v.detail


def test_both_stated_and_in_the_set_satisfies():
    action = {**_purchase(), "jurisdiction": "US-NY"}
    assert verify_grant(DAT, action, WHEN, agent_did=A.did, action_locus="US-MA").status == SATISFIED


def test_grant_without_jurisdictions_ignores_the_locus():
    open_dat = sign_grant(P, build_grant(
        grantee_did=A.did, action_categories=["purchase"],
        not_before="2026-04-01T00:00:00Z", not_after="2026-06-30T23:59:59Z",
        human_summary="Buy tickets anywhere."))
    rec = _receipt("US-CA")
    assert verify_grant(open_dat, rec["action"], WHEN, agent_did=A.did,
                        action_locus=receipt_action_locus(rec)).status == SATISFIED


@pytest.mark.parametrize("receipt", [
    {}, {"jurisdiction": None}, {"jurisdiction": "US-MA"}, {"jurisdiction": {}},
    {"jurisdiction": {"principal_residence": "US-MA"}}, None, "receipt",
])
def test_receipt_action_locus_is_none_when_not_stated(receipt):
    assert receipt_action_locus(receipt) is None


def test_receipt_action_locus_returns_what_the_receipt_states():
    assert receipt_action_locus({"jurisdiction": {"action_locus": "GB"}}) == "GB"


def test_arp_bridge_reads_action_locus():
    """Through sm-arp's verify_authority_chain with sm-dat's verifier injected."""
    grant_r = issue_receipt(P, principal_did=P.did, action=build_action(
        category="authority_granted", human_summary="Granted the DAT.",
        machine_payload=dat_grant_payload(DAT)))
    verifier = make_dat_verifier()

    def check(locus):
        rec = issue_receipt(A, principal_did=P.did, issued_at=WHEN,
                            action=_purchase(granted_by_receipt_id=grant_r["receipt_id"]))
        rec = {k: v for k, v in rec.items() if k != "signature"}
        rec["jurisdiction"] = {"action_locus": locus}
        rec["signature"] = base64.b64encode(
            A.sign(canonical_bytes(rec, include_signature=False))).decode("ascii")
        return arp_verify_authority_chain(rec, {grant_r["receipt_id"]: grant_r},
                                          dats={DAT["grant_id"]: DAT}, dat_verifier=verifier)

    assert check("US-MA").ok
    denied = check("US-CA")
    assert not denied.ok and "jurisdiction_not_allowed" in denied.detail
