"""Property test of the attenuation invariant (SPEC §6): a child can never hold
authority its parent lacks.

Parent and child scopes are drawn over every dimension the verifier knows
(categories, per-action cap, currency, counterparty allowlist, jurisdictions,
per-period cap with period and anchor, predicate, validity window, max_depth),
the child either independently or as a perturbed copy of the parent. Whenever a
receipt is SATISFIED through the child (or a grandchild), the parent (and the
root) presented directly by its own grantee, for the same action at the same
instant and with the same ledger history, MUST be SATISFIED too.

Before 0.4.2 this found three counterexamples: a child that dropped the parent's
counterparty allowlist or jurisdictions, and a per-period cap over a shorter or
differently anchored window.
"""

from __future__ import annotations

import base64
import os
from datetime import datetime, timedelta, timezone

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sm_arp import Identity, build_action, canonical_bytes, issue_receipt, verify_receipt

from sm_dat import (
    SATISFIED,
    build_grant,
    receipt_action_locus,
    sign_grant,
    verify_authority_chain,
    verify_grant,
)
from sm_dat.ledger import LedgerContext

EXAMPLES = int(os.environ.get("SM_DAT_PROPERTY_EXAMPLES", "1000"))
P, A, B, C = (Identity.from_seed(bytes([i]) * 32) for i in (1, 2, 3, 4))
CATS = ["purchase", "message_sent", "data_shared"]; CUR = ["USD", "EUR"]
CPS = ["domain:a.example", "domain:b.example", "domain:c.example"]; JUR = ["US-CA", "US-NY", "GB-LND"]
T0 = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)
def iso(dt): return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
offs = st.integers(-40 * 24, 40 * 24).map(lambda h: T0 + timedelta(hours=h))
def sub(xs, nonempty=False): return st.lists(st.sampled_from(xs), unique=True, min_size=1 if nonempty else 0)
@st.composite
def scope(draw):
    sl, sf = {}, {}
    if draw(st.booleans()): sl["amount_cents_per_action_max"] = draw(st.integers(0, 300))
    if draw(st.booleans()): sl["amount_currency"] = draw(st.sampled_from(CUR))
    if draw(st.booleans()): sl["counterparty_allowlist"] = draw(sub(CPS))
    if draw(st.booleans()): sl["jurisdictions"] = draw(sub(JUR))
    if draw(st.booleans()):
        sf = {"amount_cents_per_period_max": draw(st.integers(0, 300)), "period": draw(st.sampled_from(["day", "week", "month"]))}
        a = draw(st.sampled_from([None, "calendar", "rolling"]))
        if a: sf["period_anchor"] = a
    pred = draw(st.sampled_from([None, "max:50", "max:150"]))
    nb, na = sorted([draw(offs), draw(offs)])
    if draw(st.booleans()): nb, na = T0 - timedelta(days=60), T0 + timedelta(days=60)
    return {"cats": draw(sub(CATS, True)), "stateless": sl, "stateful": sf, "predicate": pred, "nb": iso(nb), "na": iso(na),
            "max_depth": draw(st.integers(0, 3))}
@st.composite
def narrowed(draw, parent):
    """A child that starts as a copy of the parent and is randomly perturbed."""
    c = {k: (dict(v) if isinstance(v, dict) else v) for k, v in parent.items()}
    c["cats"] = draw(st.lists(st.sampled_from(parent["cats"]), unique=True, min_size=1))
    for dim in ("amount_cents_per_action_max", "amount_currency", "counterparty_allowlist", "jurisdictions"):
        r = draw(st.integers(0, 3))
        if r == 0: c["stateless"].pop(dim, None)
        elif r == 1: c["stateless"][dim] = draw({"amount_cents_per_action_max": st.integers(0, 300), "amount_currency": st.sampled_from(CUR),
                                                  "counterparty_allowlist": sub(CPS), "jurisdictions": sub(JUR)}[dim])
    r = draw(st.integers(0, 4))
    if r == 0: c["stateful"] = {}
    elif r == 1 and c["stateful"]: c["stateful"]["period"] = draw(st.sampled_from(["day", "week", "month"]))
    elif r == 2 and c["stateful"]: c["stateful"]["period_anchor"] = draw(st.sampled_from(["calendar", "rolling"]))
    elif r == 3 and c["stateful"]: c["stateful"]["amount_cents_per_period_max"] = draw(st.integers(0, 300))
    if draw(st.booleans()): c["predicate"] = draw(st.sampled_from([None, "max:50", "max:150"]))
    if draw(st.booleans()): c["max_depth"] = draw(st.integers(0, 3))
    return c
def make(signer, grantee, s, parent_id=None):
    return sign_grant(signer, build_grant(grantee_did=grantee.did, action_categories=s["cats"], not_after=s["na"], not_before=s["nb"],
        human_summary="x", stateless=s["stateless"], stateful=s["stateful"], predicate=s["predicate"], parent_grant_id=parent_id, max_depth=s["max_depth"]))
@st.composite
def action(draw, leaf):
    """Mostly an action the leaf scope admits on its own terms, so SATISFIED is common."""
    sl = leaf["stateless"]
    kw = {"category": draw(st.sampled_from(leaf["cats"] if draw(st.integers(0, 4)) else CATS)), "human_summary": "Did it."}
    if draw(st.integers(0, 3)):
        kw["amount_cents"] = draw(st.integers(0, 200))
        kw["currency"] = sl.get("amount_currency") if (sl.get("amount_currency") and draw(st.integers(0, 3))) else draw(st.sampled_from(CUR))
    if draw(st.integers(0, 3)):
        kw["counterparty_label"] = draw(st.sampled_from(sl["counterparty_allowlist"] if sl.get("counterparty_allowlist") and draw(st.integers(0, 3)) else CPS))
    jur = draw(st.sampled_from(sl["jurisdictions"] if sl.get("jurisdictions") and draw(st.integers(0, 3)) else [None, *JUR]))
    nb = datetime.strptime(leaf["nb"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    na = datetime.strptime(leaf["na"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    hours = int((na - nb).total_seconds() // 3600)
    t = nb + timedelta(hours=draw(st.integers(0, hours))) if draw(st.integers(0, 4)) else draw(offs)
    return kw, jur, t
ledger = st.lists(st.fixed_dictionaries({"issued_at": offs.map(iso), "receipt_id": st.text("abc", min_size=1, max_size=3),
                                         "amount_cents": st.integers(0, 200), "currency": st.sampled_from(CUR)}), max_size=6)
def evaluator(pred, grant, act):
    amt = act.get("amount") or {}
    return isinstance(amt.get("cents"), int) and amt["cents"] <= int(pred.split(":")[1])
def with_action_locus(signer, rec, locus):
    """ARP carries the jurisdiction on the receipt (jurisdiction.action_locus), not in
    the action. issue_receipt takes no jurisdiction, so add it and sign again."""
    rec = {k: v for k, v in rec.items() if k != "signature"}
    rec["jurisdiction"] = {"action_locus": locus}
    rec["signature"] = base64.b64encode(signer.sign(canonical_bytes(rec, include_signature=False))).decode()
    assert verify_receipt(rec).ok
    return rec
def run_chain(grants, leaf, actor, kw, jur, t, hist):
    rec = issue_receipt(actor, principal_did=P.did, issued_at=iso(t), action=build_action(**kw),
                        authority_chain=[leaf["grant_id"]])
    if jur: rec = with_action_locus(actor, rec, jur)
    led = {g["grant_id"]: LedgerContext(hist) for g in grants}
    return rec, verify_authority_chain(rec, {g["grant_id"]: g for g in grants}, ledger_contexts=led, predicate_evaluator=evaluator)
def alone(g, agent, rec, hist):
    return verify_grant(g, rec["action"], rec["issued_at"], agent_did=agent.did, receipt_id=rec["receipt_id"],
                        action_locus=receipt_action_locus(rec), ledger_context=LedgerContext(hist),
                        predicate_evaluator=evaluator)
cfg = settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=list(HealthCheck), derandomize=True, database=None)
@cfg
@given(data=st.data())
def test_child_never_holds_authority_its_parent_lacks(data):
    ps = data.draw(scope())
    cs = data.draw(st.one_of(scope(), narrowed(ps)))
    parent = make(P, A, ps); child = make(A, B, cs, parent["grant_id"])
    kw, jur, t = data.draw(action(cs)); hist = data.draw(ledger)
    rec, v = run_chain([parent, child], child, B, kw, jur, t, hist)
    if v.status == SATISFIED:
        pv = alone(parent, A, rec, hist)
        assert pv.status == SATISFIED, f"child authorizes what parent does not: parent={pv.reason}\nparent={ps}\nchild={cs}\naction={kw} {jur} {t}\nledger={hist}"
@cfg
@given(data=st.data())
def test_leaf_never_holds_authority_an_ancestor_lacks(data):
    rs = data.draw(scope()); ms = data.draw(narrowed(rs)); ls = data.draw(narrowed(ms))
    root = make(P, A, rs); mid = make(A, B, ms, root["grant_id"]); leaf = make(B, C, ls, mid["grant_id"])
    kw, jur, t = data.draw(action(ls)); hist = data.draw(ledger)
    rec, v = run_chain([root, mid, leaf], leaf, C, kw, jur, t, hist)
    if v.status == SATISFIED:
        for g, agent in ((root, A), (mid, B)):
            gv = alone(g, agent, rec, hist)
            if g is mid and gv.reason == "root_grantor_unresolved": continue
            assert gv.status == SATISFIED, f"leaf authorizes what an ancestor does not: {gv.reason}\nroot={rs}\nmid={ms}\nleaf={ls}\naction={kw} {jur} {t}\nledger={hist}"
