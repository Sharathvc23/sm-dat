"""Structural tests for verify_authority_chain_trace — the per-node trace
sibling of verify_authority_chain. Behavioral parity with the existing
aggregate is covered separately in tests/test_conformance.py; these tests
only check the new `chains` structure."""

from __future__ import annotations

import json
import pathlib

from pq_support import A, P, WHEN, child_of, receipt, terms

from sm_dat import StaticRevocationList, sign_grant, verify_authority_chain
from sm_dat.verify import verify_authority_chain_trace

VEC = pathlib.Path(__file__).parent.parent / "vectors" / "dat" / "0.1"


def _load(name: str) -> dict:
    return json.loads((VEC / f"{name}.json").read_text())


def test_two_hop_chain_traces_leaf_to_root_with_depths():
    v = _load("25-subdelegation_valid_narrowing")
    grants = {g["grant_id"]: g for g in v["grants"]}

    trace = verify_authority_chain_trace(v["receipt"], grants)

    assert trace.aggregate.status == "SATISFIED"
    assert trace.aggregate.reason == "ok"
    assert len(trace.chains) == 1
    leaf_id = v["receipt"]["authority_chain"][0]
    nodes = trace.chains[0]
    assert [n.grant_id for n in nodes] == [
        leaf_id,
        grants[leaf_id]["delegation"]["parent_grant_id"],
    ]
    assert [n.depth for n in nodes] == [0, 1]
    assert all(n.verdict.status == "SATISFIED" for n in nodes)
    assert all(not n.is_initial_bind for n in nodes)


def test_missing_top_level_grant_still_produces_a_node():
    v = _load("25-subdelegation_valid_narrowing")
    grants = {g["grant_id"]: g for g in v["grants"]}
    receipt = dict(v["receipt"], authority_chain=["dat:does-not-exist"])

    trace = verify_authority_chain_trace(receipt, grants)

    assert trace.aggregate.status == "VIOLATED"
    assert trace.aggregate.reason == "grant_not_found"
    assert len(trace.chains) == 1
    assert len(trace.chains[0]) == 1
    assert trace.chains[0][0].grant_id == "dat:does-not-exist"
    assert trace.chains[0][0].verdict.reason == "grant_not_found"


def test_last_indeterminate_entry_wins_when_no_violation():
    """Matches the original verify_authority_chain's unconditional
    ``pending_ind = verdict`` — with two INDETERMINATE entries and no
    VIOLATED anywhere, the LAST one processed wins, not the first. Uses two
    existing single-grant vectors that share the same action/issuer but
    each independently produce a different INDETERMINATE reason."""
    v22 = _load("22-revocation_no_checker_indeterminate")  # -> revocation_unknown
    v23 = _load("23-predicate_unsupported_indeterminate")  # -> predicate_unsupported
    grants = {v22["grant"]["grant_id"]: v22["grant"], v23["grant"]["grant_id"]: v23["grant"]}
    receipt = {
        "issuer_did": v22["agent_did"],
        "issued_at": v22["issued_at"],
        "action": v22["action"],
        "authority_chain": [v22["grant"]["grant_id"], v23["grant"]["grant_id"]],
    }

    trace = verify_authority_chain_trace(receipt, grants)
    assert trace.aggregate.status == "INDETERMINATE"
    assert trace.aggregate.reason == "predicate_unsupported", "last entry (v23) should win"

    reversed_receipt = dict(receipt, authority_chain=list(reversed(receipt["authority_chain"])))
    reversed_trace = verify_authority_chain_trace(reversed_receipt, grants)
    assert reversed_trace.aggregate.reason == "revocation_unknown", "last entry (v22) should win"


def test_initial_bind_entry_flagged_and_neutral():
    v = _load("32-chain_initial_bind_neutral_real_satisfies")
    grants = {g["grant_id"]: g for g in v["grants"]}

    trace = verify_authority_chain_trace(v["receipt"], grants)

    assert trace.aggregate.status == "SATISFIED"
    assert len(trace.chains) == 2  # one group per authority_chain entry
    bind_group, real_group = trace.chains
    assert bind_group[0].is_initial_bind is True
    assert bind_group[0].verdict.status == "SATISFIED"
    assert real_group[0].is_initial_bind is False


def test_violation_in_first_entry_does_not_suppress_second_entrys_nodes():
    v = _load("30-multigrant_one_violated")
    grants = {g["grant_id"]: g for g in v["grants"]}
    cap_5000_id, cap_4000_id = v["receipt"]["authority_chain"]  # order in vector 30

    # Reverse the order: the violating grant (cap 4000, action is 4500) now
    # comes FIRST. Under the old short-circuiting verify_authority_chain,
    # this would return VIOLATED immediately and the second grant would
    # never be looked at.
    receipt = dict(v["receipt"], authority_chain=[cap_4000_id, cap_5000_id])

    trace = verify_authority_chain_trace(receipt, grants)

    assert trace.aggregate.status == "VIOLATED"
    assert trace.aggregate.reason == "amount_cap_exceeded"
    assert len(trace.chains) == 2, "both entries must be recorded, not just the first"
    assert trace.chains[0][0].grant_id == cap_4000_id
    assert trace.chains[0][0].verdict.status == "VIOLATED"
    assert trace.chains[1][0].grant_id == cap_5000_id
    assert trace.chains[1][0].verdict.status == "SATISFIED", (
        "the second grant is fully evaluated even though the first entry violated"
    )


def test_malformed_grant_after_a_violation_does_not_raise():
    """Found in the final whole-branch review: walking every entry (added so
    a violation in one entry doesn't hide the next entry's node) means a
    grant the pre-refactor function's short-circuit would never have reached
    can now be reached — including a sufficiently malformed one. This must
    degrade to a VIOLATED node, never raise. Since 0.3.0 the walk validates
    each grant's structure up front, so a non-object ``delegation`` is the
    spec'd ``VIOLATED(malformed)`` with the defect named in ``detail`` — the
    ``malformed_grant`` catch-all remains only for defects the structural
    check cannot name."""
    v = _load("30-multigrant_one_violated")
    grants = {g["grant_id"]: g for g in v["grants"]}
    cap_5000_id, cap_4000_id = v["receipt"]["authority_chain"]
    grants[cap_5000_id] = dict(grants[cap_5000_id], delegation="not-a-dict")

    # cap_4000 (violates, amount 4500 > 4000) first, malformed cap_5000 second.
    receipt = dict(v["receipt"], authority_chain=[cap_4000_id, cap_5000_id])

    trace = verify_authority_chain_trace(receipt, grants)  # must not raise

    assert len(trace.chains) == 2
    assert trace.chains[1][0].grant_id == cap_5000_id
    assert trace.chains[1][0].verdict.status == "VIOLATED"
    assert trace.chains[1][0].verdict.reason == "malformed"
    assert "delegation" in trace.chains[1][0].verdict.detail
    # Aggregate still matches what the pre-refactor short-circuiting
    # function would have returned: it never would have reached the
    # malformed second entry, having already returned at the first.
    assert trace.aggregate.status == "VIOLATED"
    assert trace.aggregate.reason == "amount_cap_exceeded"


def test_non_list_authority_chain_does_not_raise():
    """A pre-existing gap (present since before this module's Task 1),
    closed because it's now reachable through sm-lineage's untrusted-receipt
    entry point: a truthy non-list authority_chain (e.g. an int) bypassed
    the old `... or []` idiom entirely and crashed the `for gid in chain`
    loop. Must degrade to an empty chain instead."""
    v = _load("25-subdelegation_valid_narrowing")
    grants = {g["grant_id"]: g for g in v["grants"]}
    receipt = dict(v["receipt"], authority_chain=5)

    trace = verify_authority_chain_trace(receipt, grants)  # must not raise

    assert trace.chains == []
    assert trace.aggregate.status == "VIOLATED"
    assert trace.aggregate.reason == "no_authority_chain"


# --- a grant is only used under its own grant_id ------------------------------
# SPEC §6.2: the leaf and every ancestor must carry, as its own grant_id, the id
# it was looked up under. Built with the shared helpers; no pq extra needed.


def _revocable_root():
    root = sign_grant(P, terms(revocation={"revocation_lookup_uri": "https://x.example/r"}))
    revoked = StaticRevocationList([{"grant_id": root["grant_id"], "revoked_at": "2026-04-09T00:00:00Z"}],
                                   fetched_at=WHEN)
    live = StaticRevocationList([], fetched_at=WHEN)
    return root, revoked, live


def test_an_ancestor_supplied_under_another_id_is_grant_id_mismatch():
    root, revoked, live = _revocable_root()
    alias = "dat:example:invented"
    honest = child_of(root)
    aliased = child_of(root, parent_grant_id=alias)

    # The honest chain is decided by the revocation list.
    rc = receipt(honest)
    gs = {root["grant_id"]: root, honest["grant_id"]: honest}
    assert verify_authority_chain_trace(rc, gs, revocation_checker=revoked).aggregate.reason == "ancestor_revoked"
    assert verify_authority_chain_trace(rc, gs, revocation_checker=live).aggregate.ok

    # The same parent under an id it does not carry is refused, revoked or not.
    rc = receipt(aliased)
    gs = {alias: root, aliased["grant_id"]: aliased}
    for checker in (revoked, live):
        trace = verify_authority_chain_trace(rc, gs, revocation_checker=checker)
        assert (trace.aggregate.status, trace.aggregate.reason) == ("VIOLATED", "grant_id_mismatch")
        leaf, anc = trace.chains[0]
        assert (anc.grant_id, anc.depth, anc.verdict.reason) == (alias, 1, "grant_id_mismatch")
        assert root["grant_id"] in anc.verdict.detail
        assert leaf.verdict.reason == "not_evaluated"
    # Also supplying the parent under its own id does not help: the child names the alias.
    gs[root["grant_id"]] = root
    assert verify_authority_chain_trace(rc, gs, revocation_checker=live).aggregate.reason == "grant_id_mismatch"


def test_an_authority_chain_entry_supplied_under_another_id_is_grant_id_mismatch():
    root, revoked, live = _revocable_root()
    alias = "dat:example:invented"
    rc = dict(receipt(root, A), authority_chain=[alias])
    for checker in (revoked, live):
        trace = verify_authority_chain_trace(rc, {alias: root}, revocation_checker=checker)
        assert (trace.aggregate.status, trace.aggregate.reason) == ("VIOLATED", "grant_id_mismatch")
        assert [(n.grant_id, n.verdict.reason) for n in trace.chains[0]] == [(alias, "grant_id_mismatch")]
        assert verify_authority_chain(rc, {alias: root}, revocation_checker=checker).reason == "grant_id_mismatch"
    # One entry presented under another id fails the whole receipt, even next to a good one.
    other = sign_grant(P, terms())
    rc2 = dict(rc, authority_chain=[other["grant_id"], alias])
    v = verify_authority_chain(rc2, {other["grant_id"]: other, alias: root}, revocation_checker=live)
    assert (v.status, v.reason) == ("VIOLATED", "grant_id_mismatch")
    # Under its own id the same grant is decided as usual.
    rc3 = dict(rc, authority_chain=[root["grant_id"]])
    assert verify_authority_chain(rc3, {root["grant_id"]: root}, revocation_checker=live).ok
    assert verify_authority_chain(rc3, {root["grant_id"]: root}, revocation_checker=revoked).reason == "revoked"
