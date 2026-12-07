"""Replay the post-quantum profile corpus (``vectors/dat/0.1-pq-signatures/``).

Each vector states two things (SPEC §12.1):

* ``expect`` — what a ``dat/0.1`` verifier WITHOUT the profile reports. sm-dat
  0.3.0 from PyPI is replayed against it in CI (``vectors/_replay_released.py``);
  here it is checked with ``pq_policy="classical"``, which must agree.
* ``expected_pq`` — what a verifier WITH the profile reports, per policy, in the
  vector's base configuration and in each ``pq_variants`` configuration.

The legacy expectation needs nothing but the library. The profile expectations
need the ``pq`` extra.
"""

from __future__ import annotations

import pathlib
from typing import Any, cast

import pytest
from pq_support import PLAIN_VECTORS, PQ_VECTORS, keys_resolver, load, require_pq

from sm_dat import LedgerContext, Verdict, verify_authority_chain, verify_grant

pytestmark = pytest.mark.skipif(not PQ_VECTORS, reason="no post-quantum vectors")


def run(v: dict[str, Any], **pq: Any) -> Verdict:
    if v["kind"] == "grant":
        ledger = LedgerContext.from_receipts(v["ledger"], v["grant"]["grant_id"]) if v.get("ledger") else None
        return verify_grant(v["grant"], v["action"], v["issued_at"], agent_did=v.get("agent_did"),
                            receipt_id=v.get("receipt_id", ""), ledger_context=ledger, **pq)
    grants = {g["grant_id"]: g for g in v["grants"]}
    return verify_authority_chain(v["receipt"], grants, **pq)


def configurations(v: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    base: dict[str, Any] = {"expected_pq": v["expected_pq"]}
    if "pq_trusted_keys" in v:
        base["pq_trusted_keys"] = v["pq_trusted_keys"]
    return [("base", base), *v.get("pq_variants", {}).items()]


def cases() -> list[Any]:
    return [pytest.param(p, name, id=f"{p.stem}/{name}") for p in PQ_VECTORS for name, _ in configurations(load(p))]


def pq_arguments(config: dict[str, Any], policy: str) -> dict[str, Any]:
    from sm_signing import InMemoryBindingStore, SigAlg, multikey_decode

    kwargs: dict[str, Any] = {"pq_policy": policy}
    trusted = config.get("pq_trusted_keys")
    if trusted:
        kwargs["pq_key_resolver"] = keys_resolver({
            grantor: {kid: bytes(multikey_decode(encoded)[1]) for kid, encoded in held.items()}
            for grantor, held in trusted.items()
        })
    pinned = config.get("pq_pinned_keys")
    if pinned:
        store = InMemoryBindingStore()
        for subject, key in pinned.items():
            store.pin(subject, SigAlg(key["alg"]), key["kid"], pub=key.get("pub"))
        kwargs["pq_binding_store"] = store
    if config.get("pq_trust_inline_pub"):
        kwargs["pq_trust_inline_pub"] = True
    return kwargs


@pytest.mark.parametrize("path", PQ_VECTORS, ids=[p.stem for p in PQ_VECTORS])
def test_classical_policy_reproduces_the_legacy_verdict(path: pathlib.Path) -> None:
    v = load(path)
    verdict = run(v, pq_policy="classical")
    assert [verdict.status, verdict.reason] == v["expect"]
    assert verdict.pq_status == "not-checked"


@pytest.mark.parametrize("path,config_name", cases())
@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_profile_verdict(path: pathlib.Path, config_name: str, policy: str) -> None:
    require_pq()
    v = load(path)
    config = dict(configurations(v))[config_name]
    want = config["expected_pq"][policy]
    verdict = run(v, **pq_arguments(config, policy))
    got = {"status": verdict.status, "reason": verdict.reason, "pq_status": verdict.pq_status,
           "pq_reason": verdict.pq_reason}
    if verdict.pq_key_source is not None:
        got["pq_key_source"] = verdict.pq_key_source
    assert got == want, verdict.pq_detail
    # Never collapse "not checked" into "verified", and never call a key that only
    # the grant itself carries verified.
    trusted = verdict.pq_status == "verified" and verdict.pq_key_source != "inline"
    assert (verdict.pq_verified is True) == trusted


def test_profile_vectors_do_not_touch_the_plain_corpus() -> None:
    """The plain corpus carries no container: it is the dat/0.1 contract and stays
    byte-identical (the generator CI check covers its bytes)."""
    for path in PLAIN_VECTORS:
        assert "stellarminds.ai.hybrid_signatures" not in path.read_text(), path.name


def test_every_profile_vector_has_both_expectations() -> None:
    assert len(PQ_VECTORS) >= 13
    for path in PQ_VECTORS:
        v = cast(dict[str, Any], load(path))
        assert v["profile"] == "pq-signatures"
        assert len(v["expect"]) == 2
        for _, config in configurations(v):
            assert set(config["expected_pq"]) == {"auto", "pq-required"}
