"""Trust on first use together with a key resolver (SPEC §8.1.6).

``pq_trust_inline_pub=True`` lets a key that only the grant's own ``pub`` carries
count for a grantor the verifier has no key for. A caller-written resolver that
answers ``None`` for an enrolled grantor's unknown ``kid`` cannot be told apart
from one that has never heard of the grantor, so the switch would let an
attacker who can forge the Ed25519 signature put their own ML-DSA key in place
of the enrolled one (accepted, reported as verified, and pinned). The switch is
therefore honoured with a resolver only when the resolver is marked issuer-aware.
Needs the ``pq`` extra.
"""

from __future__ import annotations

from typing import Any

import pytest
from pq_support import (
    A,
    P,
    Q,
    WHEN,
    buy,
    child_of,
    forge,
    grants,
    hybrid,
    kid_of,
    pq_signer,
    pub_of,
    receipt,
    require_pq,
    resolver_for,
    store,
)

from sm_dat import (
    PQ_ISSUER_AWARE_MARKER,
    check_grant_signatures,
    make_dat_verifier,
    pq_issuer_key_resolver,
    sign_grant,
    verify_authority_chain,
    verify_grant,
)

KEYS: dict[str, Any] = {}


@pytest.fixture(autouse=True)
def _pq() -> None:
    require_pq()
    if not KEYS:
        KEYS.update(P=pq_signer(b"\x21" * 32), Q=pq_signer(b"\x23" * 32), X=pq_signer(b"\x24" * 32),
                    P2=pq_signer(b"\x25" * 32, "ml-dsa-44"))


def verify(g: dict[str, Any], policy: str = "auto", **kw: Any) -> Any:
    return verify_grant(g, buy(), WHEN, agent_did=A.did, pq_policy=policy, **kw)


def attacker_grant() -> dict[str, Any]:
    """P's grant, with the container replaced by one signed with the attacker's
    ML-DSA key (``pub`` included) and the Ed25519 signature redone."""
    def swap(g: dict[str, Any]) -> None:
        body = {k: v for k, v in g.items() if k not in ("signature", "extensions")}
        g["extensions"] = sign_grant(P, body, pq_signer=KEYS["X"])["extensions"]

    return forge(hybrid(P, KEYS["P"]), P, swap)


def bare() -> Any:
    """A caller-written resolver that knows P's key and answers None for any other kid."""
    return resolver_for((P, KEYS["P"]), exact=True)


# --- the attack, and the refusal ------------------------------------------------------


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_trust_on_first_use_with_an_unmarked_resolver_raises(policy: str) -> None:
    s = store()
    with pytest.raises(ValueError, match="pq_issuer_key_resolver") as err:
        verify(attacker_grant(), policy, pq_key_resolver=bare(), pq_trust_inline_pub=True,
               pq_binding_store=s, pq_pin_new=True)
    assert PQ_ISSUER_AWARE_MARKER in str(err.value)
    assert s.get(P.did) is None


def test_every_entry_point_refuses_it() -> None:
    forged = attacker_grant()
    kw: dict[str, Any] = {"pq_key_resolver": bare(), "pq_trust_inline_pub": True}
    with pytest.raises(ValueError, match="issuer-aware"):
        check_grant_signatures(forged, **kw)
    with pytest.raises(ValueError, match="issuer-aware"):
        leaf = child_of(forged, signer=KEYS["Q"])
        verify_authority_chain(receipt(leaf), grants(forged, leaf), **kw)
    with pytest.raises(ValueError, match="issuer-aware"):
        make_dat_verifier(**kw)


@pytest.mark.parametrize("marker", [1, "yes", object(), False, None])
def test_only_a_marker_that_is_true_counts(marker: Any) -> None:
    resolver = bare()
    setattr(resolver, PQ_ISSUER_AWARE_MARKER, marker)
    with pytest.raises(ValueError, match="issuer-aware"):
        verify(attacker_grant(), pq_key_resolver=resolver, pq_trust_inline_pub=True)


# --- what does not change ---------------------------------------------------------------


def test_an_unmarked_resolver_without_the_switch_is_unchanged() -> None:
    v = verify(attacker_grant(), "auto", pq_key_resolver=bare())
    assert (v.status, v.pq_status, v.pq_reason, v.pq_key_source, v.pq_verified) == (
        "SATISFIED", "not-checked", "key-untrusted", "inline", None)
    v = verify(attacker_grant(), "pq-required", pq_key_resolver=bare())
    assert (v.status, v.reason, v.pq_reason) == ("VIOLATED", "pq_signature", "key-untrusted")
    v = verify(hybrid(P, KEYS["P"]), "pq-required", pq_key_resolver=bare())
    assert (v.status, v.pq_status, v.pq_key_source, v.pq_verified) == ("SATISFIED", "verified", "resolver", True)


def test_trust_on_first_use_without_a_resolver_is_unchanged() -> None:
    s = store()
    v = verify(attacker_grant(), "pq-required", pq_trust_inline_pub=True, pq_binding_store=s, pq_pin_new=True)
    assert (v.status, v.pq_status, v.pq_key_source) == ("SATISFIED", "verified", "inline")
    assert v.pq_verified is None  # an inline-only key is never "verified by a trusted key"
    pinned = s.get(P.did)
    assert pinned is not None and pinned.kid == kid_of(KEYS["X"])
    # The pin now guards repeat use: the genuine key no longer satisfies P.
    v = verify(hybrid(P, KEYS["P"]), "auto", pq_binding_store=s)
    assert (v.status, v.pq_reason) == ("VIOLATED", "binding-mismatch")


# --- the issuer-aware resolver ---------------------------------------------------------------


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_the_helper_refuses_an_inline_key_for_an_enrolled_grantor(policy: str) -> None:
    s = store()
    resolver = pq_issuer_key_resolver({P.did: [pub_of(KEYS["P"])]})
    assert getattr(resolver, PQ_ISSUER_AWARE_MARKER) is True
    v = verify(attacker_grant(), policy, pq_key_resolver=resolver, pq_trust_inline_pub=True,
               pq_binding_store=s, pq_pin_new=True)
    assert (v.status, v.reason, v.pq_status, v.pq_reason, v.pq_verified) == (
        "VIOLATED", "pq_signature", "failed", "kid-mismatch", False)
    assert s.get(P.did) is None
    v = verify(hybrid(P, KEYS["P"]), policy, pq_key_resolver=resolver, pq_trust_inline_pub=True,
               pq_binding_store=s, pq_pin_new=True)
    assert (v.status, v.pq_status, v.pq_key_source, v.pq_verified) == ("SATISFIED", "verified", "resolver", True)
    pinned = s.get(P.did)
    assert pinned is not None and pinned.kid == kid_of(KEYS["P"])


def test_the_helper_leaves_trust_on_first_use_to_unlisted_grantors() -> None:
    s = store()
    resolver = pq_issuer_key_resolver({P.did: [pub_of(KEYS["P"])]})
    v = verify(hybrid(Q, KEYS["Q"]), "pq-required", pq_key_resolver=resolver, pq_trust_inline_pub=True,
               pq_binding_store=s, pq_pin_new=True)
    assert (v.status, v.pq_status, v.pq_key_source, v.pq_verified) == ("SATISFIED", "verified", "inline", None)
    assert s.get(Q.did) is not None
    # Without the switch the same resolver leaves Q's inline key untrusted.
    v = verify(hybrid(Q, KEYS["Q"]), "pq-required", pq_key_resolver=resolver)
    assert (v.status, v.pq_reason) == ("VIOLATED", "key-untrusted")


def test_the_helper_answers_with_a_key_of_the_same_suite_for_an_unknown_kid() -> None:
    resolver = pq_issuer_key_resolver({P.did: [pub_of(KEYS["P2"]), pub_of(KEYS["P"])]})
    assert resolver(P.did, "ml-dsa-65", kid_of(KEYS["P"])) == KEYS["P"].public_key_bytes()
    assert resolver(P.did, "ml-dsa-65", kid_of(KEYS["X"])) == KEYS["P"].public_key_bytes()
    assert resolver(P.did, "ml-dsa-87", kid_of(KEYS["X"])) is not None
    assert resolver(Q.did, "ml-dsa-65", kid_of(KEYS["P"])) is None


def test_a_caller_marked_resolver_is_honoured() -> None:
    def mine(grantor: str, alg: str, kid: str) -> bytes | None:
        return KEYS["P"].public_key_bytes() if grantor == P.did else None

    setattr(mine, PQ_ISSUER_AWARE_MARKER, True)
    v = verify(attacker_grant(), "auto", pq_key_resolver=mine, pq_trust_inline_pub=True)
    assert (v.status, v.pq_reason) == ("VIOLATED", "kid-mismatch")
    v = verify(hybrid(Q, KEYS["Q"]), "pq-required", pq_key_resolver=mine, pq_trust_inline_pub=True)
    assert (v.status, v.pq_key_source, v.pq_verified) == ("SATISFIED", "inline", None)


@pytest.mark.parametrize("trusted,error", [
    ([], TypeError),
    ({"did:key:not-a-key": []}, ValueError),
    ({P.did: "z6Mk"}, TypeError),
    ({P.did: [b"raw"]}, ValueError),
    ({P.did: ["not multibase"]}, ValueError),
    ({P.did: [P.did.removeprefix("did:key:")]}, ValueError),  # an Ed25519 key
    ({P.did: ["z" * 9000]}, ValueError),
])
def test_the_helper_rejects_a_malformed_map(trusted: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        pq_issuer_key_resolver(trusted)


def test_the_helper_bounds_the_keys_per_grantor() -> None:
    with pytest.raises(ValueError, match="more than"):
        pq_issuer_key_resolver({P.did: [pub_of(KEYS["P"])] * 17})


# --- the low-level check, and a context built directly ------------------------------

SWITCHES = (True, 1, "yes")


def none_resolver(grantor_did: str, alg: str, kid: str) -> bytes | None:
    """A caller-written resolver that never says "enrolled"."""
    return None


@pytest.mark.parametrize("switch", SWITCHES)
def test_a_directly_built_context_is_refused(switch: Any) -> None:
    from sm_dat.pq import PQContext

    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        PQContext("pq-required", none_resolver, None, switch)
    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        PQContext.of("pq-required", none_resolver, None, switch)


@pytest.mark.parametrize("switch", SWITCHES)
def test_the_low_level_check_refuses_a_valid_attacker_container(switch: Any) -> None:
    """A context changed after it was built still meets the guard in ``check``,
    with a valid attacker container under ``pq-required``."""
    from sm_dat import pq as pq_module
    from sm_dat.grant import grant_canonical_for

    forged = attacker_grant()
    present, container = pq_module.find_container(forged)
    assert present
    ctx = pq_module.PQContext("pq-required", none_resolver)
    ctx.trust_inline_pub = switch
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        pq_module.check(present, container, grant_canonical_for(forged), pq=ctx, subject=P.did)
    assert ctx.reports == []


@pytest.mark.parametrize(
    ("kw", "error"),
    [
        ({"policy": "pq-optional"}, ValueError),
        ({"trust_inline_pub": 1}, TypeError),
        ({"policy": "classical", "trust_inline_pub": True}, ValueError),
        ({"resolver": "not callable"}, TypeError),
        ({"store": object()}, TypeError),
        ({"stage": object()}, TypeError),
    ],
)
def test_a_directly_built_context_gets_the_other_checks_too(kw: dict[str, Any], error: type) -> None:
    from sm_dat.pq import PQContext

    with pytest.raises(error):
        PQContext(**kw)


def test_a_directly_built_context_without_the_switch_or_without_a_resolver_is_accepted() -> None:
    from sm_dat.pq import PQContext

    assert PQContext("pq-required", none_resolver).trust_inline_pub is False
    assert PQContext("pq-required", None, None, True).resolver is None


def test_the_predicate_is_exported() -> None:
    import sm_dat

    assert "is_issuer_aware" in sm_dat.__all__
    assert sm_dat.is_issuer_aware(none_resolver) is False
    assert sm_dat.is_issuer_aware(pq_issuer_key_resolver({})) is True
