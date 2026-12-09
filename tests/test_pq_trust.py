"""Which ML-DSA key a verified grant may rest on, and when a pin is written.

Spec: SPEC §8.1.3 (keys, policies), §8.1.5 (every grant in a chain), §8.1.6
(pins), §8.1.7 (limits). Needs the ``pq`` extra.

The attacker throughout can forge a grantor's Ed25519 signature and holds no
ML-DSA key of that grantor's. Everything in a grant, ``pub`` included, is theirs
to write.

Gaps the code must not have:
  * a key trusted for one grantor accepted for another (the resolver is asked
    about the grantor of the grant being checked, ancestors included);
  * ``pq-required`` satisfied by a key the grant brought with it;
  * a ``pub`` that overrides the resolver;
  * a pinned grantor accepted without the pinned key's signature;
  * a pin written by a verification that did not end SATISFIED;
  * an identifier decoded before it is bounded, or a hostile value that raises.
"""

from __future__ import annotations

import copy
import time
from typing import Any

import pytest
from pq_support import (
    A,
    A2,
    P,
    Q,
    WHEN,
    buy,
    child_of,
    entry,
    flip_pq_signature,
    forge,
    grants,
    hybrid,
    kid_of,
    pin,
    pq_signer,
    pub_of,
    receipt,
    recording,
    require_pq,
    resolver_for,
    store,
    terms,
)

from sm_dat import (
    PQ_EXTENSION_KEY,
    PQStoreUnavailable,
    StaticRevocationList,
    check_grant_signatures,
    make_dat_verifier,
    pq_issuer_key_resolver,
    sign_grant,
    verify_authority_chain,
    verify_authority_chain_trace,
    verify_grant,
)

KEYS: dict[str, Any] = {}


@pytest.fixture(autouse=True)
def _pq() -> None:
    require_pq()
    if not KEYS:
        KEYS.update(P=pq_signer(b"\x21" * 32), A=pq_signer(b"\x22" * 32), Q=pq_signer(b"\x23" * 32),
                    X=pq_signer(b"\x24" * 32))


def verify(g: dict[str, Any], policy: str = "auto", agent: Any = A, **kw: Any) -> Any:
    return verify_grant(g, buy(), WHEN, agent_did=agent.did, pq_policy=policy, **kw)


# --- the resolver is issuer-aware -------------------------------------------------


@pytest.mark.parametrize("include_pub", [False, True])
@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_key_trusted_for_one_grantor_does_not_verify_another(include_pub: bool, policy: str) -> None:
    """Two grantors, each with its own trusted ML-DSA key. A grant in Q's name
    with a valid ML-DSA signature made by P's key is rejected."""
    resolver = resolver_for((P, KEYS["P"]), (Q, KEYS["Q"]))
    assert verify(hybrid(P, KEYS["P"]), policy, pq_key_resolver=resolver).ok
    assert verify(hybrid(Q, KEYS["Q"]), policy, pq_key_resolver=resolver).ok
    crossed = hybrid(Q, KEYS["P"], include_pq_pub=include_pub)
    v = verify(crossed, policy, pq_key_resolver=resolver)
    assert (v.status, v.reason, v.pq_status) == ("VIOLATED", "pq_signature", "failed")
    assert v.pq_reason in ("kid-mismatch", "key-conflict")


def test_resolver_is_asked_about_each_grants_own_grantor() -> None:
    calls: list[tuple[str, str, str]] = []
    root = hybrid(P, KEYS["P"])
    kid = child_of(root, signer=KEYS["A"])
    v = verify_authority_chain(receipt(kid), grants(root, kid), pq_policy="pq-required",
                               pq_key_resolver=recording(resolver_for((P, KEYS["P"]), (A, KEYS["A"])), calls))
    assert v.ok and v.pq_status == "verified" and v.pq_key_source == "resolver"
    assert {(c[0], c[2]) for c in calls} == {(P.did, kid_of(KEYS["P"])), (A.did, kid_of(KEYS["A"]))}
    assert all(c[1] == "ml-dsa-65" for c in calls)


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_sub_grant_signed_with_the_principals_key_is_rejected(policy: str) -> None:
    """The agent's sub-grant carries a valid signature by the principal's ML-DSA
    key. That key is trusted for the principal, not for the agent."""
    root = hybrid(P, KEYS["P"])
    kid = child_of(root, signer=KEYS["P"])
    v = verify_authority_chain(receipt(kid), grants(root, kid), pq_policy=policy,
                               pq_key_resolver=resolver_for((P, KEYS["P"]), (A, KEYS["A"])))
    assert (v.status, v.reason, v.pq_status) == ("VIOLATED", "pq_signature", "failed")


def test_an_unknown_key_is_not_an_inline_key_once_a_resolver_is_supplied() -> None:
    """A resolver that answers "none" for this grantor's kid does not hand the
    entry to its own ``pub`` (SPEC §8.1.4): the key is untrusted under both
    policies, so ``auto`` accepts on Ed25519 alone (as for a stripped container)
    and never reports the grant as post-quantum verified."""
    crossed = hybrid(Q, KEYS["P"])
    exact = resolver_for((P, KEYS["P"]), (Q, KEYS["Q"]), exact=True)
    v = verify(crossed, "pq-required", pq_key_resolver=exact)
    assert (v.status, v.pq_status, v.pq_reason, v.pq_key_source) == ("VIOLATED", "not-checked", "key-untrusted",
                                                                     "inline")
    v = verify(crossed, "auto", pq_key_resolver=exact)
    assert (v.status, v.pq_status, v.pq_reason, v.pq_key_source) == ("SATISFIED", "not-checked", "key-untrusted",
                                                                     "inline")
    assert v.pq_verified is None and "accepted under 'auto'" in v.pq_detail
    # A resolver that knows nothing of the grantor at all is the same.
    v = verify(hybrid(P, KEYS["X"]), "auto", pq_key_resolver=resolver_for((Q, KEYS["Q"])))
    assert (v.status, v.pq_status, v.pq_reason, v.pq_verified) == ("SATISFIED", "not-checked", "key-untrusted", None)
    # The explicit opt-in is refused with a resolver that is not marked issuer-aware
    # (SPEC §8.1.6): its None cannot say whether the grantor is enrolled.
    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        verify(crossed, "auto", pq_key_resolver=exact, pq_trust_inline_pub=True)
    # With an issuer-aware resolver that does not list Q, the opt-in counts the
    # inline key (trust on first use), says where it came from, and never calls it
    # verified by a trusted key.
    only_p = pq_issuer_key_resolver({P.did: [pub_of(KEYS["P"])]})
    v = verify(crossed, "auto", pq_key_resolver=only_p, pq_trust_inline_pub=True)
    assert (v.status, v.pq_status, v.pq_key_source, v.pq_verified) == ("SATISFIED", "verified", "inline", None)
    # Without any resolver an inline key still verifies under auto, reported as inline.
    v = verify(crossed, "auto")
    assert (v.status, v.pq_status, v.pq_key_source) == ("SATISFIED", "verified", "inline")


def test_a_wrong_signature_under_an_untrusted_inline_key_still_rejects_under_auto() -> None:
    forged = forge(hybrid(P, KEYS["X"]), P, flip_pq_signature)
    for resolver in (resolver_for((Q, KEYS["Q"])), resolver_for((P, KEYS["P"]), exact=True)):
        v = verify(forged, "auto", pq_key_resolver=resolver)
        assert (v.status, v.reason, v.pq_status, v.pq_reason) == ("VIOLATED", "pq_signature", "failed",
                                                                  "bad-signature")


def test_a_pinned_grantor_under_auto_with_a_resolver_still_needs_the_pinned_key() -> None:
    s = store()
    pin(s, P, KEYS["P"])
    resolver = resolver_for((Q, KEYS["Q"]))  # knows nothing of P
    v = verify(hybrid(P, KEYS["X"]), "auto", pq_key_resolver=resolver, pq_binding_store=s)
    assert (v.status, v.reason, v.pq_reason, v.pq_pin_required) == ("VIOLATED", "pq_signature", "binding-mismatch",
                                                                    True)
    stripped = forge(hybrid(P, KEYS["P"]), P, lambda g: g.pop("extensions"))
    v = verify(stripped, "auto", pq_key_resolver=resolver, pq_binding_store=s)
    assert (v.status, v.pq_reason, v.pq_pin_required) == ("VIOLATED", "no-container", True)
    assert "pinned post-quantum key" in v.pq_detail and v.pq_detail.startswith("rejected under 'auto'")
    v = verify(hybrid(P, KEYS["P"], include_pq_pub=False), "auto", pq_key_resolver=resolver, pq_binding_store=s)
    assert (v.status, v.pq_status, v.pq_key_source) == ("SATISFIED", "verified", "pinned")


# --- keys the grant brings with it --------------------------------------------------


def _attacker_container(g: dict[str, Any]) -> None:
    body = {k: v for k, v in g.items() if k not in ("signature", "extensions")}
    g["extensions"] = sign_grant(P, body, pq_signer=KEYS["X"])["extensions"]


def test_attacker_pub_does_not_satisfy_pq_required() -> None:
    forged = forge(hybrid(P, KEYS["P"]), P, _attacker_container)
    v = verify(forged, "pq-required")
    assert (v.status, v.reason, v.pq_status, v.pq_reason, v.pq_key_source) == (
        "VIOLATED", "pq_signature", "not-checked", "key-untrusted", "inline")
    v = verify(forged, "pq-required", pq_key_resolver=resolver_for((P, KEYS["P"])))
    assert (v.status, v.pq_reason) == ("VIOLATED", "kid-mismatch")
    v = verify(forged, "auto", pq_key_resolver=resolver_for((P, KEYS["P"])))
    assert (v.status, v.pq_reason) == ("VIOLATED", "kid-mismatch")
    # The explicit opt-in counts it, and still reports where the key came from.
    v = verify(forged, "pq-required", pq_trust_inline_pub=True)
    assert (v.status, v.pq_status, v.pq_key_source) == ("SATISFIED", "verified", "inline")


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_resolver_disagreeing_with_pub_is_key_conflict(policy: str) -> None:
    def swap_pub(g: dict[str, Any]) -> None:
        entry(g)["pub"] = pub_of(KEYS["X"])  # kid still names P's real key

    forged = forge(hybrid(P, KEYS["P"]), P, swap_pub)
    v = verify(forged, policy, pq_key_resolver=resolver_for((P, KEYS["P"])))
    assert (v.status, v.reason, v.pq_status, v.pq_reason) == ("VIOLATED", "pq_signature", "failed", "key-conflict")


def test_resolver_failure_rejects_instead_of_meaning_no_key() -> None:
    def broken(grantor: str, alg: str, kid: str) -> bytes | None:
        raise OSError("key service down")

    for resolver in (broken, lambda *a: "not bytes"):
        for policy in ("auto", "pq-required"):
            v = verify(hybrid(P, KEYS["P"]), policy, pq_key_resolver=resolver)
            assert (v.status, v.pq_status, v.pq_reason) == ("VIOLATED", "failed", "resolver-error")


# --- pins ----------------------------------------------------------------------------


def test_pinned_grantor_with_stripped_container_is_rejected_under_auto() -> None:
    s = store()
    pin(s, P, KEYS["P"])

    def strip(g: dict[str, Any]) -> None:
        del g["extensions"]

    stripped = forge(hybrid(P, KEYS["P"]), P, strip)
    v = verify(stripped, "auto", pq_binding_store=s)
    assert (v.status, v.reason, v.pq_reason, v.pq_pin_required) == ("VIOLATED", "pq_signature", "no-container", True)
    plain = sign_grant(P, terms())
    assert verify(plain, "auto", pq_binding_store=s).reason == "pq_signature"
    assert verify(hybrid(P, KEYS["P"], include_pq_pub=False), "auto", pq_binding_store=s).pq_key_source == "pinned"
    # Another grantor, not pinned: the store changes nothing for it.
    assert verify(sign_grant(Q, terms()), "auto", pq_binding_store=s).ok


def test_pinned_ancestor_with_stripped_container_rejects_the_chain_under_auto() -> None:
    s = store()
    pin(s, P, KEYS["P"])
    root = forge(hybrid(P, KEYS["P"]), P, lambda g: g.pop("extensions"))
    kid = child_of(root, signer=KEYS["A"])
    trace = verify_authority_chain_trace(receipt(kid), grants(root, kid), pq_binding_store=s)
    assert (trace.aggregate.status, trace.aggregate.reason, trace.aggregate.pq_reason) == (
        "VIOLATED", "pq_signature", "no-container")
    leaf, anc = trace.chains[0]
    assert anc.verdict.reason == "pq_signature" and leaf.verdict.reason == "not_evaluated"


def test_a_pinned_grantor_rejects_a_valid_signature_from_another_key() -> None:
    s = store()
    pin(s, P, KEYS["P"])
    v = verify(hybrid(P, KEYS["X"]), "auto", pq_binding_store=s)
    assert (v.status, v.pq_reason) == ("VIOLATED", "binding-mismatch")


def test_no_verification_pins_unless_asked() -> None:
    s = store()
    root = hybrid(P, KEYS["P"])
    kid = child_of(root, signer=KEYS["A"])
    assert verify(root, pq_binding_store=s).ok
    assert verify_authority_chain(receipt(kid), grants(root, kid), pq_binding_store=s).ok
    assert s.get(P.did) is None and s.get(A.did) is None


def test_pin_is_written_when_satisfied_for_a_key_the_resolver_vouches_for() -> None:
    resolver = resolver_for((P, KEYS["P"]), (A, KEYS["A"]))
    for policy in ("auto", "pq-required"):
        s = store()
        assert verify(hybrid(P, KEYS["P"]), policy, pq_key_resolver=resolver, pq_binding_store=s, pq_pin_new=True).ok
        assert s.get(P.did) is not None and s.get(P.did).kid == kid_of(KEYS["P"])  # type: ignore[union-attr]
        root, s2 = hybrid(P, KEYS["P"]), store()
        kid = child_of(root, signer=KEYS["A"])
        assert verify_authority_chain(receipt(kid), grants(root, kid), pq_policy=policy, pq_key_resolver=resolver,
                                      pq_binding_store=s2, pq_pin_new=True).ok
        assert s2.get(P.did) is not None and s2.get(A.did) is not None


def test_an_inline_key_is_pinned_only_with_the_explicit_trust_on_first_use_opt_in() -> None:
    for policy in ("auto", "pq-required"):
        s = store()
        v = verify(hybrid(P, KEYS["P"]), policy, pq_binding_store=s, pq_pin_new=True, pq_trust_inline_pub=True)
        assert (v.status, v.pq_status, v.pq_key_source) == ("SATISFIED", "verified", "inline")
        assert s.get(P.did) is not None and s.get(P.did).kid == kid_of(KEYS["P"])  # type: ignore[union-attr]
    # Without the opt-in, the same genuine grant is accepted under auto and pins nothing.
    s = store()
    assert verify(hybrid(P, KEYS["P"]), "auto", pq_binding_store=s, pq_pin_new=True).ok
    assert s.get(P.did) is None


def _widened_with_attacker_key(include_pub: bool = True) -> dict[str, Any]:
    """The attack of SPEC §8.1.9: someone who can forge P's Ed25519 signature
    and holds no ML-DSA key of P's widens a genuine grant, signs a fresh
    container with an ML-DSA key of their own and re-signs Ed25519."""
    def widen(g: dict[str, Any]) -> None:
        g.pop("extensions")
        g["scope"]["stateless"]["amount_cents_per_action_max"] = 10**9

    body = forge(hybrid(P, KEYS["P"]), P, widen)
    body.pop("signature")
    return sign_grant(P, body, pq_signer=KEYS["X"], include_pq_pub=include_pub)


@pytest.mark.parametrize("resolver_kind", ["none", "exact", "unknown-grantor"])
def test_a_forged_grant_with_the_attackers_pub_never_pins_its_key(resolver_kind: str) -> None:
    """SPEC §8.1.6: auto + pq_pin_new must not pin an inline-only key, so the
    attacker cannot lock the real signer out. Four steps: the forgery pins
    nothing; the attacker's key then satisfies nothing; the genuine grant is
    still accepted; with the explicit opt-in a pin is written (trust on first use)."""
    resolver = {"none": None,
                "exact": resolver_for((P, KEYS["P"]), exact=True),  # P's real key; None for any other kid
                "unknown-grantor": resolver_for((Q, KEYS["Q"]))}[resolver_kind]
    kw: dict[str, Any] = {} if resolver is None else {"pq_key_resolver": resolver}
    forged, s = _widened_with_attacker_key(), store()

    # 1. auto accepts the forgery on Ed25519 (SPEC §8.1.9) but pins nothing.
    v = verify(forged, "auto", pq_binding_store=s, pq_pin_new=True, **kw)
    assert v.ok and v.pq_key_source == "inline"
    if resolver is not None:  # a resolver was supplied: the inline key is not reported as verified
        assert (v.pq_status, v.pq_reason, v.pq_verified) == ("not-checked", "key-untrusted", None)
    assert s.get(P.did) is None
    # the same through the chain walk and the signature-only entry point
    kid = child_of(forged, signer=KEYS["A"])
    assert verify_authority_chain(receipt(kid), grants(forged, kid), pq_binding_store=s, pq_pin_new=True, **kw).ok
    assert check_grant_signatures(forged, pq_binding_store=s, pq_pin_new=True, **kw).ok
    assert s.get(P.did) is None

    # 2. With no pin, the attacker's key (sent without pub) satisfies nothing under pq-required.
    v = verify(_widened_with_attacker_key(include_pub=False), "pq-required", pq_binding_store=s, **kw)
    assert (v.status, v.reason) == ("VIOLATED", "pq_signature")

    # 3. The genuine grant is still accepted, and verified where the verifier trusts P's key.
    genuine = hybrid(P, KEYS["P"])
    assert verify(genuine, "auto", pq_binding_store=s, **kw).ok
    if resolver_kind == "exact":
        v = verify(genuine, "pq-required", pq_binding_store=s, **kw)
        assert (v.status, v.pq_status, v.pq_key_source) == ("SATISFIED", "verified", "resolver")

    # 4. With the explicit opt-in and no resolver, or an issuer-aware resolver that
    # does not list P, the forgery's key IS pinned: that is what trust on first use
    # means, and why it is off by default. A resolver that is not marked
    # issuer-aware is refused outright with the opt-in; the marked one that lists
    # P rejects the forgery and pins nothing.
    s4 = store()
    tofu: dict[str, Any] = {"pq_binding_store": s4, "pq_pin_new": True, "pq_trust_inline_pub": True}
    if resolver is not None:
        with pytest.raises(ValueError, match="__sm_pq_issuer_aware__"):
            verify(forged, "auto", pq_key_resolver=resolver, **tofu)
        listed, key = {"exact": (P, KEYS["P"]), "unknown-grantor": (Q, KEYS["Q"])}[resolver_kind]
        tofu["pq_key_resolver"] = pq_issuer_key_resolver({listed.did: [pub_of(key)]})
    v = verify(forged, "auto", **tofu)
    if resolver_kind == "exact":
        assert (v.status, v.pq_reason) == ("VIOLATED", "kid-mismatch") and s4.get(P.did) is None
        return
    assert v.ok and v.pq_verified is None
    assert s4.get(P.did) is not None and s4.get(P.did).kid == kid_of(KEYS["X"])  # type: ignore[union-attr]


def test_a_forged_grant_is_rejected_and_pins_nothing_with_the_reference_resolver() -> None:
    s = store()
    for policy in ("auto", "pq-required"):
        v = verify(_widened_with_attacker_key(), policy, pq_key_resolver=resolver_for((P, KEYS["P"])),
                   pq_binding_store=s, pq_pin_new=True)
        assert (v.status, v.pq_reason) == ("VIOLATED", "kid-mismatch")
    assert s.get(P.did) is None


def test_with_two_entries_only_a_trusted_key_can_be_pinned() -> None:
    """A grant carrying P's real key and the attacker's inline key: whatever the
    verifier pins for P, it is never the attacker's key."""
    body = {k: v for k, v in hybrid(P, KEYS["P"]).items() if k not in ("signature", "extensions")}
    two = sign_grant(P, body, pq_signer=[KEYS["P"], KEYS["X"]])
    s = store()
    v = verify(two, "auto", pq_key_resolver=resolver_for((P, KEYS["P"]), exact=True), pq_binding_store=s,
               pq_pin_new=True)
    assert (v.status, v.pq_status, v.pq_key_source) == ("SATISFIED", "verified", "resolver")
    pinned = s.get(P.did)
    assert pinned is None or pinned.kid == kid_of(KEYS["P"])


def _expired(g: dict[str, Any]) -> Any:
    return verify_grant(g, buy(), "2026-07-01T00:00:00Z", agent_did=A.did)


@pytest.mark.parametrize("case", ["expired", "over_cap", "revocation_unknown", "grantee_mismatch",
                                  "pq_required_no_key"])
def test_a_grant_rejected_after_its_signatures_leaves_no_pin(case: str) -> None:
    s = store()
    g = hybrid(P, KEYS["P"], revocation={"revocation_lookup_uri": "https://x.example/r"}) \
        if case == "revocation_unknown" else hybrid(P, KEYS["P"])
    kw: dict[str, Any] = dict(agent_did=A.did, pq_binding_store=s, pq_pin_new=True,
                              pq_key_resolver=resolver_for((P, KEYS["P"])))
    when, action = WHEN, buy()
    if case == "expired":
        when = "2026-07-01T00:00:00Z"
    elif case == "over_cap":
        action = buy(999_999)
    elif case == "grantee_mismatch":
        kw["agent_did"] = A2.did
    elif case == "pq_required_no_key":
        kw["pq_policy"] = "pq-required"
        del kw["pq_key_resolver"]
    v = verify_grant(g, action, when, **kw)
    assert not v.ok
    if case != "pq_required_no_key":  # it would have been pinnable: verified under a resolver key
        assert (v.classical_ok, v.pq_status, v.pq_key_source) == (True, "verified", "resolver")
    assert s.get(P.did) is None


@pytest.mark.parametrize("case", ["leaf_scope", "other_entry", "ancestor_revoked"])
def test_a_rejected_chain_leaves_no_pin_for_any_grantor(case: str) -> None:
    s = store()
    root = hybrid(P, KEYS["P"], revocation={"revocation_lookup_uri": "https://x.example/r"})
    kid = child_of(root, signer=KEYS["A"])
    rc, gs = receipt(kid), grants(root, kid)
    live = StaticRevocationList([], fetched_at=WHEN)
    if case == "leaf_scope":
        rc["action"] = buy(4000)  # over the child's 3000 cap
    elif case == "other_entry":
        bad = sign_grant(Q, terms(grantee=A2, not_after="2026-04-05T00:00:00Z"))  # a second entry, expired
        rc, gs = receipt(kid, A2, bad), grants(root, kid, bad)
    elif case == "ancestor_revoked":
        live = StaticRevocationList([{"grant_id": root["grant_id"], "revoked_at": "2026-04-09T00:00:00Z"}],
                                    fetched_at=WHEN)
    res = resolver_for((P, KEYS["P"]), (A, KEYS["A"]))
    trace = verify_authority_chain_trace(rc, gs, revocation_checker=live, pq_key_resolver=res, pq_binding_store=s,
                                         pq_pin_new=True)
    assert not trace.aggregate.ok
    assert s.get(P.did) is None and s.get(A.did) is None
    # The same chain, accepted, pins both.
    if case == "leaf_scope":
        rc["action"] = buy(2500)
        assert verify_authority_chain(rc, gs, revocation_checker=live, pq_key_resolver=res, pq_binding_store=s,
                                      pq_pin_new=True).ok
        assert s.get(P.did) is not None and s.get(A.did) is not None


def test_concurrent_commits_write_all_of_a_chains_pins_or_none() -> None:
    """Two verifications commit at once: a chain staging pins for P and A, and a
    grant from A staging a different key for A. The store is slow to write P, so
    without serialised commits the grant's pin for A lands between the chain's
    read and write passes, and the rejected chain leaves P pinned. Pins are
    all-or-nothing per verification: whichever commits second writes nothing."""
    import threading

    from sm_signing import InMemoryBindingStore

    writing_p = threading.Event()

    class SlowStore(InMemoryBindingStore):
        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            if subject == P.did:
                writing_p.set()
                time.sleep(0.3)
            return super().pin(subject, alg, kid, pub=pub)

    s = SlowStore()
    root = hybrid(P, KEYS["P"])
    kid = child_of(root, signer=KEYS["A"])
    rogue = sign_grant(A, terms(grantee=A2), pq_signer=KEYS["X"])  # A's grant under another ML-DSA key
    results: dict[str, Any] = {}

    def chain() -> None:
        results["chain"] = verify_authority_chain(
            receipt(kid), grants(root, kid), pq_key_resolver=resolver_for((P, KEYS["P"]), (A, KEYS["A"])),
            pq_binding_store=s, pq_pin_new=True)

    def single() -> None:
        writing_p.wait(5)
        results["single"] = verify(rogue, "auto", agent=A2, pq_key_resolver=resolver_for((A, KEYS["X"])),
                                   pq_binding_store=s, pq_pin_new=True)

    threads = [threading.Thread(target=chain), threading.Thread(target=single)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    chain_v, single_v = results["chain"], results["single"]
    assert chain_v.ok != single_v.ok  # exactly one of them wins
    if chain_v.ok:
        assert s.get(P.did).kid == kid_of(KEYS["P"]) and s.get(A.did).kid == kid_of(KEYS["A"])  # type: ignore[union-attr]
        assert single_v.pq_reason == "binding-mismatch"
    else:  # the chain lost: it wrote nothing, P included
        assert s.get(P.did) is None and s.get(A.did).kid == kid_of(KEYS["X"])  # type: ignore[union-attr]


def test_bridge_never_pins_and_passes_the_policy() -> None:
    """The bridge sees one DAT, not the caller's whole receipt verification, so
    it never pins (SPEC §8.1.6). The caller pins afterwards, through
    check_grant_signatures, once everything it checks has passed."""
    from sm_arp import build_action, dat_grant_payload, issue_receipt
    from sm_arp import verify_authority_chain as arp_chain

    dat = hybrid(P, KEYS["P"])
    g = issue_receipt(P, principal_did=P.did, action=build_action(
        category="authority_granted", human_summary="granted", machine_payload=dat_grant_payload(dat)))

    def act(cents: int) -> dict[str, Any]:
        return issue_receipt(A, principal_did=P.did, issued_at=WHEN, action=build_action(
            category="purchase", human_summary="x", amount_cents=cents, currency="USD",
            counterparty_label="domain:stationery.example", granted_by_receipt_id=g["receipt_id"]))

    with pytest.raises(TypeError):
        make_dat_verifier(pq_binding_store=store(), pq_pin_new=True)  # type: ignore[call-arg]
    s, res_p = store(), resolver_for((P, KEYS["P"]))
    bridge = make_dat_verifier(pq_key_resolver=res_p, pq_binding_store=s)
    res = arp_chain(act(999_999), {g["receipt_id"]: g}, dats={dat["grant_id"]: dat}, dat_verifier=bridge)
    assert not res.ok and s.get(P.did) is None
    res = arp_chain(act(1000), {g["receipt_id"]: g}, dats={dat["grant_id"]: dat}, dat_verifier=bridge)
    assert res.ok and s.get(P.did) is None
    # The caller pins after its own checks have passed, with the same policy and resolver.
    assert check_grant_signatures(dat, pq_key_resolver=res_p, pq_binding_store=s, pq_pin_new=True).ok
    assert s.get(P.did) is not None and s.get(P.did).kid == kid_of(KEYS["P"])  # type: ignore[union-attr]
    # From then on the bridge holds P to the pinned key, under auto too.
    other = sign_grant(P, {k: v for k, v in dat.items() if k not in ("signature", "extensions")},
                       pq_signer=KEYS["X"])
    g2 = issue_receipt(P, principal_did=P.did, action=build_action(
        category="authority_granted", human_summary="granted", machine_payload=dat_grant_payload(other)))
    act2 = issue_receipt(A, principal_did=P.did, issued_at=WHEN, action=build_action(
        category="purchase", human_summary="x", amount_cents=1000, currency="USD",
        counterparty_label="domain:stationery.example", granted_by_receipt_id=g2["receipt_id"]))
    assert arp_chain(act2, {g2["receipt_id"]: g2}, dats={other["grant_id"]: other},
                     dat_verifier=make_dat_verifier()).ok  # unpinned: X's inline key is fine under auto
    res = arp_chain(act2, {g2["receipt_id"]: g2}, dats={other["grant_id"]: other},
                    dat_verifier=make_dat_verifier(pq_binding_store=s))
    assert not res.ok and res.detail == "violated:pq_signature"

    strict = make_dat_verifier(pq_policy="pq-required")
    res = arp_chain(act(1000), {g["receipt_id"]: g}, dats={dat["grant_id"]: dat}, dat_verifier=strict)
    assert not res.ok and res.detail == "violated:pq_signature"
    trusted = make_dat_verifier(pq_policy="pq-required", pq_key_resolver=resolver_for((P, KEYS["P"])))
    assert arp_chain(act(1000), {g["receipt_id"]: g}, dats={dat["grant_id"]: dat}, dat_verifier=trusted).ok
    with pytest.raises(ValueError):
        make_dat_verifier(pq_policy="strict")


def test_a_binding_store_outage_propagates_from_every_entry_point() -> None:
    class Down:
        def get(self, subject: str) -> Any:
            raise ConnectionError("store down")

        def pin(self, *a: Any, **k: Any) -> Any:
            raise ConnectionError("store down")

    root = hybrid(P, KEYS["P"])
    kid = child_of(root, signer=KEYS["A"])
    with pytest.raises(PQStoreUnavailable):
        verify(root, pq_binding_store=Down())
    with pytest.raises(PQStoreUnavailable):  # not swallowed into malformed_grant by the chain walk
        verify_authority_chain_trace(receipt(kid), grants(root, kid), pq_binding_store=Down())


# --- limits and hostile values --------------------------------------------------------


@pytest.mark.parametrize("member,size", [("kid", 100_000), ("pub", 2_000_000), ("sig", 2_000_000)])
def test_oversized_container_members_are_refused_before_decoding(member: str, size: int) -> None:
    def blow_up(g: dict[str, Any]) -> None:
        entry(g)[member] = "z" * size

    forged = forge(hybrid(P, KEYS["P"]), P, blow_up)
    start = time.perf_counter()
    v = verify(forged, "auto", pq_key_resolver=resolver_for((P, KEYS["P"])))
    assert time.perf_counter() - start < 2.0
    assert (v.status, v.pq_status, v.pq_reason) == ("VIOLATED", "failed", "malformed-container")


@pytest.mark.parametrize("field", ["grantor_did", "signature"])
def test_oversized_identifiers_are_refused_before_decoding(field: str) -> None:
    calls: list[Any] = []
    g = copy.deepcopy(hybrid(P, KEYS["P"]))
    g[field] = "did:key:z" + "6" * 1_000_000 if field == "grantor_did" else "A" * 1_000_000
    start = time.perf_counter()
    v = verify(g, "pq-required", pq_key_resolver=recording(resolver_for((P, KEYS["P"])), calls),
               pq_binding_store=store())
    assert time.perf_counter() - start < 2.0
    assert (v.status, v.reason, v.classical_ok) == ("VIOLATED", "bad_signature", False)
    assert calls == []  # the resolver never saw an unauthenticated identifier


def test_too_many_entries_and_deep_nesting_are_malformed() -> None:
    def many(g: dict[str, Any]) -> None:
        g["extensions"][PQ_EXTENSION_KEY]["signatures"] = [dict(entry(g)) for _ in range(9)]

    def deep(g: dict[str, Any]) -> None:
        nested: Any = []
        for _ in range(40):
            nested = [nested]
        entry(g)["x-unknown"] = nested

    for mutate in (many, deep):
        v = verify(forge(hybrid(P, KEYS["P"]), P, mutate))
        assert (v.status, v.pq_reason) == ("VIOLATED", "malformed-container")


@pytest.mark.parametrize("value", [None, 0, True, 1.5, "", "x" * 5000, [], [None], {}, {"a": [1]}, b"raw"])
@pytest.mark.parametrize("member", ["v", "signatures", "alg", "kid", "sig", "pub", "extensions"])
def test_hostile_container_values_never_raise(member: str, value: Any) -> None:
    def put(g: dict[str, Any]) -> None:
        if member == "extensions":
            g["extensions"] = value
        elif member in ("v", "signatures"):
            g["extensions"][PQ_EXTENSION_KEY][member] = value
        else:
            entry(g)[member] = value

    if isinstance(value, bytes):  # not JSON: the Ed25519 canonicalization itself refuses it
        g = copy.deepcopy(hybrid(P, KEYS["P"]))
        put(g)
    else:
        g = forge(hybrid(P, KEYS["P"]), P, put)
    for policy in ("auto", "pq-required"):
        v = verify(g, policy, pq_key_resolver=resolver_for((P, KEYS["P"])), pq_binding_store=store(),
                   pq_pin_new=True)
        assert v.status in ("SATISFIED", "VIOLATED")
        if member == "extensions" and v.ok:  # a non-object `extensions` carries no container
            assert policy == "auto" and v.pq_reason == "no-container"
        else:
            assert v.status == "VIOLATED"
    # flipping a byte never leaves an accepted, "verified" grant
    tampered = forge(hybrid(P, KEYS["P"]), P, flip_pq_signature)
    assert not verify(tampered).ok


# ── signing-side and accepted-chain pins (review 2026-12) ─────────────


def test_an_accepted_chain_pins_only_when_its_own_verdict_is_satisfied() -> None:
    from sm_dat import accept_grant, verify_authority_chain_accepted

    resolver = resolver_for((P, KEYS["P"]), (A, KEYS["A"]))
    root = hybrid(P, KEYS["P"])
    kid = child_of(root, signer=KEYS["A"])
    options = dict(pq_policy="pq-required", pq_key_resolver=resolver, pq_pin_new=True)
    acc_root = accept_grant(A, root, accepted_at="2026-04-01T00:00:00Z", pq_policy="classical")
    acc_kid = accept_grant(A2, kid, accepted_at="2026-04-01T00:00:00Z", pq_policy="classical")

    s = store()
    unknown = verify_authority_chain_accepted(receipt(kid), grants(root, kid), [acc_root],
                                              pq_binding_store=s, **options)
    assert (unknown.status, unknown.reason) == ("INDETERMINATE", "acceptance_unknown")
    assert s.get(P.did) is None and s.get(A.did) is None      # nothing pinned on "unknown"

    done = verify_authority_chain_accepted(receipt(kid), grants(root, kid), [acc_root, acc_kid],
                                           pq_binding_store=s, **options)
    assert done.ok and done.pq_status == "verified"
    assert s.get(P.did) is not None and s.get(A.did) is not None
    plain = verify_authority_chain(receipt(kid), grants(root, kid), pq_binding_store=store(), **options)
    assert done == plain


def test_a_refused_signing_leaves_no_pin() -> None:
    from sm_dat import AcceptanceRefused, accept_grant, withdraw_from_grant

    resolver = resolver_for((P, KEYS["P"]))
    g = hybrid(P, KEYS["P"])
    options = dict(pq_policy="pq-required", pq_key_resolver=resolver, pq_pin_new=True)
    s = store()
    for sign in (lambda: accept_grant(A2, g, pq_binding_store=s, **options),
                 lambda: withdraw_from_grant(A2, g, reason="ended", pq_binding_store=s, **options),
                 lambda: withdraw_from_grant(A, g, reason="bored", pq_binding_store=s, **options)):
        with pytest.raises((AcceptanceRefused, ValueError)):
            sign()
        assert s.get(P.did) is None
    accept_grant(A, g, pq_binding_store=s, **options)
    assert s.get(P.did) is not None and s.get(P.did).kid == kid_of(KEYS["P"])  # type: ignore[union-attr]
