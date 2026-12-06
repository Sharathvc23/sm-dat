"""Hybrid grants: issuing, and the forgery cases every policy must catch.

Spec: SPEC §8.1. Needs the ``pq`` extra (see ``pq_support``).

Assumptions the code under test makes: the Ed25519 signature is checked first
and the container only for a grant whose Ed25519 signature verified; the
container sits under ``extensions`` and is covered by the Ed25519 signature; the
ML-DSA signing input is the profile prefix plus the canonical envelope without
``signature`` and without any ``sig``.

Ways to get a wrong answer without an exception, each with a test:
  1. a grant whose ML-DSA signature is wrong accepted under ``auto``
                                       -> test_tampered_pq_signature_*
  2. ``pq_status`` reported ``verified`` when nothing was checked
                                       -> test_not_checked_is_never_verified
  3. a default (non-hybrid) grant that differs by one byte from 0.3.0's
                                       -> test_default_output_is_byte_identical_*
"""

from __future__ import annotations

import base64
import copy
import hashlib
from typing import Any

import pytest
from pq_support import (
    PLAIN_VECTORS,
    A,
    P,
    WHEN,
    buy,
    container,
    entry,
    flip_pq_signature,
    forge,
    hybrid,
    kid_of,
    load,
    pq_signer,
    pub_of,
    require_pq,
    resign,
    resolver_for,
    terms,
)
from sm_arp import Identity, canonical_bytes

from sm_dat import (
    PQ_EXTENSION_KEY,
    check_grant_signatures,
    pq_signing_input,
    sign_grant,
    verify_grant,
    verify_grant_signature,
)

SK = None


@pytest.fixture(autouse=True)
def _pq() -> None:
    require_pq()
    global SK
    if SK is None:
        SK = pq_signer(b"\x11" * 32)


def verify(g: dict[str, Any], policy: str = "auto", **kw: Any) -> Any:
    return verify_grant(g, buy(), WHEN, agent_did=A.did, pq_policy=policy, **kw)


# --- forgeries: each must be rejected where the policy says ---------------------


def test_tampered_pq_signature_is_rejected_under_auto_and_pq_required() -> None:
    g = forge(hybrid(signer=SK), P, flip_pq_signature)
    assert verify_grant_signature(g)  # the Ed25519 signature is valid
    for policy in ("auto", "pq-required"):
        v = verify(g, policy, pq_key_resolver=resolver_for((P, SK)))
        assert (v.status, v.reason, v.pq_status, v.pq_reason) == ("VIOLATED", "pq_signature", "failed", "bad-signature")
        assert v.classical_ok is True


def test_tampered_pq_signature_without_resolign_breaks_ed25519() -> None:
    g = hybrid(signer=SK)
    flip_pq_signature(g)  # no Ed25519 re-signing: the container is covered by it
    v = verify(g)
    assert (v.status, v.reason, v.classical_ok, v.pq_reason) == ("VIOLATED", "bad_signature", False, "not-evaluated")


def test_stripped_container_falls_back_to_a_plain_grant_under_auto_only() -> None:
    def strip(g: dict[str, Any]) -> None:
        del g["extensions"]

    g = forge(hybrid(signer=SK), P, strip)
    v = verify(g)
    assert (v.status, v.pq_present, v.pq_status, v.pq_reason) == ("SATISFIED", False, "not-checked", "no-container")
    assert v.pq_verified is None
    v = verify(g, "pq-required", pq_key_resolver=resolver_for((P, SK)))
    assert (v.status, v.reason, v.pq_reason) == ("VIOLATED", "pq_signature", "no-container")


def test_wrong_key_for_kid_is_rejected() -> None:
    other = pq_signer(b"\x12" * 32)

    def swap_pub(g: dict[str, Any]) -> None:
        entry(g)["pub"] = pub_of(other)  # kid still names SK

    g = forge(hybrid(signer=SK), P, swap_pub)
    for policy in ("auto", "pq-required"):
        v = verify(g, policy, pq_trust_inline_pub=policy == "pq-required")
        assert (v.status, v.reason, v.pq_status, v.pq_reason) == ("VIOLATED", "pq_signature", "failed", "kid-mismatch")


@pytest.mark.parametrize("alg", ["ed25519", "ml-dsa-99", "", "ML-DSA-65"])
def test_unknown_alg_is_rejected(alg: str) -> None:
    def set_alg(g: dict[str, Any]) -> None:
        entry(g)["alg"] = alg

    g = forge(hybrid(signer=SK), P, set_alg)
    for policy in ("auto", "pq-required"):
        v = verify(g, policy)
        assert (v.status, v.reason, v.pq_status) == ("VIOLATED", "pq_signature", "failed")
        assert v.pq_reason in ("unknown-alg", "malformed-container")


@pytest.mark.parametrize("value", [None, "junk", 7, [], {"v": 1}, {"v": 1, "signatures": []},
                                   {"v": 2, "signatures": [{}]}])
def test_malformed_container_is_rejected(value: Any) -> None:
    def set_container(g: dict[str, Any]) -> None:
        g["extensions"][PQ_EXTENSION_KEY] = value

    g = forge(hybrid(signer=SK), P, set_container)
    v = verify(g)
    assert (v.status, v.reason, v.pq_present, v.pq_status, v.pq_reason) == (
        "VIOLATED", "pq_signature", True, "failed", "malformed-container")


def test_missing_backend_rejects_under_pq_required_and_is_not_checked_under_auto(
        monkeypatch: pytest.MonkeyPatch) -> None:
    g = hybrid(signer=SK)
    import sm_dat.pq as pq_module

    monkeypatch.setattr(pq_module, "_load_verify_hybrid", lambda: None)
    v = verify(g, "pq-required", pq_key_resolver=resolver_for((P, SK)))
    assert (v.status, v.reason, v.pq_status, v.pq_reason) == ("VIOLATED", "pq_signature", "not-checked",
                                                              "backend-unavailable")
    v = verify(g)
    assert (v.status, v.pq_status, v.pq_reason, v.pq_verified) == ("SATISFIED", "not-checked",
                                                                   "backend-unavailable", None)


def test_legacy_grant_without_container_still_passes() -> None:
    g = sign_grant(P, terms())
    for policy in ("classical", "auto"):
        v = verify(g, policy)
        assert (v.status, v.reason, v.classical_ok, v.pq_present) == ("SATISFIED", "ok", True, False)
    assert verify(g).pq_reason == "no-container"


def test_not_checked_is_never_verified() -> None:
    cases = [verify(hybrid(signer=SK, include_pq_pub=False)),   # no key
             verify(hybrid(signer=SK), "classical"),            # policy ignores it
             verify(sign_grant(P, terms()))]                     # no container
    for v in cases:
        assert v.ok and v.pq_status == "not-checked" and v.pq_verified is None


# --- issuing ---------------------------------------------------------------------


def test_default_output_is_byte_identical_to_the_stored_corpus() -> None:
    """Re-signing every stored grant with sign_grant (no pq_signer) reproduces it
    exactly: grant_id derivation and the Ed25519 signature are unchanged."""
    seeds = {Identity.from_seed(bytes([i]) * 32).did: Identity.from_seed(bytes([i]) * 32) for i in range(1, 7)}
    checked = 0
    for path in PLAIN_VECTORS:
        v = load(path)
        for g in ([v["grant"]] if v["kind"] == "grant" else v["grants"]):
            signer = seeds.get(g.get("grantor_did"))
            if signer is None or not verify_grant_signature(g):
                continue
            unsigned = {k: x for k, x in g.items() if k != "signature"}
            assert canonical_bytes(sign_grant(signer, unsigned), include_signature=True) == \
                canonical_bytes(g, include_signature=True), path.name
            derived = {k: x for k, x in unsigned.items() if k != "grant_id"}
            if g["grant_id"].startswith("dat:did:key:"):
                assert sign_grant(signer, derived)["grant_id"] == g["grant_id"], path.name
            checked += 1
    assert checked >= 50


def test_hybrid_grant_layout() -> None:
    g = hybrid(signer=SK)
    c = container(g)
    assert set(g) - set(sign_grant(P, terms())) == {"extensions"}
    assert c["v"] == 1 and len(c["signatures"]) == 1
    e = entry(g)
    assert e["alg"] == "ml-dsa-65" and e["kid"] == kid_of(SK) and e["pub"] == pub_of(SK)
    assert e["kid"] == "sha256:" + hashlib.sha256(SK.public_key_bytes()).hexdigest()
    assert len(base64.b64decode(e["sig"], validate=True)) == 3309
    assert "pub" not in entry(hybrid(signer=SK, include_pq_pub=False))


def test_signing_order_is_nested() -> None:
    """The ML-DSA signature covers the envelope without sig values or signature
    (grant_id and grantor_did included); the Ed25519 signature covers the container."""
    g = hybrid(signer=SK)
    message = pq_signing_input(g)
    assert message.startswith(b"sm-signing/hybrid/v1\x00")
    body = copy.deepcopy(g)
    del body["signature"]
    del body["extensions"][PQ_EXTENSION_KEY]["signatures"][0]["sig"]
    assert message == b"sm-signing/hybrid/v1\x00" + canonical_bytes(body, include_signature=False)
    assert g["grant_id"].encode() in message and g["grantor_did"].encode() in message
    from sm_signing import verifier_for

    assert verifier_for(SK.alg, SK.public_key_multibase()).verify(message, base64.b64decode(entry(g)["sig"]))


def test_grant_id_names_terms_and_key_not_the_random_signature() -> None:
    a, b = hybrid(signer=SK), hybrid(signer=SK)
    assert entry(a)["sig"] != entry(b)["sig"]           # ML-DSA is randomized
    assert a["grant_id"] == b["grant_id"]                 # the id is not
    assert a["grant_id"] != sign_grant(P, terms())["grant_id"]


def test_several_signers_and_existing_extensions() -> None:
    sk87 = pq_signer(b"\x13" * 32, "ml-dsa-87")
    g = sign_grant(P, {**terms(), "extensions": {"example.note": "kept"}}, pq_signer=[SK, sk87])
    assert g["extensions"]["example.note"] == "kept"
    assert [e["alg"] for e in container(g)["signatures"]] == ["ml-dsa-65", "ml-dsa-87"]
    v = verify(g, "pq-required", pq_key_resolver=resolver_for((P, SK), (P, sk87), exact=True))
    assert (v.status, v.pq_status, v.pq_key_source) == ("SATISFIED", "verified", "resolver")


def test_issuing_refuses_ambiguous_input() -> None:
    with pytest.raises(ValueError):
        sign_grant(P, {**terms(), "extensions": {PQ_EXTENSION_KEY: {}}}, pq_signer=SK)
    with pytest.raises(ValueError):
        sign_grant(P, {**terms(), "extensions": "junk"}, pq_signer=SK)
    with pytest.raises(TypeError):
        sign_grant(P, terms(), pq_signer=SK, include_pq_pub="no")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pq_signing_input(sign_grant(P, terms()))


def test_check_grant_signatures_reports_without_scope() -> None:
    g = hybrid(signer=SK)
    v = check_grant_signatures(g, pq_policy="pq-required", pq_key_resolver=resolver_for((P, SK)))
    assert (v.status, v.reason, v.pq_status, v.pq_key_source, v.grant_id) == (
        "SATISFIED", "ok", "verified", "resolver", g["grant_id"])
    assert check_grant_signatures({"version": "dat/0.1"}).reason == "malformed"
    assert check_grant_signatures(resign(copy.deepcopy(g), A)).reason == "bad_signature"


def test_policy_arguments_are_validated() -> None:
    g = hybrid(signer=SK)
    with pytest.raises(ValueError):
        verify(g, "PQ-REQUIRED")
    with pytest.raises(TypeError):
        verify(g, pq_trust_inline_pub=1)
    with pytest.raises(ValueError):
        verify(g, pq_pin_new=True)  # nowhere to pin
    with pytest.raises(ValueError):
        verify(g, "classical", pq_trust_inline_pub=True)
    with pytest.raises(TypeError):
        verify(g, pq_key_resolver="not callable")
    with pytest.raises(TypeError):
        verify(g, pq_binding_store=object())
