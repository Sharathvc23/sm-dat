"""Support for the post-quantum signature tests.

The hybrid tests need the ``pq`` extra (``pip install -e '.[pq]'``): a working
ML-DSA backend. Where it is missing they are skipped. A skip must never be how
CI goes green, so CI sets ``SM_DAT_REQUIRE_PQ=1``, and then a missing or
unusable extra is an error instead of a skip (:func:`require_pq`).

Nothing here imports the extra at import time, so the test modules that use it
can be collected in an environment without it.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import pathlib
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, cast

import pytest
from sm_arp import Identity, build_action, canonical_bytes

from sm_dat import PQ_EXTENSION_KEY, PQKeyResolver, build_grant, pq_available, sign_grant

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

REQUIRE_PQ_ENV = "SM_DAT_REQUIRE_PQ"

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLAIN_VECTORS = sorted((ROOT / "vectors" / "dat" / "0.1").glob("*.json"))
PQ_VECTORS = sorted((ROOT / "vectors" / "dat" / "0.1-pq-signatures").glob("*.json"))

P = Identity.from_seed(b"\x01" * 32)    # principal / grantor
A = Identity.from_seed(b"\x02" * 32)    # agent / grantee
A2 = Identity.from_seed(b"\x03" * 32)   # sub-agent
Q = Identity.from_seed(b"\x06" * 32)    # a second principal
WHEN = "2026-04-10T19:00:00Z"
NB, NA = "2026-04-01T00:00:00Z", "2026-06-30T23:59:59Z"
SHOP = {"amount_currency": "USD", "amount_cents_per_action_max": 5000,
        "counterparty_allowlist": ["domain:stationery.example"]}


def pq_usable() -> Exception | None:
    """``None`` when hybrid grants can be issued and checked here, else why not."""
    if not pq_available():
        return RuntimeError("sm_dat.pq_available() is False: the 'pq' extra is missing or too old")
    try:
        from sm_signing import SigAlg, load_signer

        load_signer(SigAlg.ML_DSA_65, bytes(32)).sign(b"probe")
    except Exception as exc:  # noqa: BLE001 - reported as the reason
        return exc
    return None


def require_pq() -> None:
    """Skip the calling test without the ``pq`` extra; fail it when
    ``SM_DAT_REQUIRE_PQ=1`` says the extra must be there."""
    problem = pq_usable()
    if problem is None:
        return
    if os.environ.get(REQUIRE_PQ_ENV) == "1":
        raise RuntimeError(f"{REQUIRE_PQ_ENV}=1 but ML-DSA is not usable here; install the 'pq' extra") from problem
    pytest.skip("needs the 'pq' extra (pip install -e '.[pq]')")


def pq_signer(seed: bytes | None = None, alg: str = "ml-dsa-65") -> Signer:
    from sm_signing import SigAlg, generate_secret, load_signer

    suite = SigAlg(alg)
    return load_signer(suite, seed if seed is not None else generate_secret(suite))


def kid_of(signer: Signer) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def pub_of(signer: Signer) -> str:
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))


def keys_resolver(keys: dict[str, dict[str, bytes]], *, exact: bool = False) -> PQKeyResolver:
    """The reference resolver over ``{grantor_did: {kid: raw public key}}``.

    A key is trusted for the grantor it is listed under and nobody else. For a
    listed grantor and an unknown ``kid`` it answers with that grantor's (first)
    key, so the entry fails with ``kid-mismatch``; ``exact=True`` answers
    ``None`` instead, leaving the entry to its own ``pub``.
    """

    def resolve(grantor_did: str, alg: str, kid: str) -> bytes | None:
        held = keys.get(grantor_did)
        if not held:
            return None
        if kid in held or exact:
            return held.get(kid)
        return next(iter(held.values()))

    return resolve


def resolver_for(*pairs: tuple[Identity, Signer], exact: bool = False) -> PQKeyResolver:
    keys: dict[str, dict[str, bytes]] = {}
    for who, signer in pairs:
        keys.setdefault(who.did, {})[kid_of(signer)] = bytes(signer.public_key_bytes())
    return keys_resolver(keys, exact=exact)


def recording(resolver: PQKeyResolver, calls: list[tuple[str, str, str]]) -> PQKeyResolver:
    def resolve(grantor_did: str, alg: str, kid: str) -> bytes | None:
        calls.append((grantor_did, alg, kid))
        return resolver(grantor_did, alg, kid)

    return resolve


def store() -> BindingStore:
    from sm_signing import InMemoryBindingStore

    return cast("BindingStore", InMemoryBindingStore())


def pin(s: BindingStore, who: Identity, signer: Signer) -> None:
    s.pin(who.did, signer.alg, kid_of(signer), pub=pub_of(signer))


def terms(grantee: Identity = A, **over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(grantee_did=grantee.did, action_categories=["purchase"], not_before=NB,
                              not_after=NA, human_summary="Office supplies, Example Stationery Ltd only.",
                              stateless=dict(SHOP))
    kw.update(over)
    return build_grant(**kw)


def hybrid(grantor: Identity = P, signer: Signer | None = None, **over: Any) -> dict[str, Any]:
    include_pub = over.pop("include_pq_pub", True)
    return sign_grant(grantor, terms(**over), pq_signer=signer, include_pq_pub=include_pub)


def child_of(parent: dict[str, Any], grantor: Identity = A, grantee: Identity = A2,
             signer: Signer | None = None, **over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(grantee=grantee, parent_grant_id=parent["grant_id"],
                              stateless={**SHOP, "amount_cents_per_action_max": 3000})
    kw.update(over)
    return sign_grant(grantor, terms(**kw), pq_signer=signer)


def buy(cents: int = 2500) -> dict[str, Any]:
    return build_action(category="purchase", human_summary="notebooks", amount_cents=cents, currency="USD",
                        counterparty_label="domain:stationery.example")


def receipt(leaf: dict[str, Any], issuer: Identity = A2, *entries: dict[str, Any]) -> dict[str, Any]:
    chain = [leaf["grant_id"], *(e["grant_id"] for e in entries)]
    return {"issuer_did": issuer.did, "issued_at": WHEN, "receipt_id": "rcpt-1",
            "authority_chain": chain, "action": buy()}


def grants(*gs: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {g["grant_id"]: g for g in gs}


def container(grant: dict[str, Any]) -> dict[str, Any]:
    return cast(dict[str, Any], grant["extensions"][PQ_EXTENSION_KEY])


def entry(grant: dict[str, Any], i: int = 0) -> dict[str, Any]:
    return cast(dict[str, Any], container(grant)["signatures"][i])


def resign(grant: dict[str, Any], grantor: Identity) -> dict[str, Any]:
    """(Re)compute the Ed25519 signature in place."""
    grant.pop("signature", None)
    grant["signature"] = base64.b64encode(grantor.sign(canonical_bytes(grant, include_signature=False))).decode()
    return grant


def forge(grant: dict[str, Any], grantor: Identity, mutate: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    """An attacker who holds (or can break) the grantor's Ed25519 key and no ML-DSA
    key of the grantor's: change a copy, then re-sign it classically."""
    forged = copy.deepcopy(grant)
    mutate(forged)
    return resign(forged, grantor)


def flip_pq_signature(grant: dict[str, Any]) -> None:
    e = entry(grant)
    raw = bytearray(base64.b64decode(e["sig"]))
    raw[0] ^= 0xFF
    e["sig"] = base64.b64encode(bytes(raw)).decode()


def load(path: pathlib.Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text()))
