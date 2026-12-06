"""A hybrid grant: Ed25519 plus an ML-DSA (FIPS 204) signature, and what each
post-quantum policy makes of it. Needs the ``pq`` extra:
``pip install 'sm-dat[pq]'``.

  1. the principal issues a hybrid grant (``pq_signer=``);
  2. ``auto`` (the default) with no trusted key: the signature verifies, but only
     under the key the grant itself carries, and the output says so;
  3. ``pq-required`` without a trusted key: rejected, because a key the grant
     brings along proves nothing against someone who can forge Ed25519;
  4. ``pq-required`` with the principal's key trusted (for the principal only):
     accepted;
  5. the same grant with its container stripped and Ed25519 re-signed: plain to
     ``auto``, rejected once the principal's key is pinned.

Run:  python examples/pq_hybrid_grant.py
"""

from __future__ import annotations

import base64

from sm_arp import build_action, canonical_bytes
from sm_signing import InMemoryBindingStore, SigAlg, load_signer

from sm_dat import Identity, Verdict, build_grant, sign_grant, verify_grant

PRINCIPAL = Identity.from_seed(b"\x01" * 32)
AGENT = Identity.from_seed(b"\x02" * 32)
PRINCIPAL_PQ = load_signer(SigAlg.ML_DSA_65, b"example-principal-ml-dsa-seed-32")
WHEN = "2026-04-10T19:00:00Z"


def describe(v: Verdict) -> str:
    """One line that never says more than was established."""
    if v.pq_status == "verified":
        pq = f"post-quantum signature verified (key from: {v.pq_key_source})"
    elif v.pq_status == "failed":
        pq = f"post-quantum signature FAILED ({v.pq_reason})"
    elif v.pq_present:
        pq = f"post-quantum signature present, NOT checked ({v.pq_reason})"
    else:
        pq = f"no post-quantum signature ({v.pq_reason})"
    return f"{v.status} {v.reason}; {pq}"


def main() -> None:
    grant = sign_grant(PRINCIPAL, build_grant(
        grantee_did=AGENT.did,
        action_categories=["purchase"],
        not_before="2026-04-01T00:00:00Z",
        not_after="2026-06-30T23:59:59Z",
        human_summary="Buy office supplies, <=$50 each, from Example Stationery Ltd only.",
        stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000,
                   "counterparty_allowlist": ["domain:stationery.example"]},
    ), pq_signer=PRINCIPAL_PQ)
    buy = build_action(category="purchase", human_summary="notebooks", amount_cents=3000, currency="USD",
                       counterparty_label="domain:stationery.example")

    def principal_key(grantor_did: str, alg: str, kid: str) -> bytes | None:
        # Trusted for the principal and nobody else.
        return PRINCIPAL_PQ.public_key_bytes() if grantor_did == PRINCIPAL.did else None

    auto = verify_grant(grant, buy, WHEN, agent_did=AGENT.did)
    print("auto, no trusted key      :", describe(auto))
    assert auto.ok and auto.pq_key_source == "inline"

    strict = verify_grant(grant, buy, WHEN, agent_did=AGENT.did, pq_policy="pq-required")
    print("pq-required, no key       :", describe(strict))
    assert not strict.ok and strict.pq_reason == "key-untrusted"

    trusted = verify_grant(grant, buy, WHEN, agent_did=AGENT.did, pq_policy="pq-required",
                           pq_key_resolver=principal_key)
    print("pq-required, key trusted  :", describe(trusted))
    assert trusted.ok and trusted.pq_key_source == "resolver"

    stripped = {k: v for k, v in grant.items() if k not in ("signature", "extensions")}
    stripped["signature"] = base64.b64encode(
        PRINCIPAL.sign(canonical_bytes(stripped, include_signature=False))).decode()
    plain = verify_grant(stripped, buy, WHEN, agent_did=AGENT.did)
    print("stripped, auto            :", describe(plain))
    assert plain.ok and not plain.pq_present

    # A pin is written only for a key the verifier trusts (here: its resolver's),
    # never for a key that only the grant's own `pub` vouches for.
    pins = InMemoryBindingStore()
    verify_grant(grant, buy, WHEN, agent_did=AGENT.did, pq_binding_store=pins, pq_pin_new=True)
    assert pins.get(PRINCIPAL.did) is None
    verify_grant(grant, buy, WHEN, agent_did=AGENT.did, pq_key_resolver=principal_key, pq_binding_store=pins,
                 pq_pin_new=True)
    assert pins.get(PRINCIPAL.did) is not None
    pinned = verify_grant(stripped, buy, WHEN, agent_did=AGENT.did, pq_binding_store=pins)
    print("stripped, principal pinned:", describe(pinned))
    assert not pinned.ok and pinned.pq_pin_required


if __name__ == "__main__":
    main()
