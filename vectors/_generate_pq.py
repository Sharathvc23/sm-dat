"""Generate the optional post-quantum signatures corpus (SPEC §8.1, §12.1).

Writes ``vectors/dat/0.1-pq-signatures/``. Run from the repo root with the
``pq`` extra installed: ``python vectors/_generate_pq.py`` (``--force`` to
re-sign and overwrite every file).

These vectors are kept apart from ``vectors/dat/0.1/`` on purpose: that corpus
is the plain ``dat/0.1`` contract and stays byte-identical. This profile is
optional.

**Not reproducible byte for byte.** Ed25519 and ML-DSA keys come from fixed
seeds, so every DID, ``kid`` and ``pub`` is stable, but ML-DSA signing (FIPS 204)
is randomized: each run gives different ``sig`` values and, with them, different
Ed25519 signatures. The committed files are the reference; tests read them and
never regenerate. So this tool writes only the files that are missing unless it
is given ``--force``.

Each file has the shape of a ``vectors/dat/0.1/`` vector (``kind`` ``grant`` or
``chain``, the same inputs, and ``expect``) plus::

    "profile":         "pq-signatures",
    "expect":          [status, reason]   # what a dat/0.1 verifier WITHOUT the
                                          # profile reports: sm-dat 0.3.0, or
                                          # pq_policy="classical"
    "expected_pq": {                      # a verifier WITH the profile and an
      "auto":        {...},               # ML-DSA backend, in the base
      "pq-required": {...}                # configuration: a resolver over
    },                                    # "pq_trusted_keys" if present, no
                                          # binding store, inline pub untrusted
    "pq_trusted_keys": {"<grantor did>": {"<kid>": "<multibase>"}},   # optional
    "pq_variants": {"<name>": {"description", "pq_trusted_keys"?,
                               "pq_pinned_keys"?, "pq_trust_inline_pub"?,
                               "expected_pq"}}                        # optional

Each ``expected_pq`` entry is ``{"status", "reason", "pq_status", "pq_reason",
"pq_key_source"?}``; ``pq_key_source`` is left out where no key was used. A key
in ``pq_trusted_keys`` is trusted for the grantor it is listed under and for
nobody else: the resolver is ``(grantor_did, alg, kid) -> key``.
"""

from __future__ import annotations

import base64
import copy
import json
import pathlib
import sys
from typing import Any

from sm_arp import Identity, build_action, canonical_bytes
from sm_signing import SigAlg, key_id, load_signer, multikey_encode

from sm_dat import PQ_EXTENSION_KEY, build_grant, sign_grant

OUT = pathlib.Path(__file__).parent / "dat" / "0.1-pq-signatures"

P = Identity.from_seed(b"\x01" * 32)    # principal / grantor (same seed as the plain corpus)
A = Identity.from_seed(b"\x02" * 32)    # agent / grantee
A2 = Identity.from_seed(b"\x03" * 32)   # sub-agent
Q = Identity.from_seed(b"\x06" * 32)    # a second, unrelated principal
PQ_P = load_signer(SigAlg.ML_DSA_65, b"dat-pq-vector-principal-seed-32b")   # P's ML-DSA key
PQ_A = load_signer(SigAlg.ML_DSA_65, b"dat-pq-vector-agent-seed-32bytes")   # A's ML-DSA key
PQ_Q = load_signer(SigAlg.ML_DSA_65, b"dat-pq-vector-second-principal-k")   # Q's ML-DSA key
PQ_X = load_signer(SigAlg.ML_DSA_65, b"dat-pq-vector-attacker-seed-32by")   # nobody's: an attacker's
PURCHASE = "2026-04-10T19:00:00Z"

for _s in (PQ_P, PQ_A, PQ_Q, PQ_X):
    assert len(_s.public_key_bytes()) == 1952


def kid(s: Any) -> str:
    return str(key_id(s.public_key_bytes()))


def pub(s: Any) -> str:
    return str(multikey_encode(s.alg, s.public_key_bytes()))


def trusted(*pairs: tuple[Identity, Any]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for who, s in pairs:
        out.setdefault(who.did, {})[kid(s)] = pub(s)
    return out


def pinned(who: Identity, s: Any, *, with_pub: bool = True) -> dict[str, dict[str, str]]:
    key = {"alg": str(s.alg), "kid": kid(s)}
    if with_pub:
        key["pub"] = pub(s)
    return {who.did: key}


def exp(status: str, reason: str, pq_status: str, pq_reason: str, source: str | None = None) -> dict[str, str]:
    e = {"status": status, "reason": reason, "pq_status": pq_status, "pq_reason": pq_reason}
    if source is not None:
        e["pq_key_source"] = source
    return e


OK = ("SATISFIED", "ok")
REJ = ("VIOLATED", "pq_signature")


def ok(pq_status: str, pq_reason: str, source: str | None = None) -> dict[str, str]:
    return exp(*OK, pq_status, pq_reason, source)


def rej(pq_status: str, pq_reason: str, source: str | None = None) -> dict[str, str]:
    return exp(*REJ, pq_status, pq_reason, source)


def both(e: dict[str, str]) -> dict[str, dict[str, str]]:
    return {"auto": e, "pq-required": e}


def act(**over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(category="purchase", human_summary="2 notebooks", amount_cents=3000,
                              currency="USD", counterparty_label="domain:stationery.example")
    kw.update(over)
    return build_action(**kw)


def terms(grantee: Identity = A, **over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(
        grantee_did=grantee.did, action_categories=["purchase"],
        not_before="2026-04-01T00:00:00Z", not_after="2026-06-30T23:59:59Z",
        human_summary="Buy office supplies, <=$50 each, from Example Stationery Ltd only.",
        stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000,
                   "counterparty_allowlist": ["domain:stationery.example"]},
    )
    kw.update(over)
    return build_grant(**kw)


def resign(grant: dict[str, Any], grantor: Identity) -> dict[str, Any]:
    """Recompute the Ed25519 signature in place: an attacker who holds (or can
    break) the grantor's Ed25519 key, and nothing else."""
    grant.pop("signature", None)
    grant["signature"] = base64.b64encode(grantor.sign(canonical_bytes(grant, include_signature=False))).decode()
    return grant


def container(grant: dict[str, Any]) -> dict[str, Any]:
    c: dict[str, Any] = grant["extensions"][PQ_EXTENSION_KEY]
    return c


vectors: list[dict[str, Any]] = []


def add(name: str, description: str, **v: Any) -> None:
    v["name"] = name
    v["description"] = description
    v["profile"] = "pq-signatures"
    vectors.append(v)


def grant_vector(g: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return dict(kind="grant", grant=g, action=act(), issued_at=PURCHASE, agent_did=A.did, **extra)


TRUST_P = trusted((P, PQ_P))
H = sign_grant(P, terms(), pq_signer=PQ_P)                          # hybrid, with pub
H_NOPUB = sign_grant(P, terms(), pq_signer=PQ_P, include_pq_pub=False)
PLAIN = sign_grant(P, terms())

add("hybrid_with_pub",
    "Hybrid grant carrying pub. Without a trusted key, auto verifies it under the inline key; "
    "pq-required does not count an inline key.",
    **grant_vector(H), expect=list(OK),
    expected_pq={"auto": ok("verified", "verified", "inline"),
                 "pq-required": rej("not-checked", "key-untrusted", "inline")},
    pq_variants={
        "trusted-key": {"description": "The resolver holds the grantor's key.", "pq_trusted_keys": TRUST_P,
                        "expected_pq": both(ok("verified", "verified", "resolver"))},
        "pinned-key": {"description": "The binding store holds a pin for the grantor.",
                       "pq_pinned_keys": pinned(P, PQ_P),
                       "expected_pq": both(ok("verified", "verified", "pinned"))},
        "trust-inline-pub": {"description": "The verifier opted in to in-object keys.", "pq_trust_inline_pub": True,
                             "expected_pq": both(ok("verified", "verified", "inline"))},
    })

add("hybrid_without_pub",
    "Hybrid grant without pub (header-sized). Without a key from elsewhere it cannot be checked.",
    **grant_vector(H_NOPUB), expect=list(OK),
    expected_pq={"auto": ok("not-checked", "key-unavailable"),
                 "pq-required": rej("not-checked", "key-unavailable")},
    pq_variants={
        "trusted-key": {"description": "The resolver holds the grantor's key.", "pq_trusted_keys": TRUST_P,
                        "expected_pq": both(ok("verified", "verified", "resolver"))},
        "pinned-key": {"description": "A pin that recorded the key supplies it.", "pq_pinned_keys": pinned(P, PQ_P),
                       "expected_pq": both(ok("verified", "verified", "pinned"))},
    })

_t = copy.deepcopy(H)
_sig = bytearray(base64.b64decode(container(_t)["signatures"][0]["sig"]))
_sig[0] ^= 0xFF
container(_t)["signatures"][0]["sig"] = base64.b64encode(bytes(_sig)).decode()
add("pq_signature_tampered",
    "One byte of the ML-DSA signature flipped and the Ed25519 signature recomputed: the classical "
    "signature is valid, the post-quantum one is not.",
    **grant_vector(resign(_t, P)), expect=list(OK),
    expected_pq=both(rej("failed", "bad-signature", "inline")),
    pq_variants={"trusted-key": {"description": "Same, with the grantor's key trusted.",
                                 "pq_trusted_keys": TRUST_P,
                                 "expected_pq": both(rej("failed", "bad-signature", "resolver"))}})

_k = copy.deepcopy(H)
container(_k)["signatures"][0]["kid"] = kid(PQ_X)
add("kid_mismatch", "kid names another key than pub carries; Ed25519 recomputed.",
    **grant_vector(resign(_k, P)), expect=list(OK), expected_pq=both(rej("failed", "kid-mismatch", "inline")))

_u = copy.deepcopy(H)
container(_u)["signatures"][0]["alg"] = "ed25519"
add("unknown_alg", "An entry names an algorithm outside ML-DSA (ed25519 included); Ed25519 recomputed.",
    **grant_vector(resign(_u, P)), expect=list(OK), expected_pq=both(rej("failed", "unknown-alg")))

_m = copy.deepcopy(H)
_m["extensions"][PQ_EXTENSION_KEY] = {"v": 2, "signatures": container(H)["signatures"]}
add("malformed_container", "Container version 2 is not a version 1 container; Ed25519 recomputed.",
    **grant_vector(resign(_m, P)), expect=list(OK), expected_pq=both(rej("failed", "malformed-container")))

add("no_container", "A plain dat/0.1 grant. auto accepts it and says the post-quantum signature was not "
    "checked; pq-required rejects it; a pin for the grantor makes auto reject it too.",
    **grant_vector(PLAIN), expect=list(OK),
    expected_pq={"auto": ok("not-checked", "no-container"), "pq-required": rej("not-checked", "no-container")},
    pq_variants={"pinned-key": {"description": "The grantor is pinned.", "pq_pinned_keys": pinned(P, PQ_P),
                                "expected_pq": both(rej("not-checked", "no-container"))}})

_s = copy.deepcopy(H)
del _s["extensions"]
add("container_stripped",
    "The hybrid grant with its container removed and Ed25519 recomputed by someone holding the Ed25519 "
    "key only. Indistinguishable from a plain grant, except by a pin.",
    **grant_vector(resign(_s, P)), expect=list(OK),
    expected_pq={"auto": ok("not-checked", "no-container"), "pq-required": rej("not-checked", "no-container")},
    pq_variants={"pinned-key": {"description": "The grantor is pinned.", "pq_pinned_keys": pinned(P, PQ_P),
                                "expected_pq": both(rej("not-checked", "no-container"))}})

# An Ed25519 forger replaces the container with one made by an ML-DSA key of
# their own, puts that key in pub, and re-signs classically. The grant is
# consistent in every respect a verifier can check from the grant alone.
_f = {k: v for k, v in H.items() if k not in ("signature", "extensions")}
_f = sign_grant(P, _f, pq_signer=PQ_X)
add("attacker_supplied_pub",
    "The container was replaced with one signed by an attacker's ML-DSA key, carried in pub, and the "
    "Ed25519 signature recomputed. Only a key the verifier already trusts tells it apart.",
    **grant_vector(_f), expect=list(OK),
    expected_pq={"auto": ok("verified", "verified", "inline"),
                 "pq-required": rej("not-checked", "key-untrusted", "inline")},
    pq_variants={
        "trusted-key": {"description": "The resolver holds the grantor's real key: kid does not match it.",
                        "pq_trusted_keys": TRUST_P, "expected_pq": both(rej("failed", "kid-mismatch", "resolver"))},
        "pinned-key": {"description": "The grantor is pinned to its real key.", "pq_pinned_keys": pinned(P, PQ_P),
                       "expected_pq": both(rej("failed", "binding-mismatch"))},
    })

# Two grantors, each with its own trusted ML-DSA key. A grant in Q's name carries
# a valid ML-DSA signature made with P's key. P's key is trusted -- for P only.
_two = sign_grant(Q, terms(), pq_signer=PQ_P, include_pq_pub=False)
add("key_trusted_for_another_grantor",
    "Grant issued by Q, signed with P's ML-DSA key (no pub). The verifier trusts P's key for P and Q's key "
    "for Q. P's key does not vouch for Q.",
    **grant_vector(_two), expect=list(OK),
    pq_trusted_keys=trusted((P, PQ_P), (Q, PQ_Q)),
    expected_pq=both(rej("failed", "kid-mismatch", "resolver")))

# --- chains: the policy reaches every ancestor ------------------------------


def child(parent: dict[str, Any], **sign: Any) -> dict[str, Any]:
    return sign_grant(A, terms(grantee=A2, human_summary="Sub: <=$30, Example Stationery Ltd only.",
                               stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000,
                                          "counterparty_allowlist": ["domain:stationery.example"]},
                               parent_grant_id=parent["grant_id"]), **sign)


def chain_vector(leaf: dict[str, Any], grants: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    receipt = {"issuer_did": A2.did, "issued_at": PURCHASE, "receipt_id": "rcpt-0001",
               "authority_chain": [leaf["grant_id"]], "action": act(amount_cents=2500)}
    return dict(kind="chain", receipt=receipt, grants=grants, **extra)


TRUST_PA = trusted((P, PQ_P), (A, PQ_A))
C_H = child(H, pq_signer=PQ_A)
add("chain_both_hybrid",
    "Root (principal) and child (agent) are both hybrid. Each key is trusted for its own grantor.",
    **chain_vector(C_H, [H, C_H]), expect=list(OK),
    expected_pq={"auto": ok("verified", "verified", "inline"),
                 "pq-required": rej("not-checked", "key-untrusted", "inline")},
    pq_variants={
        "trusted-keys": {"description": "Both grantors' keys are trusted.", "pq_trusted_keys": TRUST_PA,
                         "expected_pq": both(ok("verified", "verified", "resolver"))},
        "only-agent-trusted": {"description": "Only the agent's key is trusted; the root rests on its inline key.",
                               "pq_trusted_keys": trusted((A, PQ_A)),
                               "expected_pq": {"auto": ok("not-checked", "key-untrusted", "inline"),
                                               "pq-required": rej("not-checked", "key-untrusted", "inline")}},
    })

PLAIN_ROOT = sign_grant(P, terms())
C_ON_PLAIN = child(PLAIN_ROOT, pq_signer=PQ_A)
add("chain_root_without_container",
    "Hybrid child under a plain root. pq-required must reject at the root even though the leaf verifies.",
    **chain_vector(C_ON_PLAIN, [PLAIN_ROOT, C_ON_PLAIN]), expect=list(OK), pq_trusted_keys=TRUST_PA,
    expected_pq={"auto": ok("not-checked", "no-container"), "pq-required": rej("not-checked", "no-container")})

_tr = copy.deepcopy(H)
_trs = bytearray(base64.b64decode(container(_tr)["signatures"][0]["sig"]))
_trs[-1] ^= 0x01
container(_tr)["signatures"][0]["sig"] = base64.b64encode(bytes(_trs)).decode()
_tr = resign(_tr, P)
C_ON_TAMPERED = child(_tr, pq_signer=PQ_A)
add("chain_ancestor_pq_signature_tampered",
    "The root's ML-DSA signature is wrong (Ed25519 recomputed). The leaf is fine. auto rejects at the root.",
    **chain_vector(C_ON_TAMPERED, [_tr, C_ON_TAMPERED]), expect=list(OK), pq_trusted_keys=TRUST_PA,
    expected_pq=both(rej("failed", "bad-signature", "resolver")))


def main() -> None:
    force = "--force" in sys.argv[1:]
    OUT.mkdir(parents=True, exist_ok=True)
    written = kept = 0
    for i, v in enumerate(vectors):
        path = OUT / f"pq-{i:02d}-{v['name']}.json"
        if path.exists() and not force:
            kept += 1
            continue
        path.write_text(json.dumps(v, indent=2, sort_keys=True) + "\n")
        written += 1
    print(f"wrote {written}, kept {kept} existing (use --force to re-sign) in {OUT}")


if __name__ == "__main__":
    main()
