"""DAT envelope construction, signing, and signature verification.

Crypto is reused from ``sm_arp`` — JCS canonicalization, Ed25519, did:key — so a
DAT and an ARP receipt share the exact same signing path. The one difference:
a DAT is signed by the **grantor** (the principal), not the agent. See SPEC §8.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone
from collections.abc import Callable, Iterable, Sequence
from typing import TYPE_CHECKING, Any

from sm_arp import Identity, canonical_bytes, now_iso, pubkey_from_did

from . import pq as _pq

if TYPE_CHECKING:
    from sm_signing import Signer

DAT_VERSION = "dat/0.1"


def _parse_rfc3339(ts: Any) -> datetime | None:
    """Aware UTC datetime, or None when ``ts`` is not an RFC 3339 string with
    an offset. Mirrors ``sm_dat.verify.parse_rfc3339`` (which cannot be
    imported here without a cycle); the verifier is the normative copy."""
    if not isinstance(ts, str) or not ts:
        return None
    try:
        d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return None if d.tzinfo is None else d.astimezone(timezone.utc)


def build_grant(
    *,
    grantee_did: str,
    action_categories: Iterable[str],
    not_after: str,
    human_summary: str,
    not_before: str | None = None,
    stateless: dict[str, Any] | None = None,
    stateful: dict[str, Any] | None = None,
    predicate: str | None = None,
    parent_grant_id: str | None = None,
    max_depth: int = 4,
    revocation: dict[str, Any] | None = None,
    issued_at: str | None = None,
    grantor_did: str | None = None,
    grant_id: str | None = None,
    alt_summaries: list[dict[str, str]] | None = None,
    authorization_ceremony: dict[str, Any] | None = None,
    initial_bind: bool = False,
) -> dict[str, Any]:
    """Construct an unsigned DAT envelope (SPEC §3). Validates structure only;
    ``grantor_did`` and ``grant_id`` may be left None and are filled by
    :func:`sign_grant`. ``initial_bind=True`` permits an empty scope (SPEC §3.3)."""
    cats = list(action_categories)
    if not cats and not initial_bind:
        raise ValueError("action_categories must be non-empty")
    if len(human_summary) > 280:
        raise ValueError("human_summary exceeds 280 code points")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise ValueError("max_depth must be a non-negative integer")
    nb = not_before or issued_at or now_iso()
    for name, ts in (("not_before", nb), ("not_after", not_after), ("issued_at", issued_at or nb)):
        if _parse_rfc3339(ts) is None:
            raise ValueError(f"{name} must be an RFC 3339 timestamp with a UTC offset: {ts!r}")
    grant: dict[str, Any] = {
        "version": DAT_VERSION,
        "grant_id": grant_id,
        "grantor_did": grantor_did,
        "grantee_did": grantee_did,
        "issued_at": issued_at or nb,
        "not_before": nb,
        "not_after": not_after,
        "human_summary": human_summary,
        "scope": {
            "action_categories": cats,
            "stateless": dict(stateless or {}),
            "stateful": dict(stateful or {}),
            "predicate": predicate,
        },
        "delegation": {"parent_grant_id": parent_grant_id, "max_depth": max_depth},
        "revocation": revocation,
        "authorization_ceremony": authorization_ceremony,
    }
    if alt_summaries:
        grant["alt_summaries"] = alt_summaries
    if initial_bind:
        grant["initial_bind"] = True
    return grant


def build_initial_bind(
    *,
    grantee_did: str,
    not_after: str,
    human_summary: str | None = None,
    not_before: str | None = None,
    issued_at: str | None = None,
    grantor_did: str | None = None,
) -> dict[str, Any]:
    """The implicit principal↔agent bind recorded at registration (SPEC §3.3).

    Fail-closed: its scope is empty, so it authorizes *nothing* requiring a DAT —
    it only attests that the binding exists. An action verified against an
    initial-bind grant alone is ``VIOLATED(initial_bind_authorizes_nothing)``,
    which a verifier can distinguish from "no grant at all" (no authority chain).
    """
    return build_grant(
        grantee_did=grantee_did,
        action_categories=[],
        not_after=not_after,
        human_summary=human_summary or "Initial bind: principal↔agent; authorizes nothing.",
        not_before=not_before,
        issued_at=issued_at,
        grantor_did=grantor_did,
        initial_bind=True,
    )


def grant_canonical_for(grant: dict[str, Any]) -> Callable[[dict[str, Any]], bytes]:
    """``container -> bytes``: the §8 canonical bytes of ``grant`` (no
    ``signature``) with ``container`` in place of the hybrid container it
    carries. This is the ``C`` of the post-quantum signing input (SPEC §8.1)."""

    def canonical_for(container: dict[str, Any]) -> bytes:
        body = dict(grant)
        extensions = grant.get("extensions")
        body["extensions"] = {**(extensions if isinstance(extensions, dict) else {}), _pq.PQ_EXTENSION_KEY: container}
        return canonical_bytes(body, include_signature=False)

    return canonical_for


def sign_grant(
    grantor: Identity,
    grant: dict[str, Any],
    *,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> dict[str, Any]:
    """Stamp ``grantor_did`` / ``grant_id`` (if absent) then Ed25519-sign the
    JCS-canonical envelope with the grantor's key (SPEC §8).

    ``pq_signer`` makes the grant a **hybrid** grant (SPEC §8.1): an ML-DSA
    signer (or several) from the ``pq`` extra signs the grant as well, and the
    signatures are stored in ``extensions["stellarminds.ai.hybrid_signatures"]``.
    Signing is nested: the ML-DSA signature covers the envelope (``grant_id`` and
    ``grantor_did`` included) without any ``sig`` value and without
    ``signature``; the Ed25519 signature is then computed exactly as for any
    grant, over an envelope that includes the finished container, so every
    ``dat/0.1`` verifier still accepts the grant. ``include_pq_pub=False`` leaves
    the ML-DSA public key out of the container (1,952 bytes for ML-DSA-65); a
    verifier then needs a key resolver or a pin that recorded the key.

    A derived ``grant_id`` of a hybrid grant is computed over the envelope with
    the container whose entries have no ``sig`` yet, so it names the grant's
    terms and its ML-DSA key(s), and does not depend on the randomized ML-DSA
    signature.

    Without ``pq_signer`` the grant is byte-for-byte what it always was.
    ``grantor`` stays an Ed25519 identity either way. Raises
    :class:`sm_dat.PQUnavailableError` when ``pq_signer`` is given and the ``pq``
    extra is not installed.
    """
    if not isinstance(include_pq_pub, bool):
        raise TypeError("include_pq_pub must be a bool")
    g = {k: v for k, v in grant.items() if k != "signature"}
    g["grantor_did"] = grantor.did
    if pq_signer is not None:
        extensions = g.get("extensions")
        if extensions is not None and not isinstance(extensions, dict):
            raise ValueError("extensions must be an object")
        if extensions and _pq.PQ_EXTENSION_KEY in extensions:
            raise ValueError(f"extensions already has {_pq.PQ_EXTENSION_KEY!r}; pass pq_signer or it, not both")
        # Nested signing (SPEC §8.1): entries without `sig` go in first, so the
        # derived grant_id and the ML-DSA signing input both see alg/kid/pub.
        prepared = _pq.prepare(pq_signer, include_pub=include_pq_pub)
        g["extensions"] = {**(extensions or {}), _pq.PQ_EXTENSION_KEY: prepared}
    if not g.get("grant_id"):
        content = {k: v for k, v in g.items() if k != "grant_id"}
        digest = hashlib.sha256(canonical_bytes(content, include_signature=False)).hexdigest()[:16]
        g["grant_id"] = f"dat:{grantor.did}:{digest}"
    if pq_signer is not None:
        prepared = g["extensions"][_pq.PQ_EXTENSION_KEY]
        g["extensions"][_pq.PQ_EXTENSION_KEY] = _pq.sign_container(pq_signer, grant_canonical_for(g), prepared)
    sig = grantor.sign(canonical_bytes(g, include_signature=False))
    g["signature"] = base64.b64encode(sig).decode("ascii")
    return g


def pq_signing_input(grant: dict[str, Any]) -> bytes:
    """The exact bytes an ML-DSA key signs for a hybrid grant (SPEC §8.1): the
    profile identifier ``sm-signing/hybrid/v1``, one zero byte, then the grant's
    canonical bytes computed without ``signature`` and with every container
    entry's ``sig`` absent.

    Raises ``ValueError`` if ``grant`` carries no container, and
    :class:`sm_dat.PQUnavailableError` without the ``pq`` extra.
    """
    present, container = _pq.find_container(grant)
    if not present:
        raise ValueError(f"grant has no {_pq.PQ_EXTENSION_KEY!r} extension")
    return _pq.signing_input(container, grant_canonical_for(grant))


#: The longest ``signature`` text decoded. An Ed25519 signature is 88 characters
#: of base64; anything far longer is refused before it is decoded.
MAX_SIGNATURE_CHARS = 128


def verify_grant_signature(grant: dict[str, Any]) -> bool:
    """True iff ``grant.signature`` verifies under ``grantor_did``'s key over the
    canonical envelope. Unlike ``sm_arp.verify_signature`` (which keys off
    ``issuer_did``), a DAT is keyed off ``grantor_did``.

    Ed25519 only: this ignores any post-quantum container (it is the
    ``pq_policy="classical"`` check). :func:`sm_dat.check_grant_signatures` and
    the verify functions apply a post-quantum policy as well. ``grantor_did`` and
    ``signature`` are length-checked before they are decoded. Never raises."""
    try:
        did, sig_text = grant["grantor_did"], grant["signature"]
        if not isinstance(did, str) or len(did) > _pq.MAX_GRANTOR_DID_CHARS:
            return False
        if not isinstance(sig_text, str) or len(sig_text) > MAX_SIGNATURE_CHARS:
            return False
        pub = pubkey_from_did(did)
        sig = base64.b64decode(sig_text)
        pub.verify(sig, canonical_bytes(grant, include_signature=False))
        return True
    except Exception:  # noqa: BLE001 — any failure is a non-verifying signature
        return False
