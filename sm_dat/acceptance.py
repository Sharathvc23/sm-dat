"""Grantee acceptance (SPEC §6.3) — the second signature on a grant.

A DAT is signed by its grantor alone. The grantee is only named in it, so a grant
says "I let this agent act for me" and nothing about whether that agent agreed.
When the grantee belongs to someone else, that is half a relationship.

An **acceptance** is the grantee's own signed statement that it has seen one
exact grant and agrees to act under it. It is a separate object carried next to
the grant: the grant's bytes, signature and digest are untouched, so a verifier
that does not ask for acceptances sees nothing new.

* :func:`accept_grant` — the grantee checks the grant and signs an acceptance.
* :func:`verify_acceptance` — is this acceptance the grantee's, for this grant?
* :func:`verify_authority_chain_accepted` — :func:`sm_dat.verify_authority_chain`,
  and every grant the verdict rests on was accepted by its grantee before the
  action.

Crypto is the same as for a grant: JCS canonicalization and Ed25519 from
``sm_arp``. Acceptances carry no post-quantum signature in this revision.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from typing import Any

from sm_arp import Identity, canonical_bytes, dat_digest, now_iso, pubkey_from_did

from .grant import MAX_SIGNATURE_CHARS, ed25519_key_problem
from .pq import MAX_GRANTOR_DID_CHARS
from .verify import (
    INDETERMINATE,
    SATISFIED,
    VIOLATED,
    Verdict,
    check_grant_signatures,
    parse_rfc3339,
    verify_authority_chain_trace,
)

ACCEPTANCE_VERSION = "dat-acceptance/0.1"

_MEMBERS = ("version", "grant_id", "grant_digest", "grantee_did", "accepted_at", "signature")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class AcceptanceRefused(ValueError):
    """:func:`accept_grant` will not sign. ``verdict`` says why."""

    def __init__(self, verdict: Verdict) -> None:
        super().__init__(f"{verdict.reason}: {verdict.detail}" if verdict.detail else verdict.reason)
        self.verdict = verdict


def grant_digest(grant: dict[str, Any]) -> str:
    """``sha256:<hex>`` over the full signed grant: the value an acceptance
    commits to. It is the digest an ARP ``authority_granted`` receipt commits to
    as well (SPEC §9.1), so the three cannot be separated."""
    return dat_digest(grant)


def accept_grant(
    grantee: Identity,
    grant: dict[str, Any],
    *,
    accepted_at: str | None = None,
    **signature_options: Any,
) -> dict[str, Any]:
    """Sign an acceptance of ``grant`` as its grantee.

    The grant is checked first: its structure and signatures
    (:func:`sm_dat.check_grant_signatures`, with ``signature_options`` such as
    ``pq_policy``), and that ``grantee`` is the DID it names. Accepting a grant
    that does not verify, or one made out to someone else, raises
    :class:`AcceptanceRefused`. Whether the terms are ones the grantee wants is
    the caller's decision, made before calling this.

    ``accepted_at`` defaults to now. It must be an RFC 3339 timestamp with an
    offset (``ValueError`` otherwise).
    """
    checked = check_grant_signatures(grant, **signature_options)
    if not checked.ok:
        raise AcceptanceRefused(checked)
    if grant["grantee_did"] != grantee.did:
        raise AcceptanceRefused(
            Verdict(VIOLATED, "grantee_mismatch", grant["grant_id"], "the grant names another grantee")
        )
    when = accepted_at or now_iso()
    if parse_rfc3339(when) is None:
        raise ValueError(f"accepted_at must be an RFC 3339 timestamp with a UTC offset: {when!r}")
    acceptance: dict[str, Any] = {
        "version": ACCEPTANCE_VERSION,
        "grant_id": grant["grant_id"],
        "grant_digest": grant_digest(grant),
        "grantee_did": grantee.did,
        "accepted_at": when,
    }
    signature = grantee.sign(canonical_bytes(acceptance, include_signature=False))
    acceptance["signature"] = base64.b64encode(signature).decode("ascii")
    return acceptance


def _signature_ok(acceptance: dict[str, Any]) -> bool:
    """The Ed25519 signature over the acceptance without ``signature``, under
    ``grantee_did``. Canonical base64 only: one signature, one spelling."""
    try:
        did, text = acceptance["grantee_did"], acceptance["signature"]
        if len(did) > MAX_GRANTOR_DID_CHARS or len(text) > MAX_SIGNATURE_CHARS:
            return False
        public_key = pubkey_from_did(did)
        if ed25519_key_problem(public_key.public_bytes_raw()) is not None:
            return False
        raw = base64.b64decode(text, validate=True)
        if base64.b64encode(raw).decode("ascii") != text:
            return False
        public_key.verify(raw, canonical_bytes(acceptance, include_signature=False))
        return True
    except Exception:  # noqa: BLE001 — any failure is a non-verifying signature
        return False


def verify_acceptance(
    acceptance: Any,
    grant: dict[str, Any],
    *,
    at: str | None = None,
    **signature_options: Any,
) -> Verdict:
    """Is ``acceptance`` the grantee's acceptance of exactly this ``grant``?

    In order (SPEC §6.3):

    1. the grant's structure and signatures verify
       (:func:`sm_dat.check_grant_signatures`, with ``signature_options``). If
       not, that verdict is returned;
    2. the acceptance has exactly the six members, all strings, ``version`` is
       ``dat-acceptance/0.1``, ``grant_digest`` is ``sha256:<64 hex>`` and
       ``accepted_at`` is RFC 3339 with an offset. Otherwise
       ``VIOLATED(acceptance_malformed)``;
    3. it names this grant: ``grant_id`` and ``grant_digest`` are the grant's,
       and ``grantee_did`` is the grant's ``grantee_did``. Otherwise
       ``VIOLATED(acceptance_grant_mismatch)``;
    4. its signature verifies under ``grantee_did``. Otherwise
       ``VIOLATED(acceptance_bad_signature)``;
    5. with ``at``: ``accepted_at`` is not later than ``at``, compared as
       instants. Otherwise ``VIOLATED(acceptance_not_yet)``. An ``at`` that is
       not RFC 3339 with an offset is ``VIOLATED(malformed)``.

    ``accepted_at`` is the grantee's own claim, like every timestamp here.
    Never raises on a malformed acceptance or grant.
    """
    checked = check_grant_signatures(grant, **signature_options)
    if not checked.ok:
        return checked
    gid = grant["grant_id"]

    def violated(reason: str, detail: str) -> Verdict:
        return Verdict(VIOLATED, reason, gid, detail)

    if not isinstance(acceptance, dict) or set(acceptance) != set(_MEMBERS):
        return violated("acceptance_malformed", "an acceptance has exactly: " + ", ".join(_MEMBERS))
    for name in _MEMBERS:
        if not isinstance(acceptance[name], str):
            return violated("acceptance_malformed", f"{name} is not a string")
    if acceptance["version"] != ACCEPTANCE_VERSION:
        return violated("acceptance_malformed", f"version is not {ACCEPTANCE_VERSION}")
    if not _DIGEST.fullmatch(acceptance["grant_digest"]):
        return violated("acceptance_malformed", "grant_digest is not sha256:<64 lowercase hex>")
    accepted = parse_rfc3339(acceptance["accepted_at"])
    if accepted is None:
        return violated("acceptance_malformed", "accepted_at is not an RFC 3339 timestamp with an offset")

    if acceptance["grant_id"] != gid:
        return violated("acceptance_grant_mismatch", "the acceptance names another grant_id")
    if acceptance["grant_digest"] != grant_digest(grant):
        return violated("acceptance_grant_mismatch", "grant_digest is not the digest of this grant")
    if acceptance["grantee_did"] != grant["grantee_did"]:
        return violated("acceptance_grant_mismatch", "the acceptance is not by the grant's grantee")

    if not _signature_ok(acceptance):
        return violated("acceptance_bad_signature", "the signature does not verify under grantee_did")

    if at is not None:
        moment = parse_rfc3339(at)
        if moment is None:
            return violated("malformed", "at is not an RFC 3339 timestamp with an offset")
        if accepted > moment:
            return violated("acceptance_not_yet", "the grant was accepted after this instant")
    return Verdict(SATISFIED, "ok", gid)


def verify_authority_chain_accepted(
    receipt: dict[str, Any],
    grants: dict[str, dict[str, Any]],
    acceptances: Mapping[str, Any],
    **options: Any,
) -> Verdict:
    """:func:`sm_dat.verify_authority_chain`, plus: every grant the verdict rests
    on was accepted by its grantee no later than the action (SPEC §6.3).

    ``acceptances`` maps ``grant_id`` to the acceptance the verifier holds for
    it. ``options`` are those of :func:`sm_dat.verify_authority_chain`.

    The chain is verified first, unchanged. If it is not ``SATISFIED`` that
    verdict is returned as it is: acceptance never turns a refusal into anything
    else. If it is, each grant on each walked path, from the grant the receipt
    cites up to its root, needs an acceptance. An initial-bind grant (§3.0)
    authorizes nothing and needs none. For the first grant that falls short:

    * no acceptance held for it → ``INDETERMINATE(acceptance_unknown)``. One may
      exist that this verifier was not given, so this is not a refusal;
    * the acceptance held does not verify at the receipt's ``issued_at`` → the
      ``VIOLATED`` verdict of :func:`verify_acceptance`.

    Otherwise the chain's own ``SATISFIED`` verdict is returned, with its
    signature report.
    """
    trace = verify_authority_chain_trace(receipt, grants, **options)
    verdict = trace.aggregate
    if not verdict.ok:
        return verdict
    if not isinstance(acceptances, Mapping):
        raise TypeError("acceptances must be a mapping of grant_id to acceptance")
    signature_options = {k: v for k, v in options.items() if k.startswith("pq_") and k != "pq_pin_new"}
    issued_at = receipt.get("issued_at")
    for chain in trace.chains:
        for node in chain:
            if node.is_initial_bind:
                continue
            if node.grant_id not in acceptances:
                return Verdict(
                    INDETERMINATE, "acceptance_unknown", node.grant_id,
                    "no acceptance is held for this grant",
                )
            grant = grants.get(node.grant_id)
            if grant is None:  # the walk only reaches grants it was given
                return Verdict(INDETERMINATE, "acceptance_unknown", node.grant_id, "grant not held")
            accepted = verify_acceptance(
                acceptances[node.grant_id], grant, at=issued_at, **signature_options
            )
            if not accepted.ok:
                return accepted
    return verdict
