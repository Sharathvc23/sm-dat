"""Grantee acceptance and withdrawal (SPEC §6.3) — the grantee's side of a grant.

A DAT is signed by its grantor alone. The grantee is only named in it, so a grant
says "I let this agent act for me" and nothing about whether that agent agreed.
When the grantee belongs to someone else, that is half a relationship.

An **acceptance** is the grantee's own signed statement that it has seen one
exact grant and agrees to act under it. A **withdrawal** is its signed statement
that from some instant it no longer does. Both are separate objects carried next
to the grant: the grant's bytes, signature and digest are untouched, so a
verifier that does not ask for them sees nothing new.

* :func:`accept_grant` — the grantee checks the grant and signs an acceptance.
* :func:`verify_acceptance` — is this acceptance the grantee's, for this grant?
* :func:`withdraw_from_grant` — the grantee signs that it stops acting under it.
* :func:`verify_withdrawal` — is this withdrawal the grantee's, for this grant?
* :func:`verify_authority_chain_accepted` — :func:`sm_dat.verify_authority_chain`,
  and every grant the verdict rests on was accepted by its grantee before the
  action and not withdrawn from by then.

Crypto is the same as for a grant: JCS canonicalization and Ed25519 from
``sm_arp``. Neither object carries a post-quantum signature in this revision.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from typing import Any

from sm_arp import Identity, dat_digest, now_iso

from .grant import sign_detached, signature_verifies
from .verify import (
    INDETERMINATE,
    SATISFIED,
    VIOLATED,
    Verdict,
    check_grant_signatures,
    parse_rfc3339,
    split_pin,
    verify_authority_chain_trace,
)

ACCEPTANCE_VERSION = "dat-acceptance/0.1"
WITHDRAWAL_VERSION = "dat-withdrawal/0.1"

#: Why a grantee withdraws. The verifier treats them alike; the reason is for
#: whoever reads the record.
WITHDRAWAL_REASONS = (
    "declined",          # it does not take the grant up
    "ended",             # it stops acting under a grant it had accepted
    "key_compromise",    # its key may be in other hands
    "superseded",        # a newer grant replaces this one
    "terms_disputed",    # it does not accept how the grant is being used or read
)

_MEMBERS = ("version", "grant_id", "grant_digest", "grantee_did", "accepted_at", "signature")
_WITHDRAWAL_MEMBERS = (
    "version", "grant_id", "grant_digest", "grantee_did", "withdrawn_at", "reason", "signature",
)
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class AcceptanceRefused(ValueError):
    """:func:`accept_grant` will not sign. ``verdict`` says why."""

    def __init__(self, verdict: Verdict) -> None:
        super().__init__(f"{verdict.reason}: {verdict.detail}" if verdict.detail else verdict.reason)
        self.verdict = verdict


def _check_as_grantee(
    grantee: Identity, grant: dict[str, Any], signature_options: dict[str, Any]
) -> Callable[[], None]:
    """What a grantee checks before it signs anything about ``grant``: the grant's
    structure and signatures, and that it is the grantee named, by someone else.
    Raises :class:`AcceptanceRefused`.

    Returns the step that writes a ``pq_pin_new`` pin, for the caller to run
    last, when its own checks have passed too: a refusal leaves no pin behind."""
    options, pin = split_pin(signature_options)
    checked = check_grant_signatures(grant, **options)
    if not checked.ok:
        raise AcceptanceRefused(checked)
    if grant["grantee_did"] != grantee.did:
        raise AcceptanceRefused(
            Verdict(VIOLATED, "grantee_mismatch", grant["grant_id"], "the grant names another grantee")
        )
    if grant["grantor_did"] == grant["grantee_did"]:
        raise AcceptanceRefused(
            Verdict(VIOLATED, "self_grant", grant["grant_id"], "grantor_did == grantee_did")
        )

    def write_pin() -> None:
        if pin:
            pinned = check_grant_signatures(grant, **options, pq_pin_new=True)
            if not pinned.ok:
                raise AcceptanceRefused(pinned)

    return write_pin


def _timestamp(value: str | None, name: str) -> str:
    """``value``, or now when it is ``None``. ``ValueError`` unless it is an RFC
    3339 timestamp with an offset: an empty string is not "now"."""
    when = now_iso() if value is None else value
    if parse_rfc3339(when) is None:
        raise ValueError(f"{name} must be an RFC 3339 timestamp with a UTC offset: {when!r}")
    return when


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
    ``pq_policy``), that ``grantee`` is the DID it names, and that it is not a
    grant to oneself. Otherwise :class:`AcceptanceRefused`.

    Nothing else is checked. The grant may be expired, not yet valid, revoked or
    from a grantor the caller has no reason to trust, and whether its terms are
    ones the grantee wants is the caller's decision, made before calling this.
    With ``pq_policy="classical"`` a wrong post-quantum signature is not noticed,
    and a verifier with another policy will refuse the grant.

    ``accepted_at`` defaults to now. It must be an RFC 3339 timestamp with an
    offset (``ValueError`` otherwise).
    """
    write_pin = _check_as_grantee(grantee, grant, signature_options)
    when = _timestamp(accepted_at, "accepted_at")
    write_pin()
    return sign_detached(grantee, {
        "version": ACCEPTANCE_VERSION,
        "grant_id": grant["grant_id"],
        "grant_digest": grant_digest(grant),
        "grantee_did": grantee.did,
        "accepted_at": when,
    })


def _acceptance_problem(acceptance: Any, grant: dict[str, Any]) -> tuple[str, str] | None:
    """Why ``acceptance`` does not count for ``grant`` (which has passed its
    signature check), as ``(reason, detail)``, or ``None`` when it counts."""
    if not isinstance(acceptance, dict) or set(acceptance) != set(_MEMBERS):
        return "acceptance_malformed", "an acceptance has exactly: " + ", ".join(_MEMBERS)
    for name in _MEMBERS:
        if not isinstance(acceptance[name], str):
            return "acceptance_malformed", f"{name} is not a string"
    if acceptance["version"] != ACCEPTANCE_VERSION:
        return "acceptance_malformed", f"version is not {ACCEPTANCE_VERSION}"
    if not _DIGEST.fullmatch(acceptance["grant_digest"]):
        return "acceptance_malformed", "grant_digest is not sha256:<64 lowercase hex>"
    if parse_rfc3339(acceptance["accepted_at"]) is None:
        return "acceptance_malformed", "accepted_at is not an RFC 3339 timestamp with an offset"

    if acceptance["grant_id"] != grant["grant_id"]:
        return "acceptance_grant_mismatch", "the acceptance names another grant_id"
    if acceptance["grant_digest"] != grant_digest(grant):
        return "acceptance_grant_mismatch", "grant_digest is not the digest of this grant"
    if acceptance["grantee_did"] != grant["grantee_did"]:
        return "acceptance_grant_mismatch", "the acceptance is not by the grant's grantee"

    if not signature_verifies(acceptance, acceptance["grantee_did"]):
        return "acceptance_bad_signature", "the signature does not verify under grantee_did"
    return None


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
       not RFC 3339 with an offset is ``VIOLATED(acceptance_instant_malformed)``.
       Without ``at`` (``None``) no instant is compared: the answer is only
       whether the acceptance is genuine.

    ``accepted_at`` is the grantee's own claim, like every timestamp here.
    Never raises on a malformed acceptance or grant.
    """
    checked = check_grant_signatures(grant, **signature_options)
    if not checked.ok:
        return checked
    gid = grant["grant_id"]
    problem = _acceptance_problem(acceptance, grant)
    if problem is not None:
        return Verdict(VIOLATED, problem[0], gid, problem[1])
    if at is not None:
        moment = parse_rfc3339(at)
        if moment is None:
            return Verdict(VIOLATED, "acceptance_instant_malformed", gid,
                           "at is not an RFC 3339 timestamp with an offset")
        if parse_rfc3339(acceptance["accepted_at"]) > moment:  # type: ignore[operator]
            return Verdict(VIOLATED, "acceptance_not_yet", gid,
                           "the grant was accepted after this instant")
    return Verdict(SATISFIED, "ok", gid)


def withdraw_from_grant(
    grantee: Identity,
    grant: dict[str, Any],
    *,
    reason: str,
    withdrawn_at: str | None = None,
    **signature_options: Any,
) -> dict[str, Any]:
    """Sign a withdrawal from ``grant`` as its grantee: from ``withdrawn_at`` on,
    the grantee does not act under this grant.

    The grant is checked as for :func:`accept_grant`: it verifies, and
    ``grantee`` is the DID it names (:class:`AcceptanceRefused` otherwise).
    ``reason`` is one of :data:`WITHDRAWAL_REASONS` and ``withdrawn_at``, which
    defaults to now, is RFC 3339 with an offset (``ValueError`` otherwise).

    A withdrawal is final for this grant: nothing undoes it, and a later
    acceptance of the same grant does not. To resume, the grantor issues a new
    grant. No earlier acceptance is needed: withdrawing from a grant that was
    never accepted is how a grantee declines it on the record.
    """
    write_pin = _check_as_grantee(grantee, grant, signature_options)
    if not isinstance(reason, str) or reason not in WITHDRAWAL_REASONS:
        raise ValueError(f"reason must be one of {', '.join(WITHDRAWAL_REASONS)}")
    when = _timestamp(withdrawn_at, "withdrawn_at")
    write_pin()
    return sign_detached(grantee, {
        "version": WITHDRAWAL_VERSION,
        "grant_id": grant["grant_id"],
        "grant_digest": grant_digest(grant),
        "grantee_did": grantee.did,
        "withdrawn_at": when,
        "reason": reason,
    })


def _withdrawal_problem(withdrawal: Any, grant: dict[str, Any]) -> tuple[str, str] | None:
    """Why ``withdrawal`` does not count for ``grant`` (which has passed its
    signature check), as ``(reason, detail)``, or ``None`` when it counts."""
    if not isinstance(withdrawal, dict) or set(withdrawal) != set(_WITHDRAWAL_MEMBERS):
        return "withdrawal_malformed", "a withdrawal has exactly: " + ", ".join(_WITHDRAWAL_MEMBERS)
    for name in _WITHDRAWAL_MEMBERS:
        if not isinstance(withdrawal[name], str):
            return "withdrawal_malformed", f"{name} is not a string"
    if withdrawal["version"] != WITHDRAWAL_VERSION:
        return "withdrawal_malformed", f"version is not {WITHDRAWAL_VERSION}"
    if not _DIGEST.fullmatch(withdrawal["grant_digest"]):
        return "withdrawal_malformed", "grant_digest is not sha256:<64 lowercase hex>"
    if parse_rfc3339(withdrawal["withdrawn_at"]) is None:
        return "withdrawal_malformed", "withdrawn_at is not an RFC 3339 timestamp with an offset"
    if withdrawal["reason"] not in WITHDRAWAL_REASONS:
        return "withdrawal_malformed", "reason is not one this revision defines"

    if withdrawal["grant_id"] != grant["grant_id"]:
        return "withdrawal_grant_mismatch", "the withdrawal names another grant_id"
    if withdrawal["grant_digest"] != grant_digest(grant):
        return "withdrawal_grant_mismatch", "grant_digest is not the digest of this grant"
    if withdrawal["grantee_did"] != grant["grantee_did"]:
        return "withdrawal_grant_mismatch", "the withdrawal is not by the grant's grantee"

    if not signature_verifies(withdrawal, withdrawal["grantee_did"]):
        return "withdrawal_bad_signature", "the signature does not verify under grantee_did"
    return None


def verify_withdrawal(withdrawal: Any, grant: dict[str, Any], **signature_options: Any) -> Verdict:
    """Is ``withdrawal`` the grantee's withdrawal from exactly this ``grant``?

    In order (SPEC §6.3): the grant verifies (else its verdict is returned); the
    withdrawal has exactly its seven members, all strings, the right ``version``,
    a well-formed digest and timestamp and a known ``reason``
    (``VIOLATED(withdrawal_malformed)``); it names this grant and its grantee
    (``VIOLATED(withdrawal_grant_mismatch)``); its signature verifies under
    ``grantee_did`` (``VIOLATED(withdrawal_bad_signature)``).

    ``SATISFIED(ok)`` means the withdrawal is genuine, so the grant authorizes
    nothing from ``withdrawn_at`` on. Never raises on malformed input.
    """
    checked = check_grant_signatures(grant, **signature_options)
    if not checked.ok:
        return checked
    problem = _withdrawal_problem(withdrawal, grant)
    if problem is not None:
        return Verdict(VIOLATED, problem[0], grant["grant_id"], problem[1])
    return Verdict(SATISFIED, "ok", grant["grant_id"])


def _withdrawn(grant: dict[str, Any], withdrawals: tuple[Any, ...], at: datetime) -> Verdict | None:
    """``VIOLATED(acceptance_withdrawn)`` if a held withdrawal counts for
    ``grant`` and took effect no later than ``at``, else ``None``."""
    for withdrawal in withdrawals:
        if _withdrawal_problem(withdrawal, grant) is not None:
            continue
        if parse_rfc3339(withdrawal["withdrawn_at"]) <= at:  # type: ignore[operator]
            return Verdict(
                VIOLATED, "acceptance_withdrawn", grant["grant_id"],
                f"the grantee withdrew at {withdrawal['withdrawn_at']} ({withdrawal['reason']})",
            )
    return None


def _not_accepted(grant: dict[str, Any], acceptances: tuple[Any, ...], at: datetime) -> str | None:
    """``None`` if a held acceptance counts for ``grant`` and was made no later
    than ``at``. Otherwise what was found instead, for the verdict's detail."""
    found = "no acceptance is held for this grant"
    for acceptance in acceptances:
        problem = _acceptance_problem(acceptance, grant)
        if problem is None:
            if parse_rfc3339(acceptance["accepted_at"]) <= at:  # type: ignore[operator]
                return None
            found = f"the acceptance held was made after this instant ({acceptance['accepted_at']})"
        elif isinstance(acceptance, dict) and acceptance.get("grant_id") == grant["grant_id"]:
            if found.startswith("no acceptance"):
                found = f"an acceptance held for this grant does not count ({problem[0]})"
    return found


def _held(objects: Any, name: str) -> tuple[Any, ...]:
    """Caller-held objects as a tuple. ``None`` is none. A mapping stands for its
    values, and a value that is a list or tuple for its items (several objects
    filed under one key). Text is refused, since iterating it would silently
    yield characters."""
    if objects is None:
        return ()
    if isinstance(objects, str | bytes | bytearray):
        raise TypeError(f"{name} must be a mapping or an iterable of objects, not text")
    if not isinstance(objects, Mapping):
        return tuple(objects)
    held: list[Any] = []
    for value in objects.values():
        if isinstance(value, list | tuple):
            held.extend(value)
        else:
            held.append(value)
    return tuple(held)


def verify_authority_chain_accepted(
    receipt: dict[str, Any],
    grants: dict[str, dict[str, Any]],
    acceptances: Mapping[str, Any] | Iterable[Any] | None,
    *,
    withdrawals: Mapping[str, Any] | Iterable[Any] | None = None,
    **options: Any,
) -> Verdict:
    """:func:`sm_dat.verify_authority_chain`, plus: every grant the verdict rests
    on was accepted by its grantee no later than the action, and the grantee had
    not withdrawn from it by then (SPEC §6.3).

    ``acceptances`` and ``withdrawals`` are the objects the verifier holds, for
    any grants: an iterable of them, or a mapping whose values are objects or
    lists of objects. How they are filed carries no meaning. Each object says
    which grant it is for, and that is checked. ``options`` are those of
    :func:`sm_dat.verify_authority_chain`.

    The chain is verified first, unchanged. If it is not ``SATISFIED`` that
    verdict is returned as it is: acceptance never turns a refusal into anything
    else. If it is, each grant on each walked path, from the grant the receipt
    cites up to its root, is examined at the receipt's ``issued_at``. An
    initial-bind grant (§3.0) authorizes nothing and is skipped. For each of the
    others:

    * a held withdrawal counts and its ``withdrawn_at`` is no later than the
      action → ``VIOLATED(acceptance_withdrawn)``;
    * otherwise, a held acceptance counts and its ``accepted_at`` is no later
      than the action → the grant is accepted;
    * otherwise → ``INDETERMINATE(acceptance_unknown)``. An acceptance may exist
      that this verifier was not given, so this is not a refusal.

    An object counts when :func:`verify_acceptance` or :func:`verify_withdrawal`
    would say so for that grant. Objects that do not count are passed over: a
    forged, altered or misfiled object can neither stand in for an acceptance,
    nor end a grant, nor hide a genuine one that is also held.

    As everywhere in this library (§5.3), ``VIOLATED`` on any grant outranks
    ``INDETERMINATE`` on another: the first withdrawal found, in
    ``authority_chain`` order and leaf first, is returned; otherwise the first
    grant without an acceptance; otherwise the chain's own ``SATISFIED`` verdict,
    with its signature report. With ``pq_pin_new`` a pin is written only when
    that final verdict is ``SATISFIED``.
    """
    held_acceptances = _held(acceptances, "acceptances")
    held_withdrawals = _held(withdrawals, "withdrawals")
    options, pin = split_pin(options)
    trace = verify_authority_chain_trace(receipt, grants, **options)
    verdict = trace.aggregate
    if not verdict.ok:
        return verdict
    at = parse_rfc3339(receipt["issued_at"])
    assert at is not None  # the chain was SATISFIED at this instant

    unknown: Verdict | None = None
    for chain in trace.chains:
        for node in chain:
            if node.is_initial_bind:
                continue
            grant = grants[node.grant_id]  # verified by the walk, signatures included
            withdrawn = _withdrawn(grant, held_withdrawals, at)
            if withdrawn is not None:
                return withdrawn
            if unknown is None:
                found = _not_accepted(grant, held_acceptances, at)
                if found is not None:
                    unknown = Verdict(INDETERMINATE, "acceptance_unknown", node.grant_id, found)
    if unknown is not None:
        return unknown
    if pin:
        return verify_authority_chain_trace(receipt, grants, **options, pq_pin_new=True).aggregate
    return verdict
