"""Renewal (SPEC §7.1) — a grant that stands only while its grantor keeps it alive.

Revocation needs the bad news to arrive: a verifier that never hears of a
revocation goes on accepting. Renewal turns that around. A grant may carry
**renewal terms** (an interval and a grace period). It then stands until its
first deadline, and after that only as far as a **renewal** signed by its grantor
reaches. If the grantor stops renewing (it lost trust in the grantee, or it is
gone), the grant runs out by itself, with nothing to deliver.

* :func:`renewal_terms` — the terms to put in a grant
  (``build_grant(..., renewal=renewal_terms(86400))``).
* :func:`renew_grant` — the grantor signs a renewal.
* :func:`verify_renewal` — does this renewal count for this grant?
* :func:`grant_stands_until` — how far the renewals a verifier holds reach.

Enforcement is in the verifier core: ``verify_grant`` and
``verify_authority_chain`` take ``renewals=`` and answer
``INDETERMINATE(renewal_unknown)`` for a grant with terms that no held renewal
keeps alive at the action's time. Crypto is the same as for a grant: JCS and
Ed25519 from ``sm_arp``. Renewals carry no post-quantum signature in this
revision.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from sm_arp import Identity, dat_digest, now_iso

from . import _renewal
from ._renewal import (
    MAX_RENEWAL_SECONDS,
    RENEWAL_EXTENSION_KEY,
    RENEWAL_TERMS_VERSION,
    RENEWAL_VERSION,
)
from .grant import sign_detached
from .verify import VIOLATED, Verdict, check_grant_signatures, parse_rfc3339, split_pin

__all__ = [
    "MAX_RENEWAL_SECONDS",
    "RENEWAL_EXTENSION_KEY",
    "RENEWAL_VERSION",
    "RenewalRefused",
    "grant_stands_until",
    "renew_grant",
    "renewal_terms",
    "verify_renewal",
]


class RenewalRefused(ValueError):
    """:func:`renew_grant` will not sign. ``verdict`` says why."""

    def __init__(self, verdict: Verdict) -> None:
        super().__init__(f"{verdict.reason}: {verdict.detail}" if verdict.detail else verdict.reason)
        self.verdict = verdict


def renewal_terms(interval_seconds: int, grace_seconds: int = 0) -> dict[str, int]:
    """The renewal terms of a grant: it must be renewed every ``interval_seconds``
    and stands ``grace_seconds`` past each deadline. Both are whole seconds, the
    interval from 1 and the grace from 0, up to :data:`MAX_RENEWAL_SECONDS`.
    Raises ``ValueError`` otherwise."""
    terms = {
        "v": RENEWAL_TERMS_VERSION,
        "interval_seconds": interval_seconds,
        "grace_seconds": grace_seconds,
    }
    if _renewal.parse_terms(terms) is None:
        raise ValueError(
            "interval_seconds is a whole number from 1 and grace_seconds one from 0, "
            f"both at most {MAX_RENEWAL_SECONDS}"
        )
    return terms


def _terms_of(grant: dict[str, Any]) -> tuple[timedelta, timedelta] | Verdict:
    """The parsed terms of a grant that has passed its signature check, or the
    verdict that says why there are none to use."""
    present, raw = _renewal.find_terms(grant)
    if not present:
        return Verdict(VIOLATED, "renewal_not_required", grant["grant_id"],
                       "the grant carries no renewal terms")
    terms = _renewal.parse_terms(raw)
    if terms is None:
        return Verdict(VIOLATED, "renewal_terms_malformed", grant["grant_id"],
                       "the grant's renewal terms are not well formed")
    return terms


def renew_grant(
    grantor: Identity,
    grant: dict[str, Any],
    *,
    renewed_at: str | None = None,
    valid_until: str | None = None,
    **signature_options: Any,
) -> dict[str, Any]:
    """Sign a renewal of ``grant`` as its grantor.

    The grant is checked first: its structure and signatures
    (:func:`sm_dat.check_grant_signatures`, with ``signature_options`` such as
    ``pq_policy``), that ``grantor`` is its ``grantor_did``, and that it carries
    well-formed renewal terms. Otherwise :class:`RenewalRefused`.

    ``renewed_at`` defaults to now. ``valid_until`` defaults to one interval
    after ``renewed_at``, the furthest a renewal may reach, and never past the
    grant's ``not_after``. Both are RFC 3339 with an offset. ``ValueError`` if
    one is not, or if ``valid_until`` is not after ``renewed_at`` or is more than
    one interval after it.
    """
    options, pin = split_pin(signature_options)
    checked = check_grant_signatures(grant, **options)
    if not checked.ok:
        raise RenewalRefused(checked)
    if grant["grantor_did"] != grantor.did:
        raise RenewalRefused(
            Verdict(VIOLATED, "grantor_mismatch", grant["grant_id"], "the grant has another grantor")
        )
    terms = _terms_of(grant)
    if isinstance(terms, Verdict):
        raise RenewalRefused(terms)
    interval, _grace = terms

    start_text = now_iso() if renewed_at is None else renewed_at
    start = parse_rfc3339(start_text)
    if start is None:
        raise ValueError(f"renewed_at must be an RFC 3339 timestamp with a UTC offset: {start_text!r}")
    if valid_until is None:
        not_after = parse_rfc3339(grant["not_after"])
        assert not_after is not None  # the grant passed its structure check
        try:
            end = min(start + interval, not_after)
        except OverflowError:
            end = not_after
        end_text = end.strftime("%Y-%m-%dT%H:%M:%SZ")
        end = parse_rfc3339(end_text)  # whole seconds, as written
        assert end is not None
    else:
        end_text = valid_until
        parsed = parse_rfc3339(valid_until)
        if parsed is None:
            raise ValueError(f"valid_until must be an RFC 3339 timestamp with a UTC offset: {valid_until!r}")
        end = parsed
    if end <= start:
        raise ValueError("valid_until must be after renewed_at")
    if end - start > interval:
        raise ValueError("a renewal reaches at most one interval past renewed_at")
    if pin:  # last, so that a refusal above leaves no pin behind
        pinned = check_grant_signatures(grant, **options, pq_pin_new=True)
        if not pinned.ok:
            raise RenewalRefused(pinned)

    return sign_detached(grantor, {
        "version": RENEWAL_VERSION,
        "grant_id": grant["grant_id"],
        "grant_digest": dat_digest(grant),
        "grantor_did": grantor.did,
        "renewed_at": start_text,
        "valid_until": end_text,
    })


def verify_renewal(renewal: Any, grant: dict[str, Any], **signature_options: Any) -> Verdict:
    """Does ``renewal`` count for ``grant``?

    In order (SPEC §7.1):

    1. the grant's structure and signatures verify
       (:func:`sm_dat.check_grant_signatures`, with ``signature_options``). If
       not, that verdict is returned;
    2. the grant carries renewal terms (``VIOLATED(renewal_not_required)``
       otherwise) and they are well formed (``VIOLATED(renewal_terms_malformed)``);
    3. the renewal has exactly its seven members, all strings, ``version`` is
       ``dat-renewal/0.1`` and both timestamps are RFC 3339 with an offset.
       Otherwise ``VIOLATED(renewal_malformed)``;
    4. it names this grant: ``grant_id`` and ``grant_digest`` are the grant's,
       and ``grantor_did`` is the grant's ``grantor_did``. Otherwise
       ``VIOLATED(renewal_grant_mismatch)``;
    5. ``valid_until`` is after ``renewed_at`` and at most one interval after
       it. Otherwise ``VIOLATED(renewal_exceeds_interval)``;
    6. its signature verifies under ``grantor_did``. Otherwise
       ``VIOLATED(renewal_bad_signature)``.

    ``SATISFIED(ok)`` says the renewal counts. It does not say the grant stands
    at any particular time: that is :func:`grant_stands_until`, and the verify
    functions with ``renewals=``. Never raises on a malformed renewal or grant.
    """
    checked = check_grant_signatures(grant, **signature_options)
    if not checked.ok:
        return checked
    terms = _terms_of(grant)
    if isinstance(terms, Verdict):
        return terms
    problem = _renewal.renewal_problem(renewal, grant, terms[0])
    if problem is not None:
        return Verdict(VIOLATED, problem[0], grant["grant_id"], problem[1])
    return Verdict("SATISFIED", "ok", grant["grant_id"])


def grant_stands_until(
    grant: dict[str, Any],
    renewals: Iterable[Any] | None,
    *,
    at: str,
    **signature_options: Any,
) -> datetime | None:
    """The last instant at which ``grant`` stands, as far as the held ``renewals``
    signed no later than ``at`` show: its first deadline or the furthest reach of
    those renewals, plus the grace period, and never past its ``not_after``.

    ``None`` when no instant can be named: the grant does not verify, or its
    renewal terms are malformed, or ``at`` is not RFC 3339 with an offset. A
    grant without renewal terms stands until its ``not_after``. Revocation and
    scope are not considered. For the grantor, this is when to renew by.
    """
    moment = parse_rfc3339(at)
    if moment is None or not check_grant_signatures(grant, **signature_options).ok:
        return None
    not_after = parse_rfc3339(grant["not_after"])
    assert not_after is not None  # the grant passed its structure check
    present, raw = _renewal.find_terms(grant)
    if not present:
        return not_after
    terms = _renewal.parse_terms(raw)
    if terms is None:
        return None
    held = () if renewals is None else tuple(_renewal.as_iterable(renewals))
    return min(_renewal.stands_until(grant, terms, held, moment), not_after)
