"""Renewal (SPEC §7.1): the parts the verifier core needs, with no verdicts.

A grant may say that it stands only while its grantor keeps renewing it. This
module reads those terms from a grant and decides which of the renewals a
verifier holds count, and until when. It imports nothing from the verifier, so
the verifier can import it. :mod:`sm_dat.renewal` is the public API.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from sm_arp import dat_digest

from ._time import parse_rfc3339
from .grant import signature_verifies

#: The ``extensions`` key that holds a grant's renewal terms.
RENEWAL_EXTENSION_KEY = "stellarminds.ai.renewal"
#: The ``version`` of a renewal object.
RENEWAL_VERSION = "dat-renewal/0.1"
#: The version of the terms object inside the grant.
RENEWAL_TERMS_VERSION = 1
#: Upper bound for ``interval_seconds`` and ``grace_seconds`` (about 31 years):
#: beyond a grant's useful life, and small enough that no sum of timestamps here
#: needs more than a guard against the end of the calendar.
MAX_RENEWAL_SECONDS = 10**9

RENEWAL_MEMBERS = (
    "version", "grant_id", "grant_digest", "grantor_did", "renewed_at", "valid_until", "signature",
)
_TERMS_MEMBERS = {"v", "interval_seconds", "grace_seconds"}


def find_terms(grant: Any) -> tuple[bool, Any]:
    """``(present, raw)``: whether the grant's ``extensions`` object has the
    renewal key, and its value as written. An ``extensions`` member that is not
    an object carries no extension (SPEC §3.2)."""
    extensions = grant.get("extensions") if isinstance(grant, dict) else None
    if not isinstance(extensions, dict) or RENEWAL_EXTENSION_KEY not in extensions:
        return False, None
    return True, extensions[RENEWAL_EXTENSION_KEY]


def _seconds(value: Any, *, minimum: int) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and minimum <= value <= MAX_RENEWAL_SECONDS
    )


def parse_terms(raw: Any) -> tuple[timedelta, timedelta] | None:
    """``(interval, grace)`` from the terms as written in the grant, or ``None``
    when they are not exactly ``{"v": 1, "interval_seconds": 1..10^9,
    "grace_seconds": 0..10^9}`` with integer values."""
    if not isinstance(raw, dict) or set(raw) != _TERMS_MEMBERS:
        return None
    version = raw["v"]
    if isinstance(version, bool) or version != RENEWAL_TERMS_VERSION:
        return None
    if not _seconds(raw["interval_seconds"], minimum=1):
        return None
    if not _seconds(raw["grace_seconds"], minimum=0):
        return None
    return timedelta(seconds=raw["interval_seconds"]), timedelta(seconds=raw["grace_seconds"])


def renewal_problem(
    renewal: Any, grant: dict[str, Any], interval: timedelta
) -> tuple[str, str] | None:
    """Why ``renewal`` does not count for ``grant``, as ``(reason, detail)``, or
    ``None`` when it counts. ``grant`` has passed its structure and signature
    checks and ``interval`` is its renewal interval.

    In order: shape, the grant it names, how far it reaches, its signature.
    """
    if not isinstance(renewal, dict) or set(renewal) != set(RENEWAL_MEMBERS):
        return "renewal_malformed", "a renewal has exactly: " + ", ".join(RENEWAL_MEMBERS)
    for name in RENEWAL_MEMBERS:
        if not isinstance(renewal[name], str):
            return "renewal_malformed", f"{name} is not a string"
    if renewal["version"] != RENEWAL_VERSION:
        return "renewal_malformed", f"version is not {RENEWAL_VERSION}"
    span = renewal_span(renewal)
    if span is None:
        return "renewal_malformed", "renewed_at and valid_until are RFC 3339 with an offset"

    if renewal["grant_id"] != grant["grant_id"]:
        return "renewal_grant_mismatch", "the renewal names another grant_id"
    if renewal["grant_digest"] != dat_digest(grant):
        return "renewal_grant_mismatch", "grant_digest is not the digest of this grant"
    if renewal["grantor_did"] != grant["grantor_did"]:
        return "renewal_grant_mismatch", "the renewal is not by the grant's grantor"

    renewed_at, valid_until = span
    if valid_until <= renewed_at:
        return "renewal_exceeds_interval", "valid_until is not after renewed_at"
    if valid_until - renewed_at > interval:
        return "renewal_exceeds_interval", "a renewal reaches at most one interval past renewed_at"

    if not signature_verifies(renewal, renewal["grantor_did"]):
        return "renewal_bad_signature", "the signature does not verify under grantor_did"
    return None


def renewal_span(renewal: Mapping[str, Any]) -> tuple[datetime, datetime] | None:
    """``(renewed_at, valid_until)`` as instants, or ``None`` if either is not
    an RFC 3339 timestamp with an offset."""
    renewed_at = parse_rfc3339(renewal.get("renewed_at"))
    valid_until = parse_rfc3339(renewal.get("valid_until"))
    if renewed_at is None or valid_until is None:
        return None
    return renewed_at, valid_until


def held_objects(objects: Any, name: str) -> tuple[Any, ...]:
    """Signed objects a caller holds (renewals, acceptances, withdrawals), read
    once into a tuple. ``name`` is the argument's name, for the error message.

    * ``None`` is "none held".
    * A list, tuple or other re-readable collection gives its items.
    * A mapping gives its values, and a value that is a list or tuple gives its
      items (several objects filed under one key). The keys carry no meaning.
    * One object passed on its own (a mapping with a string ``version``) is
      that one object. Read as a mapping of objects its values would be strings
      that count for nothing, and the object the caller handed over would be
      dropped without a word.

    Two arguments raise ``TypeError``, because each would make a held object go
    unseen: text (iterating it yields characters), and a one-shot iterator such
    as a generator. An iterator is empty the second time it is read, so one
    reused for a second verification would hold nothing there, and a withdrawal
    that goes unseen is a grant that wrongly stands.
    """
    if objects is None:
        return ()
    if isinstance(objects, str | bytes | bytearray):
        raise TypeError(f"{name} must be a list or a mapping of objects, not text")
    if isinstance(objects, Mapping):
        if isinstance(objects.get("version"), str):
            return (objects,)
        held: list[Any] = []
        for value in objects.values():
            if isinstance(value, list | tuple):
                held.extend(value)
            else:
                held.append(value)
        return tuple(held)
    try:
        one_shot = iter(objects) is objects
    except TypeError:
        raise TypeError(f"{name} must be a list or a mapping of objects") from None
    if one_shot:
        raise TypeError(
            f"{name} is a one-shot iterator, which is empty the second time it is "
            "read; pass a list, a tuple or a mapping"
        )
    return tuple(objects)


def renewed_until(
    grant: dict[str, Any], interval: timedelta, renewals: Iterable[Any], at: datetime
) -> datetime | None:
    """The latest ``valid_until`` among the held renewals that count for
    ``grant`` and were signed no later than ``at``, or ``None`` if there is none.

    A renewal signed after ``at`` does not reach back: the question is whether
    the grant had been kept alive when the action was taken.
    """
    latest: datetime | None = None
    for renewal in renewals:
        if renewal_problem(renewal, grant, interval) is not None:
            continue
        renewed_at, valid_until = renewal_span(renewal)  # type: ignore[misc]
        if renewed_at > at:
            continue
        if latest is None or valid_until > latest:
            latest = valid_until
    return latest


def stands_until(
    grant: dict[str, Any],
    terms: tuple[timedelta, timedelta],
    renewals: Iterable[Any],
    at: datetime,
) -> datetime:
    """The last instant, as far as the held renewals show at ``at``, at which the
    grant stands: the later of its first deadline (``not_before`` + interval) and
    the reach of its renewals, plus the grace period. Never past the end of the
    calendar."""
    interval, grace = terms
    not_before = parse_rfc3339(grant["not_before"])
    assert not_before is not None  # the grant passed its structure check
    try:
        deadline = not_before + interval
        renewed = renewed_until(grant, interval, renewals, at)
        if renewed is not None and renewed > deadline:
            deadline = renewed
        return deadline + grace
    except OverflowError:
        return datetime.max.replace(tzinfo=at.tzinfo)
