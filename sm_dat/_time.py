"""RFC 3339 timestamps, the one parser every module uses (SPEC §5.1 step 1)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

# RFC 3339 §5.6 ``date-time``: upper-case ``T``, optional fraction, and an offset
# that is ``Z`` or ``±hh:mm``. ``datetime.fromisoformat`` alone also accepts ISO
# 8601 forms that are not RFC 3339 (``20260521T142301Z``, a space for ``T``, no
# seconds, week dates, ``+05``, a comma fraction) and naive values, so a value
# must match this first. Hours run 00-23 and minutes and seconds 00-59, in the
# time and in the offset: hour 24 and a leap second (``:60``) are refused here,
# so that the answer does not depend on which of them a given Python's
# ``fromisoformat`` happens to accept.
_RFC3339 = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?"
    r"(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def parse_rfc3339(ts: Any) -> datetime | None:
    """An aware UTC ``datetime`` for an RFC 3339 timestamp, else ``None``. Never raises.

    Instants are held to the microsecond: digits of a fraction past the sixth
    are dropped, so two timestamps that differ only there compare as equal."""
    if not isinstance(ts, str) or not _RFC3339.fullmatch(ts):
        return None
    try:
        d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        # A local time at the edge of the range can name an instant outside it:
        # 9999-12-31T23:59:59-01:00 is year 10000 in UTC, and ``astimezone``
        # raises OverflowError for it.
        return d.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def require_rfc3339(ts: Any, what: str) -> datetime:
    """Like :func:`parse_rfc3339`, but raises ``ValueError`` naming ``what``. For
    data the verifier supplies itself (ledger entries, revocation lists): a value
    without an offset would otherwise be read in the verifier's local time zone."""
    parsed = parse_rfc3339(ts)
    if parsed is None:
        raise ValueError(f"{what} is not an RFC 3339 timestamp with a UTC offset: {ts!r}")
    return parsed
