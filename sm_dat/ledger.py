"""LedgerContext — the prior-receipt accounting a verifier needs to evaluate
*stateful* (per-period) constraints (SPEC §4.2).

The sm_arp store (`ReceiptLog`/`AgencyLog`) only `append`s; it has no
query-by-grant API. So LedgerContext takes the receipts in memory and filters
them itself. `from_receipts` is the adapter; an upstream `ReceiptLog.by_grant`
would slot in here later without changing callers.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Iterable

from ._time import require_rfc3339


class LedgerAmountError(ValueError):
    """A ledger entry's amount cannot be read as a non-negative integer in the
    minor unit of a known currency. The sum it belongs to is then undefined, so
    :meth:`LedgerContext.period_sum` refuses it rather than skipping the entry
    (a skipped entry undercounts, which admits spend over the cap)."""


def is_minor_units(x: Any) -> bool:
    """A non-negative ``int`` (not ``bool``): the only amount the per-period and
    per-action caps accept (SPEC §4.3). A float is refused because JCS writes
    ``99.0`` and ``99`` the same, so a signature does not pin which was meant; a
    negative amount is refused because it would offset later spend."""
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _label(entry: dict[str, Any]) -> str:
    rid = entry.get("receipt_id")
    return repr(rid[:80]) if isinstance(rid, str) else "without a string receipt_id"


def _kind(x: Any) -> str:
    """What an amount that is not minor units is, without echoing its value."""
    if isinstance(x, int) and not isinstance(x, bool):
        return "a negative integer"
    return type(x).__name__


def _parse(ts: str) -> datetime:
    """The ledger is the verifier's own data: a timestamp that is not RFC 3339 with
    an offset raises ``ValueError`` (a naive one used to be read in local time)."""
    return require_rfc3339(ts, "ledger issued_at")


def _window_start(as_of: datetime, period: str, anchor: str) -> datetime:
    """Return the lower bound (inclusive) of the accounting window containing
    ``as_of``. The upper bound is ``as_of`` itself under the total order (§4.2)."""
    if anchor == "rolling":
        span = {"day": timedelta(days=1), "week": timedelta(weeks=1), "month": timedelta(days=30)}[period]
        return as_of - span
    # calendar anchor
    if period == "day":
        return as_of.replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "week":
        return (as_of - timedelta(days=as_of.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "month":
        return as_of.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    raise ValueError(f"unknown period {period!r}")


class LedgerContext:
    """Prior actions that cited a given grant. Each entry:
    ``{issued_at, amount_cents, currency}``."""

    def __init__(self, entries: Iterable[dict[str, Any]]):
        self.entries = list(entries)

    @classmethod
    def from_receipts(cls, receipts: Iterable[dict[str, Any]], grant_id: str) -> "LedgerContext":
        """Filter receipts whose ``authority_chain`` cites ``grant_id`` and pull
        their amount + timestamp."""
        out = []
        for r in receipts:
            if grant_id not in (r.get("authority_chain") or []):
                continue
            amt = (r.get("action") or {}).get("amount")
            if amt is None:
                cents = cur = None
            elif isinstance(amt, dict):
                cents, cur = amt.get("cents"), amt.get("currency")
            else:
                cents, cur = amt, None  # unreadable: period_sum refuses it, never skips it
            out.append({
                "issued_at": r.get("issued_at"),
                "receipt_id": r.get("receipt_id") or "",
                "amount_cents": cents,
                "currency": cur,
            })
        return cls(out)

    def period_sum(self, *, period: str, anchor: str, as_of: str, currency: str,
                   as_of_receipt_id: str = "") -> int:
        """Sum amount_cents of entries that (a) fall in the period window and
        (b) strictly precede the action under test in the total order
        ``(issued_at, receipt_id)`` — SPEC §4.2. Excludes the action itself
        (caller adds it). Same-``issued_at`` peers are ordered by ``receipt_id``
        ascending, so the sum is deterministic regardless of insertion order.

        Every entry must either carry no amount at all (``amount_cents`` and
        ``currency`` both absent or ``None``), or name a currency. An entry in
        ``currency`` must carry a non-negative integer ``amount_cents``. Anything
        else raises :class:`LedgerAmountError` (a ``ValueError``): a float, a
        ``bool``, a negative amount, or an amount without a currency is never
        skipped, because skipping it would undercount the window."""
        as_of_dt = _parse(as_of)
        lo = _window_start(as_of_dt, period, anchor)
        here = (as_of_dt, as_of_receipt_id or "")
        total = 0
        for e in self.entries:
            cents, cur = e.get("amount_cents"), e.get("currency")
            if cents is None and cur is None:
                continue  # an entry that moved no money
            if not isinstance(cur, str):
                raise LedgerAmountError(f"ledger entry {_label(e)}: an amount without a currency")
            if cur != currency:
                continue  # another currency is bounded separately (SPEC §4.3)
            if not is_minor_units(cents):
                raise LedgerAmountError(
                    f"ledger entry {_label(e)}: amount_cents must be a non-negative "
                    f"integer, not {_kind(cents)}")
            t = _parse(e["issued_at"])
            if t < lo:
                continue
            if (t, e.get("receipt_id") or "") < here:   # strictly prior in total order
                total += cents
        return total
