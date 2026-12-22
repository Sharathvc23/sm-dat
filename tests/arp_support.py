"""Issue an ARP receipt that carries a receipt-level ``jurisdiction`` (ARP §8).

Newer sm-arp takes ``jurisdiction=`` in ``issue_receipt``. Released sm-arp up to
0.8.0 does not, and sm-dat supports those, so on them the receipt is issued
without it and signed again with it added, which gives the same receipt.
``test_action_locus.py`` checks that the two give the same bytes when both are
available.
"""

from __future__ import annotations

import base64
import inspect
from typing import Any

from sm_arp import canonical_bytes, issue_receipt

#: Whether the installed sm-arp's ``issue_receipt`` takes ``jurisdiction=``.
ISSUE_TAKES_JURISDICTION = "jurisdiction" in inspect.signature(issue_receipt).parameters


def resign_with_jurisdiction(signer, rec: dict[str, Any], jurisdiction: dict[str, Any]) -> dict[str, Any]:
    """``rec`` with ``jurisdiction`` added and signed again by ``signer``."""
    rec = {k: v for k, v in rec.items() if k != "signature"}
    rec["jurisdiction"] = dict(jurisdiction)
    rec["signature"] = base64.b64encode(
        signer.sign(canonical_bytes(rec, include_signature=False))).decode("ascii")
    return rec


def issue_with_jurisdiction(signer, jurisdiction: dict[str, Any] | None, **kw: Any) -> dict[str, Any]:
    """``issue_receipt(signer, jurisdiction=jurisdiction, **kw)`` on any supported sm-arp."""
    if not jurisdiction:
        return issue_receipt(signer, **kw)
    if ISSUE_TAKES_JURISDICTION:
        return issue_receipt(signer, jurisdiction=jurisdiction, **kw)
    return resign_with_jurisdiction(signer, issue_receipt(signer, **kw), jurisdiction)
