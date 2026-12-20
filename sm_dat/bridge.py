"""Adapter from sm-dat's rich verifier to sm-arp's ``dat_verifier`` hook.

``sm_arp.verify_authority_chain(receipt, grants, *, dats=, dat_verifier=)`` (sm-arp
>= 0.3.0) resolves a referenced DAT and delegates the rich evaluation to an
injected callback. sm-arp cannot import sm-dat (dependency direction), so sm-dat
supplies the callback. This builds it.

The verdict spaces differ: sm-dat is three-valued
(SATISFIED / VIOLATED / INDETERMINATE); sm-arp's ``VerifyResult`` is binary. The
mapping is **fail-closed** — SATISFIED → ok; both VIOLATED and INDETERMINATE →
not ok, with ``"<status>:<reason>"`` preserved in ``detail`` so a caller can still
tell an INDETERMINATE (couldn't decide) from a VIOLATED (decided no). This is the
honest collapse: sm-arp's chain check can only pass what sm-dat could positively
vouch for.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable, Collection, Iterable

from sm_arp import VerifyResult

from .ledger import LedgerContext
from .pq import PQKeyResolver, check_pq_args
from .verify import SATISFIED, _held_renewals, receipt_action_locus, verify_grant

if TYPE_CHECKING:
    from sm_signing import BindingStore


def make_dat_verifier(
    *,
    ledger_contexts: dict[str, LedgerContext] | None = None,
    revocation_checker: Callable[[str, str], bool | None] | None = None,
    predicate_evaluator: Callable[[str, dict[str, Any], dict[str, Any]], bool] | None = None,
    require_revocation_source: bool = False,
    trusted_grantors: Collection[str] | None = None,
    renewals: Iterable[Any] | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
) -> Callable[[dict[str, Any], dict[str, Any]], VerifyResult]:
    """Return a ``dat_verifier(dat, receipt) -> VerifyResult`` for
    ``sm_arp.verify_authority_chain``. Optional per-grant ledger contexts (keyed
    by ``grant_id``), a revocation checker, a predicate evaluator, and the
    ``require_revocation_source`` / ``trusted_grantors`` policy switches are
    closed over and passed through to :func:`verify_grant`, as are the
    ``renewals`` the verifier holds (SPEC §7.1; read once, when the callback is
    built).

    **Grantor binding.** This bridge binds the DAT's ``grantor_did`` to the
    receipt's ``principal_did`` *before* anything else is evaluated — a DAT
    signed by anyone other than the principal the receipt names is
    ``violated:grantor_mismatch``. That is the binding SPEC §5.4 O1 asks the
    verifier for, done here because an ARP receipt carries the principal.
    ``trusted_grantors`` narrows further (the principal must also be one the
    relying party trusts); outside this bridge, ``verify_grant`` /
    ``verify_authority_chain`` have no principal to bind to, so
    ``trusted_grantors`` is the *only* grantor binding they can apply.

    **Post-quantum signatures.** ``pq_policy``, ``pq_key_resolver``,
    ``pq_binding_store`` and ``pq_trust_inline_pub`` are passed to
    :func:`verify_grant` unchanged for every DAT this callback checks (SPEC
    §8.1). The resolver is asked about the DAT's ``grantor_did``. A post-quantum
    rejection is ``violated:pq_signature``. The callback answers sm-arp with a
    pass or a fail only, so a DAT accepted with its post-quantum signature
    *not checked* is a pass under ``"auto"``; a caller that must not accept that
    uses ``"pq-required"``, or calls :func:`verify_grant` itself and reads
    ``pq_status``. Pass the same policy to the sm-arp check of the receipts
    themselves.

    **This callback never pins** (it has no ``pq_pin_new``). It sees one DAT and
    the receipt that cites it, but the receipt's own signature is checked by the
    caller, before or after, so a pin written here could outlive a receipt that
    is then rejected. A caller that wants to pin does so after its whole receipt
    verification has succeeded, with
    ``check_grant_signatures(dat, ..., pq_binding_store=store, pq_pin_new=True)``
    and the same policy and resolver.

    A DAT or receipt that is not an object, or a receipt without ``action``, is a
    failure (``violated:malformed``), never an exception. Bad arguments raise
    here, when the callback is built.
    """
    check_pq_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, False)
    ledgers = ledger_contexts or {}
    held_renewals = _held_renewals(renewals)

    def _verify(dat: dict[str, Any], receipt: dict[str, Any]) -> VerifyResult:
        if not isinstance(dat, dict) or not isinstance(receipt, dict) or "action" not in receipt:
            return VerifyResult(False, "authority_chain", "violated:malformed")
        principal = receipt.get("principal_did")
        if not isinstance(principal, str) or not principal or dat.get("grantor_did") != principal:
            return VerifyResult(False, "authority_chain", "violated:grantor_mismatch")
        grant_id = dat.get("grant_id")
        verdict = verify_grant(
            dat,
            receipt["action"],
            receipt.get("issued_at"),  # a missing or non-string value is VIOLATED(malformed)
            agent_did=receipt.get("issuer_did"),
            receipt_id=receipt.get("receipt_id") or "",
            action_locus=receipt_action_locus(receipt),
            ledger_context=ledgers.get(grant_id) if isinstance(grant_id, str) else None,
            revocation_checker=revocation_checker,
            renewals=held_renewals,
            predicate_evaluator=predicate_evaluator,
            require_revocation_source=require_revocation_source,
            trusted_grantors=trusted_grantors,
            pq_policy=pq_policy,
            pq_key_resolver=pq_key_resolver,
            pq_binding_store=pq_binding_store,
            pq_trust_inline_pub=pq_trust_inline_pub,
        )
        if verdict.status == SATISFIED:
            return VerifyResult.accepted()
        # VIOLATED or INDETERMINATE → fail closed; preserve the rich reason.
        return VerifyResult(False, "authority_chain", f"{verdict.status.lower()}:{verdict.reason}")

    return _verify
