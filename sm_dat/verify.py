"""The verification decision procedure (SPEC §5–§6).

Three-valued by design: SATISFIED / VIOLATED / INDETERMINATE. The library never
collapses INDETERMINATE into pass or fail — that policy belongs to the caller.

Every verify function also applies a post-quantum policy (SPEC §8.1) to every
grant it authenticates — the grant itself, each ancestor in its delegation chain
and each grant of a multi-grant ``authority_chain`` — and reports what it
established in the verdict's ``pq_*`` fields, separately from the verdict.
"""

from __future__ import annotations

import reprlib
from dataclasses import dataclass, replace
from dataclasses import field as dc_field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable, Collection, Iterable

from . import _renewal
from . import pq as _pq
from ._time import parse_rfc3339 as _parse_rfc3339
from .grant import grant_canonical_for, verify_grant_signature
from .ledger import LedgerAmountError, LedgerContext, is_minor_units
from .pq import PQ_NOT_CHECKED, PQ_NOT_EVALUATED, PQ_SIGNATURE_REASON, PQContext, PQKeyResolver

if TYPE_CHECKING:
    from sm_signing import BindingStore

SATISFIED = "SATISFIED"
VIOLATED = "VIOLATED"
INDETERMINATE = "INDETERMINATE"

_REQUIRED = ("version", "grant_id", "grantor_did", "grantee_did", "issued_at",
             "not_before", "not_after", "human_summary", "scope", "signature")

DEFAULT_MAX_DEPTH = 4

RevocationChecker = Callable[[str, str], "bool | None"]
PredicateEvaluator = Callable[[str, dict[str, Any], dict[str, Any]], bool]


@dataclass(frozen=True)
class PQGrantReport:
    """The post-quantum report of one grant a verdict rests on (SPEC §8.1.4): the
    grant presented, an ancestor in its delegation chain, or another grant of the
    same ``authority_chain``. Only grants whose Ed25519 signature verified have
    one."""

    grant_id: Any
    #: The grant's ``grantor_did``: the identity the key was looked up for.
    grantor_did: str
    pq_present: bool
    pq_status: str
    pq_reason: str
    pq_key_source: str | None
    pq_pin_required: bool
    pq_detail: str = ""


@dataclass(frozen=True)
class Verdict:
    status: str           # SATISFIED | VIOLATED | INDETERMINATE
    reason: str           # machine reason code; "ok" when SATISFIED
    grant_id: str | None = None
    detail: str = ""
    # --- signature report (SPEC §8.1.4). Not part of equality: two verdicts are
    # the same verdict whatever was established about the signatures, exactly
    # as before 0.4.0. ---
    #: The grant's Ed25519 signature verified (True), did not (False), or was
    #: not reached (None: the grant was rejected before step 2).
    classical_ok: bool | None = dc_field(default=None, compare=False)
    #: The grant carries the post-quantum container. For a chain: every grant
    #: whose signatures were checked carries one.
    pq_present: bool = dc_field(default=False, compare=False)
    #: ``verified`` / ``failed`` / ``not-checked``. ``not-checked`` is never
    #: ``verified``: a verdict with it rests on the Ed25519 signature alone. For
    #: a chain it is the weakest status of its grants (``pq_grants``).
    pq_status: str = dc_field(default=PQ_NOT_CHECKED, compare=False)
    #: Why ``pq_status`` is what it is: ``verified``, a ``not-checked`` reason
    #: (``no-container``, ``key-unavailable``, ``key-untrusted``,
    #: ``backend-unavailable``, ``policy-classical``) or a ``failed`` one; or
    #: ``not-evaluated`` when verification stopped before the check.
    pq_reason: str = dc_field(default=PQ_NOT_EVALUATED, compare=False)
    pq_detail: str = dc_field(default="", compare=False)
    #: Where the ML-DSA key behind ``pq_status`` came from: ``resolver``,
    #: ``pinned``, ``inline`` (only the grant's own ``pub`` vouches for it), or
    #: ``None`` when no key was used.
    pq_key_source: str | None = dc_field(default=None, compare=False)
    #: A pin for the grantor made a verified signature from the pinned key a
    #: requirement (under ``auto`` as well as ``pq-required``).
    pq_pin_required: bool = dc_field(default=False, compare=False)
    #: One report per grant whose signatures were checked, in the order they were.
    pq_grants: tuple[PQGrantReport, ...] = dc_field(default=(), compare=False)

    @property
    def ok(self) -> bool:
        return self.status == SATISFIED

    @property
    def pq_verified(self) -> bool | None:
        """``True`` verified under a key the verifier vouches for
        (``pq_key_source`` ``resolver`` or ``pinned``), ``False`` failed, ``None``
        otherwise: not checked, or verified only under the grant's own ``pub``
        (``pq_key_source == "inline"``), which anyone who can forge the Ed25519
        signature can produce. ``pq_status`` still says ``verified`` for the
        latter; this property is the one to read for "did a trusted key sign"."""
        if self.pq_status == _pq.PQ_VERIFIED and self.pq_key_source == _pq.PQ_KEY_INLINE:
            return None
        if self.pq_status == _pq.PQ_VERIFIED:
            return True
        if self.pq_status == _pq.PQ_FAILED:
            return False
        return None


@dataclass(frozen=True)
class GrantNode:
    """One grant's own individual verification result within a chain trace.

    ``depth`` is 0 for the grant named directly in ``authority_chain``,
    increasing toward the root along ``parent_grant_id``. For depth 0,
    ``verdict`` is the full ``verify_grant`` result (scope, temporal,
    revocation, predicate — everything). For depth > 0, ``verdict`` collapses
    the ancestor checks (structure, signature, grantor/grantee continuity,
    attenuation, validity window, revocation) into one Verdict.
    """
    grant_id: str
    verdict: Verdict
    depth: int
    is_initial_bind: bool


@dataclass(frozen=True)
class ChainTrace:
    """Per-node trace alongside the same aggregate `verify_authority_chain`
    returns. `chains` holds one leaf-to-root list per `authority_chain`
    entry, in receipt order — unlike the aggregate-only function, every
    entry is walked and recorded even after an earlier entry has already
    failed, so the report reflects the whole receipt, not just however far
    a pass/fail short-circuit got."""
    aggregate: Verdict
    chains: list[list[GrantNode]]


def parse_rfc3339(ts: Any) -> datetime | None:
    """Parse an RFC 3339 timestamp to an aware UTC datetime, or ``None`` when
    the value is not a string, is not RFC 3339 ``date-time`` syntax (ISO 8601
    forms such as ``20260521T142301Z`` or a week date are not), or carries no
    UTC offset (a naive timestamp would be read in the verifier's local zone —
    a verdict that depends on where the verifier runs is not a verdict).

    Never raises: a malformed timestamp is a *verdict* (``VIOLATED(malformed)``),
    not an exception escaping the decision procedure (SPEC §5.1 step 1).
    """
    return _parse_rfc3339(ts)


def _structure(grant: Any) -> str | None:
    """SPEC §5.1 step 1 — required fields present and well-typed. Returns the
    ``malformed`` detail, or ``None`` when the envelope is structurally sound.
    Shared by the leaf check in ``verify_grant`` and the ancestor checks in
    the chain walk, so an ancestor is held to the same envelope rules as the
    grant presented directly."""
    if not isinstance(grant, dict):
        return "grant is not an object"
    for f in _REQUIRED:
        if f not in grant:
            return f"missing {f!r}"
    if grant["version"] != "dat/0.1":
        return f"unexpected version {_quoted(grant['version'])}"
    for f in ("grant_id", "grantor_did", "grantee_did", "signature"):
        if not isinstance(grant[f], str) or not grant[f]:
            return f"{f} must be a non-empty string"
    if not isinstance(grant["human_summary"], str):
        return "human_summary must be a string"
    if len(grant["human_summary"]) > 280:
        return "human_summary exceeds 280 code points"
    scope = grant["scope"]
    if not isinstance(scope, dict) or not isinstance(scope.get("action_categories"), list):
        return "scope.action_categories must be a list"
    for f in ("issued_at", "not_before", "not_after"):
        if parse_rfc3339(grant[f]) is None:
            return f"{f} is not an RFC 3339 timestamp: {_quoted(grant[f])}"
    delegation = grant.get("delegation")
    if delegation is not None:
        if not isinstance(delegation, dict):
            return "delegation must be an object"
        parent = delegation.get("parent_grant_id")
        if parent is not None and (not isinstance(parent, str) or not parent):
            return "delegation.parent_grant_id must be a non-empty string or null"
        md = delegation.get("max_depth", DEFAULT_MAX_DEPTH)
        if isinstance(md, bool) or not isinstance(md, int) or md < 0:
            return "delegation.max_depth must be a non-negative integer"
    # The canonical form shared with ARP receipts leaves ``evidence.witness_signatures``
    # out of the signed bytes and of the digest (a receipt's co-signatures are added
    # after it is signed). A grant has no such member: one here would be content that
    # no signature covers, riding on a grant that still verifies.
    evidence = grant.get("evidence")
    if isinstance(evidence, dict) and "witness_signatures" in evidence:
        return "a grant has no evidence.witness_signatures (nothing signs that member)"
    return None


def _is_root(grant: dict[str, Any]) -> bool:
    return not (grant.get("delegation") or {}).get("parent_grant_id")


def _max_depth(grant: dict[str, Any]) -> int:
    return (grant.get("delegation") or {}).get("max_depth", DEFAULT_MAX_DEPTH)


_STATUS_RANK = {_pq.PQ_FAILED: 0, PQ_NOT_CHECKED: 1, _pq.PQ_VERIFIED: 2}
_SOURCE_RANK = {_pq.PQ_KEY_INLINE: 0, _pq.PQ_KEY_PINNED: 1, _pq.PQ_KEY_RESOLVER: 2}


def _signatures(grant: dict[str, Any], pq: PQContext) -> tuple[Verdict | None, dict[str, Any]]:
    """SPEC §5.1 step 2 for one structurally sound grant: the Ed25519 signature,
    then the post-quantum container under ``pq``. Returns ``(rejection, report)``
    where ``rejection`` is ``None`` when both are acceptable under the policy and
    ``report`` holds the ``Verdict`` signature fields for this grant.

    The container is checked only after the Ed25519 signature verified, so the
    ``grantor_did`` the resolver is asked about (and a pin is looked up under) is
    the identity whose key signed this grant, already bounded and decoded.
    """
    gid = grant.get("grant_id")
    present, container = _pq.find_container(grant)
    if not verify_grant_signature(grant):
        report: dict[str, Any] = {"classical_ok": False, "pq_present": present}
        return Verdict(VIOLATED, "bad_signature", gid, **report), report
    grantor = grant["grantor_did"]
    checked = _pq.check(present, container, grant_canonical_for(grant), pq=pq, subject=grantor)
    report = {
        "classical_ok": True,
        "pq_present": checked.present,
        "pq_status": checked.status,
        "pq_reason": checked.reason,
        "pq_detail": checked.detail,
        "pq_key_source": checked.key_source,
        "pq_pin_required": checked.pin_required,
    }
    pq.reports.append(PQGrantReport(
        gid, grantor, checked.present, checked.status, checked.reason, checked.key_source,
        checked.pin_required, checked.detail,
    ))
    if not checked.accepted:
        return Verdict(VIOLATED, PQ_SIGNATURE_REASON, gid, checked.detail, **report), report
    return None, report


def _summary(reports: list[PQGrantReport]) -> dict[str, Any]:
    """The ``pq_*`` fields of a verdict that rests on every grant in ``reports``:
    the weakest status (failed < not-checked < verified) and, among verified
    grants, the weakest key source (inline < pinned < resolver). A verdict that
    rests on several grants is only as post-quantum as the least of them."""
    if not reports:
        return {"pq_grants": ()}
    weakest = min(reports, key=lambda r: _STATUS_RANK.get(r.pq_status, 0))
    source = weakest.pq_key_source
    if weakest.pq_status == _pq.PQ_VERIFIED:
        source = min((r.pq_key_source for r in reports), key=lambda k: _SOURCE_RANK.get(k or "", -1))
    detail = weakest.pq_detail
    if len(reports) > 1:
        detail = f"grant {_quoted(weakest.grant_id)}: {detail}"
    return {
        "pq_present": all(r.pq_present for r in reports),
        "pq_status": weakest.pq_status,
        "pq_reason": weakest.pq_reason,
        "pq_detail": detail,
        "pq_key_source": source,
        "pq_pin_required": any(r.pq_pin_required for r in reports),
        "pq_grants": tuple(reports),
    }


def _finish(verdict: Verdict, pq: PQContext, *, summarize: bool) -> Verdict:
    """The verdict to return to the caller, called exactly once per verification.

    This is the only place a pin is written (``pq_pin_new``), and only when the
    whole verification is ``SATISFIED``: every check has passed by now, so a
    grant that is VIOLATED or INDETERMINATE anywhere leaves no pin.
    """
    if summarize:
        verdict = replace(verdict, **_summary(pq.reports))
    else:
        verdict = replace(verdict, pq_grants=tuple(pq.reports))
    conflict = pq.commit(verdict.status == SATISFIED)
    if conflict is None:
        return verdict
    return replace(
        verdict, status=VIOLATED, reason=PQ_SIGNATURE_REASON, detail=conflict,
        pq_status=_pq.PQ_FAILED, pq_reason="binding-mismatch", pq_detail=conflict, pq_key_source=None,
    )


def split_pin(options: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """``(options without pq_pin_new, whether a pin was asked for)``, for a
    caller that verifies first and writes the pin only once its own checks have
    passed too. The post-quantum arguments are validated here as they were
    given, so a programming error raises before anything is verified."""
    _pq.check_pq_args(
        options.get("pq_policy", "auto"), options.get("pq_key_resolver"),
        options.get("pq_binding_store"), options.get("pq_trust_inline_pub", False),
        options.get("pq_pin_new", False),
    )
    return {k: v for k, v in options.items() if k != "pq_pin_new"}, options.get("pq_pin_new", False)


def check_grant_signatures(
    grant: dict[str, Any],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> Verdict:
    """SPEC §5.1 steps 1–2 alone: the envelope's structure, its Ed25519
    signature and its post-quantum container under ``pq_policy``. ``SATISFIED``
    means the grant is authentic under the policy, nothing more: no scope, time,
    grantee or revocation check is made. The ``pq_*`` arguments and fields are
    those of :func:`verify_grant`. Never raises for a bad grant."""
    pq = PQContext.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    gid = grant.get("grant_id") if isinstance(grant, dict) else None
    bad = _structure(grant)
    if bad is not None:
        return _finish(Verdict(VIOLATED, "malformed", gid, bad, pq_present=_pq.find_container(grant)[0]),
                       pq, summarize=False)
    rejected, report = _signatures(grant, pq)
    return _finish(rejected or Verdict(SATISFIED, "ok", gid, **report), pq, summarize=False)


def _ask_revocation(
    checker: RevocationChecker, grant_id: str, issued_at: str
) -> tuple[bool | None, str]:
    """``(state, detail)`` from the caller's revocation checker. A checker that
    raises (its list could not be fetched, its store is down) has not answered:
    that is "cannot tell", the same as returning ``None``, and never a property
    of the grant."""
    try:
        state = checker(grant_id, issued_at)
    except Exception as exc:  # noqa: BLE001 — any failure of the checker is "unknown"
        return None, f"checker failed: {type(exc).__name__}: {_short(str(exc))}"
    if state is None:
        return None, "checker could not resolve"
    return bool(state), ""


def _held_renewals(renewals: Iterable[Any] | None) -> tuple[Any, ...]:
    """The caller's ``renewals`` as a tuple: every grant in a chain is checked
    against the same ones. ``None`` is "none held". Text and one-shot iterators
    raise ``TypeError`` (:func:`sm_dat._renewal.held_objects`)."""
    return _renewal.held_objects(renewals, "renewals")


def _renewal_gate(
    grant: dict[str, Any], renewals: tuple[Any, ...], t: datetime
) -> tuple[str, str, str] | None:
    """SPEC §7.1: ``(status, reason, detail)`` if renewal stands between this
    grant and the action at ``t``, else ``None``.

    A grant without renewal terms is never stopped here. Terms that are not well
    formed are ``VIOLATED``: the grantor asked for something this verifier cannot
    read, and ignoring it would grant more than was given. When no held renewal
    reaches ``t`` the answer is ``INDETERMINATE``: the grantor may have renewed
    and this verifier not been given it. Renewals that do not count (wrong grant,
    bad signature, too long) are passed over, so junk in ``renewals`` can neither
    extend a grant nor end it.
    """
    present, raw = _renewal.find_terms(grant)
    if not present:
        return None
    terms = _renewal.parse_terms(raw)
    if terms is None:
        return (VIOLATED, "renewal_terms_malformed",
                f"extensions[{_renewal.RENEWAL_EXTENSION_KEY!r}] is not "
                '{"v": 1, "interval_seconds": 1..10^9, "grace_seconds": 0..10^9}')
    if t <= _renewal.stands_until(grant, terms, renewals, t):
        return None
    return (INDETERMINATE, "renewal_unknown",
            "the grant must be renewed and no renewal held reaches this instant")


def verify_grant(
    grant: dict[str, Any],
    action: dict[str, Any],
    issued_at: str,
    *,
    agent_did: str | None,
    receipt_id: str = "",
    action_locus: Any = None,
    ledger_context: LedgerContext | None = None,
    revocation_checker: RevocationChecker | None = None,
    predicate_evaluator: PredicateEvaluator | None = None,
    require_revocation_source: bool = False,
    trusted_grantors: Collection[str] | None = None,
    renewals: Iterable[Any] | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> Verdict:
    """Decide whether one DAT authorizes one action at ``issued_at`` (SPEC §5.1).

    ``agent_did`` is the acting agent's DID (the receipt's ``issuer_did``) and
    is required: a grant is a statement *about a grantee*, and a verdict that
    never compared the actor to the grantee would vouch for nobody. It is
    keyword-only and has no default (0.3.0); a caller that genuinely does not
    know the actor may pass ``None`` and receives ``INDETERMINATE(grantee_unbound)``
    — never a silent pass.

    ``action_locus`` is where the action was performed: the receipt's
    ``jurisdiction.action_locus`` (ARP §8), which :func:`receipt_action_locus`
    reads. A grant that sets ``jurisdictions`` is checked against it (SPEC §4.1).
    ARP carries the jurisdiction on the receipt, not in ``action``, and a
    current ARP verifier rejects an ``action`` with a ``jurisdiction`` member;
    such a member is still read, for actions written before that, and when both
    are stated each must be in the set.

    ``revocation_checker(grant_id, issued_at)`` returns True if revoked, False if
    known-live, or None if it cannot tell (→ INDETERMINATE). The revocation gate
    runs only for grants that *declare* a revocation source (SPEC §5.1 step 5);
    ``require_revocation_source=True`` lets a relying party refuse grants that
    declare none (``VIOLATED(no_revocation_source)``) instead of accepting them
    as irrevocable-by-omission.

    ``trusted_grantors``, when supplied, is the set of DIDs this verifier
    accepts as the *root* of authority (SPEC §5.4 O1): a root grant whose
    ``grantor_did`` is not in it is ``VIOLATED(untrusted_grantor)``. For a
    child grant this function cannot see the root, so it answers
    ``INDETERMINATE(root_grantor_unresolved)`` — the chain walk
    (``verify_authority_chain``) resolves the root and applies the set there.

    ``renewals`` is the renewal objects the verifier holds (SPEC §7.1), for any
    grants: a list or tuple, a mapping whose values are renewals, or one
    renewal (text and one-shot iterators raise ``TypeError``). It matters only for a grant that carries renewal terms: such a grant
    stands until its first deadline and after that only as far as a held renewal
    by its grantor reaches. Past that it is ``INDETERMINATE(renewal_unknown)``,
    with or without ``renewals``, because a renewal may exist that was not
    supplied. A renewal that does not count is passed over.

    **Post-quantum signatures (SPEC §8.1).** After the Ed25519 signature, the
    grant's hybrid container is checked under ``pq_policy``:

    * ``"classical"`` ignores it (the behaviour before 0.4.0);
    * ``"auto"`` (default) rejects a container that is present, can be checked
      and is wrong, and otherwise accepts on the Ed25519 signature, reporting
      ``pq_status="not-checked"`` and why;
    * ``"pq-required"`` requires a container with a signature verified under a
      key the verifier trusts: one ``pq_key_resolver`` returned, or the one
      pinned for the grantor in ``pq_binding_store``.

    A post-quantum rejection is ``VIOLATED(pq_signature)``; ``pq_reason`` says
    why. ``pq_key_resolver(grantor_did, alg, kid)`` is asked about the
    ``grantor_did`` of the grant being checked: a key is trusted for one grantor
    only. ``pq_binding_store`` is read, never written, unless ``pq_pin_new`` is
    set; a pin for the grantor makes ``"auto"`` as strict as ``"pq-required"``.
    ``pq_trust_inline_pub=True`` lets a key from the grant's own ``pub`` satisfy
    ``"pq-required"`` (trust on first use). ``pq_pin_new=True`` pins the
    grantor's key, and only when the verdict is ``SATISFIED``. The verdict's
    ``classical_ok`` / ``pq_*`` fields report what was established, whatever the
    verdict. An unknown ``pq_policy``, a non-``bool`` switch and ``pq_pin_new``
    without a store raise; nothing in the grant or action does.
    """
    pq = PQContext.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    verdict = _verify_grant(
        grant, action, issued_at, agent_did=agent_did, receipt_id=receipt_id,
        action_locus=action_locus, ledger_context=ledger_context, revocation_checker=revocation_checker,
        predicate_evaluator=predicate_evaluator, require_revocation_source=require_revocation_source,
        trusted_grantors=trusted_grantors, renewals=_held_renewals(renewals), pq=pq,
    )
    return _finish(verdict, pq, summarize=False)


_PERIODS = ("day", "week", "month")


def _is_number(x: Any) -> bool:
    # bool is accepted on purpose: it compared as 0/1 before 0.4.0, and these
    # guards only turn former exceptions into verdicts.
    return isinstance(x, (int, float))


def _verify_grant(
    grant: dict[str, Any],
    action: dict[str, Any],
    issued_at: str,
    *,
    agent_did: str | None,
    receipt_id: str,
    action_locus: Any = None,
    ledger_context: LedgerContext | None,
    revocation_checker: RevocationChecker | None,
    predicate_evaluator: PredicateEvaluator | None,
    require_revocation_source: bool,
    trusted_grantors: Collection[str] | None,
    renewals: tuple[Any, ...],
    pq: PQContext,
) -> Verdict:
    """:func:`verify_grant` without writing pins: the chain walk calls this for
    the leaf and writes pins once, for the whole chain."""
    gid = grant.get("grant_id") if isinstance(grant, dict) else None
    report: dict[str, Any] = {"pq_present": _pq.find_container(grant)[0]}

    def v(reason: str, detail: str = "") -> Verdict:
        return Verdict(VIOLATED, reason, gid, detail, **report)

    def ind(reason: str, detail: str = "") -> Verdict:
        return Verdict(INDETERMINATE, reason, gid, detail, **report)

    # 1. structure — the grant's envelope, and the action timestamp the whole
    # decision is anchored to. A timestamp that does not parse is a verdict,
    # not an exception.
    bad = _structure(grant)
    if bad is not None:
        return v("malformed", bad)
    t = parse_rfc3339(issued_at)
    if t is None:
        return v("malformed", f"issued_at is not an RFC 3339 timestamp: {_quoted(issued_at)}")
    if not isinstance(action, dict):
        return v("malformed", "action is not an object")

    # 1a. self-grant — an agent cannot authorize itself. The literal
    # grantor==grantee case is rejected outright; the deeper case (grantor is a
    # second key the grantee secretly controls) is unsolvable by the library and
    # is a stated caller precondition (SPEC §3.2). Checked before signature so a
    # validly-signed self-grant still fails.
    if grant["grantor_did"] == grant["grantee_did"]:
        return v("self_grant", "grantor_did == grantee_did")

    # 2. signatures — Ed25519, then the post-quantum container under the policy
    # (SPEC §8.1). From here on every verdict carries the signature report.
    rejected, report = _signatures(grant, pq)
    if rejected is not None:
        return rejected

    # 2a. grantor trust (O1). A valid signature proves key possession, not that
    # the key is the principal's. When the relying party names the grantors it
    # trusts, the root of authority must be one of them.
    if trusted_grantors is not None:
        if not _is_root(grant):
            return ind("root_grantor_unresolved",
                       "child grant: the root grantor is established by the chain walk")
        if grant["grantor_did"] not in trusted_grantors:
            return v("untrusted_grantor", grant["grantor_did"])

    # 3. grantee
    if not isinstance(agent_did, str) or not agent_did:
        return ind("grantee_unbound", "no acting agent DID supplied to compare against grantee_did")
    if agent_did != grant["grantee_did"]:
        return v("grantee_mismatch", f"{_short(agent_did)} != {_short(grant['grantee_did'])}")

    # 4. temporal (timestamps already validated in step 1)
    if t < parse_rfc3339(grant["not_before"]):  # type: ignore[operator]
        return v("not_yet_valid")
    if t > parse_rfc3339(grant["not_after"]):  # type: ignore[operator]
        return v("expired")

    # 4a. renewal (SPEC §7.1) — a grant that must be kept alive by its grantor
    stopped = _renewal_gate(grant, renewals, t)
    if stopped is not None:
        status, reason, detail = stopped
        return Verdict(status, reason, gid, detail, **report)

    # 5. revocation
    if grant.get("revocation") is None:
        if require_revocation_source:
            return v("no_revocation_source", "grant declares no revocation source")
    else:
        if revocation_checker is None:
            return ind("revocation_unknown", "no revocation_checker supplied")
        state, why = _ask_revocation(revocation_checker, grant["grant_id"], issued_at)
        if state is None:
            return ind("revocation_unknown", why)
        if state:
            return v("revoked")

    scope = grant["scope"]

    # 5a. initial-bind authorizes nothing — it only attests the principal↔agent
    # binding exists (§3.3). Distinct reason so a verifier can tell it apart from
    # "no grant at all" (which surfaces as no_authority_chain).
    if grant.get("initial_bind"):
        return v("initial_bind_authorizes_nothing")

    # 6.–7. category and stateless constraints: a pure function of grant and
    # action. A value of the wrong type in either is VIOLATED(malformed), never
    # an exception (SPEC §5.1 step 1).
    try:
        verdict = _scope_stateless(scope, action, v, action_locus)
    except (TypeError, ValueError, AttributeError, KeyError, OverflowError) as exc:
        return v("malformed", f"scope or action value of the wrong type: {type(exc).__name__}")
    if verdict is not None:
        return verdict
    sl = scope.get("stateless") or {}
    amount = action.get("amount") or {}

    # 8. stateful constraints
    sf = scope.get("stateful") or {}
    try:
        has_period_cap = "amount_cents_per_period_max" in sf
    except TypeError:
        return v("malformed", "scope.stateful must be an object")
    if has_period_cap:
        if not isinstance(sf, dict) or not isinstance(amount, dict):
            return v("malformed", "scope.stateful and action.amount must be objects")
        # An action that carries an amount carries it as a non-negative integer in
        # the minor unit (SPEC §4.3). A float went uncounted by the ledger sum, and a
        # negative amount offset later spend, so either one admitted unbounded spend.
        if amount and not is_minor_units(amount.get("cents")):
            return v("malformed", "action.amount.cents must be a non-negative integer (minor units)")
        if ledger_context is None:
            return ind("accounting_required", "per-period cap needs a ledger context")
        cur = sl.get("amount_currency") or amount.get("currency")
        if not isinstance(cur, str):
            return ind("accounting_required", "per-period amount cap requires a currency")
        cap, period, anchor = sf["amount_cents_per_period_max"], sf.get("period"), sf.get("period_anchor", "calendar")
        this = amount.get("cents", 0)
        # This guard turns what used to be an exception into a verdict.
        if not _is_number(cap) or period not in _PERIODS:
            return v("malformed", "scope.stateful: amount_cents_per_period_max must be a number and "
                                  f"period one of {_PERIODS}")
        try:
            prior = ledger_context.period_sum(
                period=period, anchor=anchor, as_of=issued_at, as_of_receipt_id=receipt_id, currency=cur,
            )
            if not receipt_id:
                # Without the action's receipt_id the total order (issued_at,
                # receipt_id) is undefined against a prior receipt at the same
                # instant: "" sorts first and silently left such a peer out of the
                # sum. If counting it as prior changes the sum, the order decides
                # the verdict and the library cannot (SPEC §5.4 O3).
                last = ledger_context.period_sum(
                    period=period, anchor=anchor, as_of=issued_at, as_of_receipt_id="\U0010ffff", currency=cur,
                )
                if last != prior:
                    return ind("accounting_required",
                               "no receipt_id for the action, and a prior receipt shares its issued_at")
        except LedgerAmountError as exc:
            # A prior receipt whose amount cannot be counted leaves the window sum
            # undefined: skipping it would undercount (SPEC §5.4 O2).
            return ind("accounting_required", str(exc))
        except TypeError:
            if isinstance(receipt_id, str):
                raise  # the verifier's own ledger is at fault, not the grant
            return v("malformed", "receipt_id must be a string")
        if prior + this > cap:
            return v("period_cap_exceeded", f"{prior}+{this} > {cap}")

    # 9. predicate (capability-gated). Without an injected evaluator the verdict
    # is INDETERMINATE — never a silent pass (§4.4). With one, a false predicate
    # is VIOLATED; an evaluator that raises is INDETERMINATE, not a guess.
    if scope.get("predicate") is not None:
        if predicate_evaluator is None:
            return ind("predicate_unsupported", "no predicate evaluator injected")
        try:
            passed = predicate_evaluator(scope["predicate"], grant, action)
        except Exception as e:  # noqa: BLE001 — an evaluator failure must not pass
            return ind("predicate_error", f"evaluator raised: {e}")
        if not passed:
            return v("predicate_failed", str(scope["predicate"]))

    return Verdict(SATISFIED, "ok", gid, **report)


def _scope_stateless(
    scope: dict[str, Any],
    action: dict[str, Any],
    v: Callable[[str, str], Verdict],
    action_locus: Any = None,
) -> Verdict | None:
    """Steps 6–7 (category, stateless constraints); ``None`` when they hold. May
    raise on a value of the wrong type, which the caller turns into a verdict."""
    # 6. category
    if action.get("category") not in scope["action_categories"]:
        return v("category_out_of_scope", _short(action.get("category")))

    # 7. stateless constraints
    sl = scope.get("stateless") or {}
    if not isinstance(sl, dict):
        return v("malformed", "scope.stateless must be an object")
    amount = action.get("amount") or {}
    cur = sl.get("amount_currency")
    if cur is not None and amount:
        # All amount math is in the grant's one currency (SPEC §4.3). An amount in
        # another currency is not bounded by a cap in this one: without this check
        # a per-period cap summed only the grant currency and admitted any amount
        # in another.
        if not isinstance(amount, dict):
            return v("malformed", "action.amount must be an object")
        if amount.get("currency") != cur:
            return v("amount_currency_mismatch", f"{_short(amount.get('currency'))} != {_short(cur)}")
    if "amount_cents_per_action_max" in sl:
        if not isinstance(amount, dict):
            return v("malformed", "action.amount must be an object")
        cents = amount.get("cents")
        if cents is None:
            return v("amount_cap_exceeded", "action carries no amount to bound")
        if not is_minor_units(cents):
            # A negative amount is not "under" a cap: it is not an amount (SPEC §4.3).
            return v("malformed", "action.amount.cents must be a non-negative integer (minor units)")
        if cents > sl["amount_cents_per_action_max"]:
            return v("amount_cap_exceeded", f"{cents} > {sl['amount_cents_per_action_max']}")
    allow = sl.get("counterparty_allowlist")
    if allow:
        cp = {action.get("counterparty_label"), action.get("counterparty_did")}
        if not (set(allow) & {c for c in cp if c}):
            return v("counterparty_not_allowed", _short(cp))
    juris = sl.get("jurisdictions")
    if juris:
        # The receipt's jurisdiction.action_locus (ARP §8), and a jurisdiction
        # member inside the action as written before ARP verifiers rejected one.
        # Every jurisdiction stated must be in the set; none stated is not in it.
        legacy = action.get("jurisdiction")
        if isinstance(legacy, dict):
            legacy = legacy.get("region") or legacy.get("code")
        stated = [aj for aj in (action_locus, legacy) if aj is not None] or [None]
        for aj in stated:
            if aj not in juris:
                return v("jurisdiction_not_allowed", _short(aj))
    return None


def receipt_action_locus(receipt: Any) -> Any:
    """Where the action was performed: the receipt's ``jurisdiction.action_locus``
    (ARP §8, an ISO 3166 code), or ``None`` when the receipt states none. Pass it
    to :func:`verify_grant` as ``action_locus``; :func:`verify_authority_chain`
    reads it from the receipt itself."""
    jurisdiction = receipt.get("jurisdiction") if isinstance(receipt, dict) else None
    return jurisdiction.get("action_locus") if isinstance(jurisdiction, dict) else None


_REPR = reprlib.Repr()
_REPR.maxlevel = 3
_REPR.maxstring = _REPR.maxother = 120


def _short(value: Any, limit: int = 120) -> str:
    """A string of ``value`` cut to ``limit`` characters (a ``str`` as itself,
    anything else as a depth-limited repr): a hostile value must not be echoed
    at full length, or recursed into, when it goes into a verdict's detail."""
    text = value if isinstance(value, str) else _REPR.repr(value)
    return text if len(text) <= limit else text[:limit] + "..."


def _quoted(value: Any) -> str:
    """Like ``repr(value)`` for an ordinary value (what details carried before
    0.4.0), bounded like :func:`_short` for a hostile one."""
    return _short(repr(value)) if isinstance(value, str) else _short(value)


def check_attenuation(child: dict[str, Any], parent: dict[str, Any]) -> Verdict:
    """A child grant MUST be at least as restrictive as its parent on every
    dimension (SPEC §6): categories, per-action cap, currency, counterparty
    allowlist, jurisdictions, per-period cap, predicate, validity window
    (both ends) and ``max_depth``. Any widening ⇒ ``attenuation_breach``.
    A structurally unreadable grant ⇒ ``malformed`` — never an exception."""
    cid = child.get("grant_id") if isinstance(child, dict) else None
    if not isinstance(child, dict) or not isinstance(parent, dict):
        return Verdict(VIOLATED, "malformed", cid, "grant is not an object")
    try:
        return _check_attenuation(child, parent)
    except (TypeError, ValueError, AttributeError, KeyError, OverflowError) as exc:
        return Verdict(VIOLATED, "malformed", cid, f"a scope value of the wrong type: {type(exc).__name__}")


def _check_attenuation(child: dict[str, Any], parent: dict[str, Any]) -> Verdict:
    cid = child.get("grant_id")

    def breach(d: str) -> Verdict:
        return Verdict(VIOLATED, "attenuation_breach", cid, d)

    def malformed(d: str) -> Verdict:
        return Verdict(VIOLATED, "malformed", cid, d)

    cs, ps = child.get("scope"), parent.get("scope")
    if not isinstance(cs, dict) or not isinstance(ps, dict):
        return malformed("scope must be an object")
    ccats, pcats = cs.get("action_categories"), ps.get("action_categories")
    if not isinstance(ccats, list) or not isinstance(pcats, list):
        return malformed("scope.action_categories must be a list")
    if not set(ccats) <= set(pcats):
        return breach("categories widen")

    csl, psl = cs.get("stateless") or {}, ps.get("stateless") or {}
    if "amount_cents_per_action_max" in psl:
        if csl.get("amount_cents_per_action_max", float("inf")) > psl["amount_cents_per_action_max"]:
            return breach("per-action cap widens")
    if "amount_currency" in psl:
        # A parent's cap is denominated in one currency; a child that drops or
        # changes it re-denominates (or un-denominates) the bound.
        if csl.get("amount_currency") != psl["amount_currency"]:
            return breach("amount_currency differs from parent")
    # An absent or empty list places no restriction (SPEC §4.1), so under a parent
    # that sets one the child MUST set a non-empty subset: the empty set is a
    # subset of everything, and reading it as one let a child drop the list.
    if psl.get("counterparty_allowlist"):
        callow = csl.get("counterparty_allowlist")
        if not callow or not set(callow) <= set(psl["counterparty_allowlist"]):
            return breach("counterparty allowlist widens")
    if psl.get("jurisdictions"):
        cjur = csl.get("jurisdictions")
        if not cjur or not set(cjur) <= set(psl["jurisdictions"]):
            return breach("jurisdictions widen")

    csf, psf = cs.get("stateful") or {}, ps.get("stateful") or {}
    if "amount_cents_per_period_max" in psf:
        if csf.get("amount_cents_per_period_max", float("inf")) > psf["amount_cents_per_period_max"]:
            return breach("per-period cap widens")
        # A cap is a bound over a window: the same number over a shorter window
        # (a day under a month), or over a calendar window under a rolling one,
        # admits more spending than the parent. 0.1 compares windows by identity.
        if csf.get("period") != psf.get("period"):
            return breach("per-period cap period differs from parent")
        if csf.get("period_anchor", "calendar") != psf.get("period_anchor", "calendar"):
            return breach("per-period cap period_anchor differs from parent")

    # A parent's predicate is a condition on every action under it; a child
    # that drops or rewrites it has escaped the condition. 0.1 has no predicate
    # algebra to decide "narrower", so the child MUST carry it verbatim.
    if ps.get("predicate") is not None and cs.get("predicate") != ps["predicate"]:
        return breach("predicate dropped or changed")

    c_nb, c_na = parse_rfc3339(child.get("not_before")), parse_rfc3339(child.get("not_after"))
    p_nb, p_na = parse_rfc3339(parent.get("not_before")), parse_rfc3339(parent.get("not_after"))
    if c_nb is None or c_na is None:
        return malformed("child not_before/not_after is not an RFC 3339 timestamp")
    if p_nb is None or p_na is None:
        return malformed("parent not_before/not_after is not an RFC 3339 timestamp")
    if c_na > p_na:
        return breach("not_after extends past parent")
    if c_nb < p_nb:
        return breach("not_before precedes parent")

    cd, pd = (child.get("delegation") or {}), (parent.get("delegation") or {})
    if not isinstance(cd, dict) or not isinstance(pd, dict):
        return malformed("delegation must be an object")
    c_md, p_md = cd.get("max_depth", DEFAULT_MAX_DEPTH), pd.get("max_depth", DEFAULT_MAX_DEPTH)
    if not isinstance(c_md, int) or not isinstance(p_md, int):
        return malformed("delegation.max_depth must be an integer")
    if c_md > p_md:
        return breach(f"max_depth widens ({c_md} > {p_md})")

    return Verdict(SATISFIED, "ok", cid)


def _id_mismatch(looked_up: str, grant: dict[str, Any]) -> str:
    return (f"the grant found under {_quoted(looked_up)} has grant_id {_quoted(grant['grant_id'])}; "
            "a grant is only accepted under its own grant_id")


def _walk_chain_entry(
    gid: str,
    grants: dict[str, dict[str, Any]],
    issued_at: str,
    *,
    revocation_checker: RevocationChecker | None,
    require_revocation_source: bool,
    trusted_grantors: Collection[str] | None,
    renewals: tuple[Any, ...],
    pq: PQContext,
) -> tuple[list[GrantNode], Verdict | None]:
    """Walk one authority_chain entry's ancestors leaf-to-root along
    ``parent_grant_id`` (SPEC §6), stopping at the first non-SATISFIED
    ancestor-level result. ``nodes`` excludes the leaf itself (the caller
    adds it after running ``verify_grant``). Returns ``(nodes, stop)`` where
    ``stop`` is ``None`` if every ancestor checked out. A ``stop`` whose
    ``grant_id`` is the leaf's (``depth_exceeded``, a malformed leaf, an
    untrusted root grantor when the leaf *is* the root) belongs to the leaf
    node; the caller places it there.

    The leaf and every ancestor must carry, as its own ``grant_id``, the id it
    was looked up under (the ``authority_chain`` entry, or the child's
    ``parent_grant_id``); otherwise ``VIOLATED(grant_id_mismatch)``. Revocation
    is asked about that id, so it must name the grant actually used.

    Each ancestor is held to the checks a directly-presented grant gets that
    do not depend on the action's scope: structure, self-grant, signature,
    continuity with its child, attenuation of its child, its own validity
    window at the action's ``issued_at``, its own renewal (SPEC §7.1) and its
    own revocation. A revoked, lapsed or not-yet-valid parent cannot lend
    authority to a child, however well the child itself narrows. "Signature" is both signatures under the same
    post-quantum policy as the leaf (``pq``), with the resolver asked about the
    ancestor's own ``grantor_did``.

    ``max_depth`` is taken from the ROOT grant — the one the principal
    signed — never from the leaf, which the delegating agent signs and could
    set arbitrarily. Attenuation additionally pins every child's
    ``max_depth`` to ≤ its parent's, so the root's bound is the chain's.
    """
    grant = grants[gid]
    nodes: list[GrantNode] = []

    bad = _structure(grant)
    if bad is not None:
        return nodes, Verdict(VIOLATED, "malformed", gid, bad)
    if grant["grant_id"] != gid:
        return nodes, Verdict(VIOLATED, "grant_id_mismatch", gid, _id_mismatch(gid, grant))
    t = parse_rfc3339(issued_at)
    if t is None:
        return nodes, Verdict(VIOLATED, "malformed", gid,
                              f"issued_at is not an RFC 3339 timestamp: {_quoted(issued_at)}")

    seen = {gid}
    depth, cur = 0, grant
    while not _is_root(cur):
        parent_id = cur["delegation"]["parent_grant_id"]
        depth += 1

        report: dict[str, Any] = {}

        def fail(status: str, reason: str, detail: str = "") -> tuple[list[GrantNode], Verdict]:
            v = Verdict(status, reason, parent_id, detail, **report)
            nodes.append(GrantNode(parent_id, v, depth, False))
            return nodes, v

        if parent_id in seen:
            return fail(VIOLATED, "chain_cycle", f"{parent_id!r} already appears in this chain")
        seen.add(parent_id)
        parent = grants.get(parent_id)
        if parent is None:
            return fail(VIOLATED, "grant_not_found")
        bad = _structure(parent)
        if bad is not None:
            return fail(VIOLATED, "malformed", f"ancestor grant: {bad}")
        if parent["grant_id"] != parent_id:
            return fail(VIOLATED, "grant_id_mismatch", f"ancestor grant: {_id_mismatch(parent_id, parent)}")
        if parent["grantor_did"] == parent["grantee_did"]:
            return fail(VIOLATED, "self_grant", "ancestor grant: grantor_did == grantee_did")
        rejected, report = _signatures(parent, pq)
        if rejected is not None:
            if rejected.reason == "bad_signature":
                return fail(VIOLATED, "bad_signature", "ancestor grant")
            return fail(VIOLATED, rejected.reason, f"ancestor grant: {rejected.detail}")
        if parent.get("initial_bind"):
            # §3.0: it authorizes nothing, so nothing can be delegated from it,
            # whatever scope it was signed with.
            return fail(VIOLATED, "initial_bind_authorizes_nothing",
                        "ancestor grant: an initial-bind grant lends no authority")
        if cur["grantor_did"] != parent["grantee_did"]:
            return fail(VIOLATED, "chain_discontinuity",
                        f"child.grantor_did {_quoted(cur['grantor_did'])} != "
                        f"parent.grantee_did {_quoted(parent['grantee_did'])}")
        att = check_attenuation(cur, parent)
        if not att.ok:
            att = replace(att, **report)
            nodes.append(GrantNode(parent_id, att, depth, False))
            return nodes, att
        # The ancestor's own validity window, at the action's time. The leaf's
        # window is checked by verify_grant; an ancestor outside its window
        # had no authority to delegate at that moment.
        if t < parse_rfc3339(parent["not_before"]):  # type: ignore[operator]
            return fail(VIOLATED, "ancestor_not_yet_valid", f"ancestor not_before {parent['not_before']}")
        if t > parse_rfc3339(parent["not_after"]):  # type: ignore[operator]
            return fail(VIOLATED, "ancestor_expired", f"ancestor not_after {parent['not_after']}")
        # The ancestor's own renewal — same gate as verify_grant step 4a.
        stopped = _renewal_gate(parent, renewals, t)
        if stopped is not None:
            status, reason, detail = stopped
            return fail(status, reason, f"ancestor grant: {detail}")
        # The ancestor's own revocation — same gate as verify_grant step 5.
        if parent.get("revocation") is None:
            if require_revocation_source:
                return fail(VIOLATED, "no_revocation_source", "ancestor grant declares no revocation source")
        else:
            if revocation_checker is None:
                return fail(INDETERMINATE, "revocation_unknown",
                            "ancestor declares a revocation source; no revocation_checker supplied")
            state, why = _ask_revocation(revocation_checker, parent_id, issued_at)
            if state is None:
                return fail(INDETERMINATE, "revocation_unknown", f"ancestor: {why}")
            if state:
                return fail(VIOLATED, "ancestor_revoked")

        nodes.append(GrantNode(parent_id, Verdict(SATISFIED, "ok", parent_id, **report), depth, False))
        cur = parent

    root = cur
    max_depth = _max_depth(root)
    if depth > max_depth:
        return nodes, Verdict(VIOLATED, "depth_exceeded", gid, f"depth {depth} > root max_depth {max_depth}")
    if trusted_grantors is not None and root["grantor_did"] not in trusted_grantors:
        v = Verdict(VIOLATED, "untrusted_grantor", root["grant_id"], root["grantor_did"])
        if nodes:  # the root is an ancestor: its node carries the verdict
            v = replace(nodes[-1].verdict, status=VIOLATED, reason="untrusted_grantor", detail=root["grantor_did"])
            nodes[-1] = GrantNode(root["grant_id"], v, depth, False)
        return nodes, v
    return nodes, None


def _trace_chain_entry(
    gid: str,
    grants: dict[str, dict[str, Any]],
    receipt: dict[str, Any],
    *,
    ledger_context: LedgerContext | None,
    revocation_checker: RevocationChecker | None,
    predicate_evaluator: PredicateEvaluator | None,
    require_revocation_source: bool,
    trusted_grantors: Collection[str] | None,
    renewals: tuple[Any, ...],
    pq: PQContext,
) -> tuple[list[GrantNode], Verdict | None]:
    """One authority_chain entry, leaf + full ancestor walk. Returns
    ``(nodes leaf-to-root, contributed)`` where ``contributed`` is this
    entry's Verdict toward the aggregate, or ``None`` for a neutral
    initial-bind entry (SPEC §3.0 — never authorizes, never blocks).

    Ancestors first, the leaf's own ``verify_grant`` last — if an ancestor
    fails, the leaf is never independently evaluated (its node records
    ``INDETERMINATE(not_evaluated)`` rather than guessing).
    """
    grant = grants.get(gid)
    if grant is None:
        v = Verdict(VIOLATED, "grant_not_found", gid)
        return [GrantNode(gid, v, 0, False)], v
    if isinstance(grant, dict) and grant.get("initial_bind"):
        return [GrantNode(gid, Verdict(SATISFIED, "initial_bind_neutral", gid), 0, True)], None

    issued_at = receipt.get("issued_at")
    ancestor_nodes, stop = _walk_chain_entry(
        gid, grants, issued_at,
        revocation_checker=revocation_checker,
        require_revocation_source=require_revocation_source,
        trusted_grantors=trusted_grantors,
        renewals=renewals,
        pq=pq,
    )
    if stop is not None:
        if stop.grant_id == gid:
            leaf_verdict = stop
        else:
            leaf_verdict = Verdict(INDETERMINATE, "not_evaluated", gid, "skipped: an ancestor failed first")
        return [GrantNode(gid, leaf_verdict, 0, False), *ancestor_nodes], stop

    # The walk has already bound the root grantor against ``trusted_grantors``
    # (the leaf's grantor is an agent for any child grant), so the leaf is
    # verified without the set.
    leaf_verdict = _verify_grant(
        grant, receipt["action"], issued_at,
        agent_did=receipt.get("issuer_did"),
        receipt_id=receipt.get("receipt_id") or "",
        action_locus=receipt_action_locus(receipt),
        ledger_context=ledger_context,
        revocation_checker=revocation_checker,
        predicate_evaluator=predicate_evaluator,
        require_revocation_source=require_revocation_source,
        trusted_grantors=None,
        renewals=renewals,
        pq=pq,
    )
    return [GrantNode(gid, leaf_verdict, 0, False), *ancestor_nodes], leaf_verdict


def verify_authority_chain_trace(
    receipt: dict[str, Any],
    grants: dict[str, dict[str, Any]],
    *,
    ledger_contexts: dict[str, LedgerContext] | None = None,
    revocation_checker: RevocationChecker | None = None,
    predicate_evaluator: PredicateEvaluator | None = None,
    require_revocation_source: bool = False,
    trusted_grantors: Collection[str] | None = None,
    renewals: Iterable[Any] | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> ChainTrace:
    """Same decision procedure as ``verify_authority_chain`` (SPEC §5.3), but
    walks every ``authority_chain`` entry instead of stopping at the first
    VIOLATED, so ``chains`` reflects the whole receipt. ``aggregate`` is
    unchanged — exactly the Verdict ``verify_authority_chain`` would return,
    for every well-formed input the two entry points share.

    Note: entries after the first violation are still fully evaluated
    (including calling ``revocation_checker``/``predicate_evaluator``/
    ``ledger_context``) for trace completeness — these callbacks are
    query-only per their existing contract, so this has no side effects
    beyond the extra call.

    ``renewals`` is the renewal objects the verifier holds, for any grants on
    any path (SPEC §7.1): every grant that carries renewal terms, leaf or
    ancestor, must have been kept alive at the receipt's ``issued_at``.

    Never raises, even on a malformed grant. Structural defects the walk can
    name (a non-object ``delegation``, a non-RFC 3339 timestamp, a missing
    field) are ``VIOLATED(malformed)`` with the defect in ``detail``. Anything
    that still trips an internal error mid-walk is caught per-entry and
    turned into ``VIOLATED(malformed_grant)`` rather than propagating — the
    one deliberate catch-all in this module, kept because walking every
    entry (for trace completeness) reaches grants a short-circuit would skip.
    A receipt that is not an object is ``VIOLATED(malformed)``.

    **Post-quantum signatures.** Every grant reached — each entry's leaf and
    each of its ancestors — is authenticated under the same ``pq_policy``,
    ``pq_key_resolver``, ``pq_binding_store``, ``pq_trust_inline_pub`` and
    ``pq_pin_new`` (SPEC §8.1.5); the resolver is asked about each grant's own
    ``grantor_did``, so a key held for the principal does not vouch for a
    sub-grant signed by an agent. Each node's verdict carries its grant's
    ``pq_*`` report. The aggregate carries the weakest of them and the full list
    in ``pq_grants``. With ``pq_pin_new``, pins are written only when the
    aggregate is ``SATISFIED``.
    """
    pq = PQContext.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    held_renewals = _held_renewals(renewals)
    if not isinstance(receipt, dict):
        return ChainTrace(aggregate=_finish(Verdict(VIOLATED, "malformed", None, "receipt is not an object"),
                                            pq, summarize=True), chains=[])
    raw_chain = receipt.get("authority_chain")
    chain = raw_chain if isinstance(raw_chain, list) else []
    ledger_contexts = ledger_contexts or {}
    chains: list[list[GrantNode]] = []

    first_violation: Verdict | None = None
    pending_ind: Verdict | None = None
    authorizing = 0
    saw_initial_bind = False

    for gid in chain:
        try:
            nodes, contributed = _trace_chain_entry(
                gid, grants, receipt,
                ledger_context=ledger_contexts.get(gid),
                revocation_checker=revocation_checker,
                predicate_evaluator=predicate_evaluator,
                require_revocation_source=require_revocation_source,
                trusted_grantors=trusted_grantors,
                renewals=held_renewals,
                pq=pq,
            )
        except _pq.PQStoreUnavailable:
            raise  # the verifier's binding store failed: not a property of the grant
        except Exception as exc:  # noqa: BLE001 — see docstring: deliberate
            malformed = Verdict(VIOLATED, "malformed_grant", gid, _short(str(exc)))
            nodes, contributed = [GrantNode(gid, malformed, 0, False)], malformed
        chains.append(nodes)

        if contributed is None:
            saw_initial_bind = True
            continue
        if contributed.status == VIOLATED:
            if first_violation is None:
                first_violation = contributed
        elif contributed.status == INDETERMINATE:
            # Unconditional overwrite, matching the original function: with
            # no VIOLATED anywhere, the LAST indeterminate entry processed
            # wins, not the first.
            pending_ind = contributed
        else:
            authorizing += 1

    if first_violation is not None:
        aggregate = first_violation
    elif pending_ind is not None:
        aggregate = pending_ind
    elif authorizing == 0:
        aggregate = Verdict(
            VIOLATED,
            "initial_bind_authorizes_nothing" if saw_initial_bind else "no_authority_chain",
            None,
        )
    else:
        aggregate = Verdict(SATISFIED, "ok", None)

    return ChainTrace(aggregate=_finish(aggregate, pq, summarize=True), chains=chains)


def verify_authority_chain(
    receipt: dict[str, Any],
    grants: dict[str, dict[str, Any]],
    *,
    ledger_contexts: dict[str, LedgerContext] | None = None,
    revocation_checker: RevocationChecker | None = None,
    predicate_evaluator: PredicateEvaluator | None = None,
    require_revocation_source: bool = False,
    trusted_grantors: Collection[str] | None = None,
    renewals: Iterable[Any] | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> Verdict:
    """Aggregate over every grant in ``receipt.authority_chain`` (SPEC §5.3).
    Thin wrapper — see ``verify_authority_chain_trace`` for the per-node
    trace this is built on, and for how the ``pq_*`` arguments reach every
    grant in the chain."""
    return verify_authority_chain_trace(
        receipt, grants,
        ledger_contexts=ledger_contexts,
        revocation_checker=revocation_checker,
        predicate_evaluator=predicate_evaluator,
        require_revocation_source=require_revocation_source,
        trusted_grantors=trusted_grantors,
        renewals=renewals,
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
    ).aggregate
