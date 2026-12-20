"""Deterministically generate the dat/0.1 conformance corpus.

Run: ``python vectors/_generate.py``. Uses fixed seeds so signatures are stable
and the corpus is reproducible byte-for-byte. Each vector is one JSON file the
conformance test replays against the reference verifier.
"""

from __future__ import annotations

import base64
import copy
import json
import pathlib

from sm_arp import Identity, build_action

from sm_dat import build_grant, build_initial_bind, sign_grant

OUT = pathlib.Path(__file__).parent / "dat" / "0.1"
OUT.mkdir(parents=True, exist_ok=True)

P = Identity.from_seed(b"\x01" * 32)   # principal / grantor
A = Identity.from_seed(b"\x02" * 32)   # agent / grantee
A2 = Identity.from_seed(b"\x03" * 32)  # sub-agent
A3 = Identity.from_seed(b"\x04" * 32)  # unrelated third party (chain-discontinuity vectors)
A4 = Identity.from_seed(b"\x05" * 32)  # sub-sub-agent (depth vectors)
PURCHASE = "2026-04-10T19:00:00Z"

vectors: list[dict] = []


def add(name, **v):
    v["name"] = name
    vectors.append(v)


def base_grant(**over):
    kw = dict(
        grantee_did=A.did,
        action_categories=["purchase"],
        not_after="2026-06-30T23:59:59Z",
        not_before="2026-04-01T00:00:00Z",
        human_summary="Buy movie tickets, <=$50 each, AMC only, MA/NY.",
        stateless={
            "amount_currency": "USD",
            "amount_cents_per_action_max": 5000,
            "counterparty_allowlist": ["domain:amctheatres.com"],
            "jurisdictions": ["US-MA", "US-NY"],
        },
    )
    kw.update(over)
    return sign_grant(P, build_grant(**kw))


def act(**over):
    kw = dict(category="purchase", human_summary="2 tickets",
              amount_cents=3000, currency="USD",
              counterparty_label="domain:amctheatres.com")
    kw.update(over)
    a = build_action(**{k: v for k, v in kw.items() if k != "jurisdiction"})
    if "jurisdiction" in kw:
        a["jurisdiction"] = kw["jurisdiction"]
    return a


G = base_grant()

# --- stateless: satisfied + each violation -------------------------------
add("stateless_satisfied", kind="grant", grant=G, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["SATISFIED", "ok"])
add("amount_cap_exceeded", kind="grant", grant=G, action=act(amount_cents=9000),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "amount_cap_exceeded"])
add("amount_currency_mismatch", kind="grant", grant=G, action=act(currency="EUR"),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "amount_currency_mismatch"])
add("counterparty_not_allowed", kind="grant", grant=G,
    action=act(counterparty_label="domain:scalpers.example"),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "counterparty_not_allowed"])
add("jurisdiction_not_allowed", kind="grant", grant=G, action=act(jurisdiction="US-CA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "jurisdiction_not_allowed"])
add("category_out_of_scope", kind="grant", grant=G,
    action=act(category="message_sent", amount_cents=None),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "category_out_of_scope"])

# --- temporal ------------------------------------------------------------
add("expired", kind="grant", grant=G, action=act(jurisdiction="US-MA"),
    issued_at="2026-07-01T00:00:00Z", agent_did=A.did, expect=["VIOLATED", "expired"])
add("not_yet_valid", kind="grant", grant=G, action=act(jurisdiction="US-MA"),
    issued_at="2026-03-01T00:00:00Z", agent_did=A.did, expect=["VIOLATED", "not_yet_valid"])

# --- identity / structure ------------------------------------------------
add("grantee_mismatch", kind="grant", grant=G, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A2.did, expect=["VIOLATED", "grantee_mismatch"])

_tampered = copy.deepcopy(G)
_tampered["human_summary"] = "Buy ANYTHING, no limits."  # post-signature edit
add("bad_signature", kind="grant", grant=_tampered, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "bad_signature"])

_malformed = copy.deepcopy(G)
del _malformed["not_after"]
add("malformed_missing_field", kind="grant", grant=_malformed, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "malformed"])

# self-grant: agent generates its own did:key as grantor and issues itself a DAT.
# grantor == grantee → rejected outright, even though validly signed.
G_SELF = sign_grant(A, build_grant(
    grantee_did=A.did, action_categories=["purchase"], not_after="2026-06-30T23:59:59Z",
    not_before="2026-04-01T00:00:00Z", human_summary="I authorize myself to buy anything."))
add("self_grant", kind="grant", grant=G_SELF, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "self_grant"])

# --- stateful per-period caps -------------------------------------------
GB = base_grant(stateful={"amount_cents_per_period_max": 5000, "period": "month",
                          "period_anchor": "calendar"})
prior = [{"issued_at": "2026-04-02T10:00:00Z", "authority_chain": [GB["grant_id"]],
          "action": {"amount": {"cents": 3000, "currency": "USD"}}}]
add("period_under_cap", kind="grant", grant=GB, action=act(amount_cents=1000, jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, ledger=prior, expect=["SATISFIED", "ok"])
add("period_at_cap", kind="grant", grant=GB, action=act(amount_cents=2000, jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, ledger=prior, expect=["SATISFIED", "ok"])
add("period_over_cap", kind="grant", grant=GB, action=act(amount_cents=2001, jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, ledger=prior, expect=["VIOLATED", "period_cap_exceeded"])
add("period_missing_ledger_indeterminate", kind="grant", grant=GB,
    action=act(amount_cents=1000, jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["INDETERMINATE", "accounting_required"])

# tiebreak: a prior receipt with the SAME issued_at as the action. The total
# order (issued_at, receipt_id) decides whether it is "prior". Here the prior's
# receipt_id ("rcpt-aaaa") sorts before the action's ("rcpt-bbbb"), so it counts:
# 3000 prior + 3000 this = 6000 > 5000 cap → VIOLATED, deterministically.
same_ts_prior = [{"issued_at": PURCHASE, "receipt_id": "rcpt-aaaa",
                  "authority_chain": [GB["grant_id"]],
                  "action": {"amount": {"cents": 3000, "currency": "USD"}}}]
add("period_tiebreak_same_ts_counts_prior", kind="grant", grant=GB,
    action=act(amount_cents=3000, jurisdiction="US-MA"),
    issued_at=PURCHASE, receipt_id="rcpt-bbbb", agent_did=A.did, ledger=same_ts_prior,
    expect=["VIOLATED", "period_cap_exceeded"])
# Same data, but the action's receipt_id ("rcpt-0000") sorts BEFORE the peer's,
# so the peer is NOT prior and is excluded: 0 + 3000 <= 5000 → SATISFIED.
add("period_tiebreak_same_ts_excludes_later", kind="grant", grant=GB,
    action=act(amount_cents=3000, jurisdiction="US-MA"),
    issued_at=PURCHASE, receipt_id="rcpt-0000", agent_did=A.did, ledger=same_ts_prior,
    expect=["SATISFIED", "ok"])

# --- revocation ----------------------------------------------------------
GR = base_grant(revocation={"revocable_by": ["grantor"],
                            "revocation_lookup_uri": "https://issuer.example/dat/revocations",
                            "max_revocation_age_seconds": 86400})
fresh = "2026-04-10T12:00:00Z"
add("revocation_live", kind="grant", grant=GR, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did,
    revocation={"entries": [], "fetched_at": fresh, "max_age": 86400},
    expect=["SATISFIED", "ok"])
add("revocation_revoked_before", kind="grant", grant=GR, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did,
    revocation={"entries": [{"grant_id": GR["grant_id"], "revoked_at": "2026-04-09T00:00:00Z"}],
                "fetched_at": fresh, "max_age": 86400},
    expect=["VIOLATED", "revoked"])
add("revocation_revoked_after", kind="grant", grant=GR, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did,
    revocation={"entries": [{"grant_id": GR["grant_id"], "revoked_at": "2026-04-20T00:00:00Z"}],
                "fetched_at": fresh, "max_age": 86400},
    expect=["SATISFIED", "ok"])
add("revocation_stale_indeterminate", kind="grant", grant=GR, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did,
    revocation={"entries": [], "fetched_at": "2026-04-01T00:00:00Z", "max_age": 86400},
    expect=["INDETERMINATE", "revocation_unknown"])
add("revocation_no_checker_indeterminate", kind="grant", grant=GR, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["INDETERMINATE", "revocation_unknown"])

# --- predicate (no evaluator injected → INDETERMINATE) -------------------
GP = base_grant(predicate="action.amount.cents < 4000")
add("predicate_unsupported_indeterminate", kind="grant", grant=GP, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["INDETERMINATE", "predicate_unsupported"])

# --- initial-bind authorizes nothing -------------------------------------
G_BIND = sign_grant(P, build_initial_bind(
    grantee_did=A.did, not_before="2026-01-01T00:00:00Z", not_after="2026-12-31T23:59:59Z"))
add("initial_bind_authorizes_nothing", kind="grant", grant=G_BIND,
    action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did,
    expect=["VIOLATED", "initial_bind_authorizes_nothing"])

# --- sub-delegation / attenuation (chain vectors) ------------------------
PARENT = base_grant()
CHILD_OK = sign_grant(A, build_grant(
    grantee_did=A2.did, action_categories=["purchase"], not_after="2026-06-30T23:59:59Z",
    not_before="2026-04-01T00:00:00Z", human_summary="Sub: <=$30, AMC only.",
    stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000,
               "counterparty_allowlist": ["domain:amctheatres.com"],
               "jurisdictions": ["US-MA"]},
    parent_grant_id=PARENT["grant_id"]))
rcpt_child = {"issuer_did": A2.did, "issued_at": PURCHASE,
              "authority_chain": [CHILD_OK["grant_id"]],
              "action": act(amount_cents=2500, jurisdiction="US-MA")}
add("subdelegation_valid_narrowing", kind="chain", receipt=rcpt_child,
    grants=[PARENT, CHILD_OK], expect=["SATISFIED", "ok"])

CHILD_WIDE = sign_grant(A, build_grant(
    grantee_did=A2.did, action_categories=["purchase"], not_after="2026-06-30T23:59:59Z",
    not_before="2026-04-01T00:00:00Z", human_summary="Sub but wider cap.",
    stateless={"amount_currency": "USD", "amount_cents_per_action_max": 9000,
               "counterparty_allowlist": ["domain:amctheatres.com"],
               "jurisdictions": ["US-MA"]},
    parent_grant_id=PARENT["grant_id"]))
rcpt_wide = {"issuer_did": A2.did, "issued_at": PURCHASE,
             "authority_chain": [CHILD_WIDE["grant_id"]],
             "action": act(amount_cents=2500, jurisdiction="US-MA")}
add("subdelegation_widening_breach", kind="chain", receipt=rcpt_wide,
    grants=[PARENT, CHILD_WIDE], expect=["VIOLATED", "attenuation_breach"])

# An ancestor reached via parent_grant_id MUST be independently signature-
# verified, not just attenuation-checked. Same grant_id as the real PARENT,
# but content tampered post-signature (the "bad_signature" pattern above,
# applied to an ancestor instead of the entry grant).
PARENT_FORGED = copy.deepcopy(PARENT)
PARENT_FORGED["human_summary"] = "Buy ANYTHING, no limits."  # post-signature edit
add("subdelegation_forged_ancestor_signature", kind="chain", receipt=rcpt_child,
    grants=[PARENT_FORGED, CHILD_OK], expect=["VIOLATED", "bad_signature"])

# A child's grantor_did MUST equal its parent's grantee_did — otherwise the
# "chain" can splice in an ancestor from an unrelated delegation relationship.
# CHILD_SPLICED is validly signed and validly attenuates PARENT's scope, but
# its grantor (A3) never received anything from PARENT (which grants to A).
CHILD_SPLICED = sign_grant(A3, build_grant(
    grantee_did=A2.did, action_categories=["purchase"], not_after="2026-06-30T23:59:59Z",
    not_before="2026-04-01T00:00:00Z", human_summary="Sub: <=$30, AMC only.",
    stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000,
               "counterparty_allowlist": ["domain:amctheatres.com"],
               "jurisdictions": ["US-MA"]},
    parent_grant_id=PARENT["grant_id"]))
rcpt_spliced = {"issuer_did": A2.did, "issued_at": PURCHASE,
                "authority_chain": [CHILD_SPLICED["grant_id"]],
                "action": act(amount_cents=2500, jurisdiction="US-MA")}
add("subdelegation_chain_discontinuity", kind="chain", receipt=rcpt_spliced,
    grants=[PARENT, CHILD_SPLICED], expect=["VIOLATED", "chain_discontinuity"])

# --- multi-grant aggregation --------------------------------------------
G_A = base_grant()
G_B = sign_grant(P, build_grant(
    grantee_did=A.did, action_categories=["purchase"], not_after="2026-06-30T23:59:59Z",
    not_before="2026-04-01T00:00:00Z", human_summary="Second grant, AMC only.",
    stateless={"amount_currency": "USD", "amount_cents_per_action_max": 4000,
               "counterparty_allowlist": ["domain:amctheatres.com"]}))
rcpt_both = {"issuer_did": A.did, "issued_at": PURCHASE,
             "authority_chain": [G_A["grant_id"], G_B["grant_id"]],
             "action": act(amount_cents=3000, jurisdiction="US-MA")}
add("multigrant_all_satisfied", kind="chain", receipt=rcpt_both,
    grants=[G_A, G_B], expect=["SATISFIED", "ok"])

rcpt_one_bad = {"issuer_did": A.did, "issued_at": PURCHASE,
                "authority_chain": [G_A["grant_id"], G_B["grant_id"]],
                "action": act(amount_cents=4500, jurisdiction="US-MA")}  # busts G_B's 4000 cap
add("multigrant_one_violated", kind="chain", receipt=rcpt_one_bad,
    grants=[G_A, G_B], expect=["VIOLATED", "amount_cap_exceeded"])

G_STATE = base_grant(stateful={"amount_cents_per_period_max": 5000, "period": "month"})
rcpt_ind = {"issuer_did": A.did, "issued_at": PURCHASE,
            "authority_chain": [G_A["grant_id"], G_STATE["grant_id"]],
            "action": act(amount_cents=1000, jurisdiction="US-MA")}  # G_STATE needs ledger, none given
add("multigrant_one_indeterminate", kind="chain", receipt=rcpt_ind,
    grants=[G_A, G_STATE], expect=["INDETERMINATE", "accounting_required"])

# --- initial-bind is neutral in an authority_chain (§3.0) ----------------
# Alongside a real grant that authorizes: the real grant's SATISFIED propagates;
# the initial-bind neither blocks nor short-circuits.
rcpt_bind_ok = {"issuer_did": A.did, "issued_at": PURCHASE,
                "authority_chain": [G_BIND["grant_id"], G_A["grant_id"]],
                "action": act(amount_cents=3000, jurisdiction="US-MA")}
add("chain_initial_bind_neutral_real_satisfies", kind="chain", receipt=rcpt_bind_ok,
    grants=[G_BIND, G_A], expect=["SATISFIED", "ok"])

# Alongside a real grant that DENIES: the real grant's verdict propagates and the
# initial-bind does NOT short-circuit the chain to pass (catches that bug).
rcpt_bind_deny = {"issuer_did": A.did, "issued_at": PURCHASE,
                  "authority_chain": [G_BIND["grant_id"], G_A["grant_id"]],
                  "action": act(amount_cents=9000, jurisdiction="US-MA")}  # busts G_A's $50 cap
add("chain_initial_bind_no_shortcircuit_real_denies", kind="chain", receipt=rcpt_bind_deny,
    grants=[G_BIND, G_A], expect=["VIOLATED", "amount_cap_exceeded"])

# Only an initial-bind in the chain → nothing authorizes it. Fail closed.
rcpt_bind_only = {"issuer_did": A.did, "issued_at": PURCHASE,
                  "authority_chain": [G_BIND["grant_id"]],
                  "action": act(amount_cents=3000, jurisdiction="US-MA")}
add("chain_initial_bind_only_authorizes_nothing", kind="chain", receipt=rcpt_bind_only,
    grants=[G_BIND], expect=["VIOLATED", "initial_bind_authorizes_nothing"])

# =========================================================================
# Audit 2026-11 (0.3.0): verdicts not exceptions, policy switches, ancestor
# validity/revocation in the chain walk, root-bound depth, full attenuation.
# Appended after the 0.2 corpus so existing vector numbers are stable.
# =========================================================================

# --- malformed timestamps are verdicts, never exceptions -----------------
add("malformed_action_issued_at", kind="grant", grant=G, action=act(jurisdiction="US-MA"),
    issued_at="not-a-timestamp", agent_did=A.did, expect=["VIOLATED", "malformed"])
_naive = copy.deepcopy(G)
_naive["not_before"] = "2026-04-01T00:00:00"  # RFC 3339 requires a UTC offset
add("malformed_grant_not_before_no_offset", kind="grant", grant=_naive,
    action=act(jurisdiction="US-MA"), issued_at=PURCHASE, agent_did=A.did,
    expect=["VIOLATED", "malformed"])
_badna = copy.deepcopy(G)
_badna["not_after"] = "end of June"
add("malformed_grant_not_after", kind="grant", grant=_badna, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, expect=["VIOLATED", "malformed"])

# --- the acting agent must be bound (agent_did is required in 0.3.0) -----
add("grantee_unbound_indeterminate", kind="grant", grant=G, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=None, expect=["INDETERMINATE", "grantee_unbound"])

# --- require_revocation_source: refuse irrevocable-by-omission -----------
add("no_revocation_source_refused_when_required", kind="grant", grant=G,
    action=act(jurisdiction="US-MA"), issued_at=PURCHASE, agent_did=A.did,
    require_revocation_source=True, expect=["VIOLATED", "no_revocation_source"])
add("revocation_source_declared_satisfies_requirement", kind="grant", grant=GR,
    action=act(jurisdiction="US-MA"), issued_at=PURCHASE, agent_did=A.did,
    require_revocation_source=True,
    revocation={"entries": [], "fetched_at": fresh, "max_age": 86400},
    expect=["SATISFIED", "ok"])

# --- trusted_grantors: bind the root of authority (SPEC §5.4 O1) ---------
add("untrusted_grantor", kind="grant", grant=G, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, trusted_grantors=[A3.did],
    expect=["VIOLATED", "untrusted_grantor"])
add("trusted_grantor", kind="grant", grant=G, action=act(jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, trusted_grantors=[P.did],
    expect=["SATISFIED", "ok"])
# verify_grant alone cannot see a child's root: it defers to the chain walk.
add("child_grant_root_grantor_unresolved_without_chain", kind="grant", grant=CHILD_OK,
    action=act(amount_cents=2500, jurisdiction="US-MA"), issued_at=PURCHASE, agent_did=A2.did,
    trusted_grantors=[P.did], expect=["INDETERMINATE", "root_grantor_unresolved"])


def sub(grantor, grantee, parent, **over):
    """A child grant narrowing ``parent`` (<=$30, AMC only), overridable."""
    kw = dict(grantee_did=grantee.did, action_categories=["purchase"],
              not_after="2026-06-30T23:59:59Z", not_before="2026-04-01T00:00:00Z",
              human_summary="Sub: <=$30, AMC only.",
              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000,
                         "counterparty_allowlist": ["domain:amctheatres.com"],
               "jurisdictions": ["US-MA"]},
              parent_grant_id=parent["grant_id"])
    kw.update(over)
    return sign_grant(grantor, build_grant(**kw))


def chain_receipt(leaf, issuer=A2, **act_over):
    kw = dict(amount_cents=2500, jurisdiction="US-MA")
    kw.update(act_over)
    return {"issuer_did": issuer.did, "issued_at": PURCHASE,
            "authority_chain": [leaf["grant_id"]], "action": act(**kw)}


# --- depth is bound by the ROOT grant, not the leaf ----------------------
# Root allows one hop. Each child attenuates max_depth correctly (1 <= 1), so
# the only thing wrong with the grandchild is that it is one hop too deep.
ROOT_D = base_grant(max_depth=1)
CHILD_D = sub(A, A2, ROOT_D, max_depth=1)
GRANDCHILD_D = sub(A2, A4, CHILD_D, max_depth=1, stateless={
    "amount_currency": "USD", "amount_cents_per_action_max": 2000,
    "counterparty_allowlist": ["domain:amctheatres.com"], "jurisdictions": ["US-MA"]})
add("subdelegation_depth_exceeded_root_bound", kind="chain",
    receipt=chain_receipt(GRANDCHILD_D, issuer=A4, amount_cents=1500),
    grants=[ROOT_D, CHILD_D, GRANDCHILD_D], expect=["VIOLATED", "depth_exceeded"])
# The same three grants, one hop shorter, are fine: depth 1 <= root max_depth 1.
add("subdelegation_depth_within_root_bound", kind="chain", receipt=chain_receipt(CHILD_D),
    grants=[ROOT_D, CHILD_D], expect=["SATISFIED", "ok"])
# Audit case: a leaf that declares max_depth=99 under a root of 4 cannot lift
# the bound — max_depth is an attenuated dimension.
CHILD_DEEP = sub(A, A2, PARENT, max_depth=99)
add("subdelegation_leaf_max_depth_cannot_widen", kind="chain", receipt=chain_receipt(CHILD_DEEP),
    grants=[PARENT, CHILD_DEEP], expect=["VIOLATED", "attenuation_breach"])

# --- ancestor revocation ---------------------------------------------------
PARENT_R = base_grant(revocation={"revocable_by": ["grantor"],
                                  "revocation_lookup_uri": "https://issuer.example/dat/revocations",
                                  "max_revocation_age_seconds": 86400})
CHILD_R = sub(A, A2, PARENT_R)  # the child itself declares no revocation source
add("subdelegation_ancestor_revoked", kind="chain", receipt=chain_receipt(CHILD_R),
    grants=[PARENT_R, CHILD_R],
    revocation={"entries": [{"grant_id": PARENT_R["grant_id"], "revoked_at": "2026-04-09T00:00:00Z"}],
                "fetched_at": fresh, "max_age": 86400},
    expect=["VIOLATED", "ancestor_revoked"])
add("subdelegation_ancestor_revocation_no_checker_indeterminate", kind="chain",
    receipt=chain_receipt(CHILD_R), grants=[PARENT_R, CHILD_R],
    expect=["INDETERMINATE", "revocation_unknown"])
add("subdelegation_ancestor_live", kind="chain", receipt=chain_receipt(CHILD_R),
    grants=[PARENT_R, CHILD_R],
    revocation={"entries": [], "fetched_at": fresh, "max_age": 86400},
    expect=["SATISFIED", "ok"])
# require_revocation_source reaches ancestors too: PARENT declares none.
add("subdelegation_ancestor_no_revocation_source_refused", kind="chain",
    receipt=chain_receipt(CHILD_OK), grants=[PARENT, CHILD_OK], require_revocation_source=True,
    expect=["VIOLATED", "no_revocation_source"])

# --- ancestor validity window at the action's time -----------------------
PARENT_LATE = base_grant(not_before="2026-05-01T00:00:00Z")
CHILD_LATE = sub(A, A2, PARENT_LATE, not_before="2026-05-01T00:00:00Z")
add("subdelegation_ancestor_not_yet_valid", kind="chain", receipt=chain_receipt(CHILD_LATE),
    grants=[PARENT_LATE, CHILD_LATE], expect=["VIOLATED", "ancestor_not_yet_valid"])
PARENT_SHORT = base_grant(not_after="2026-04-05T00:00:00Z")
CHILD_SHORT = sub(A, A2, PARENT_SHORT, not_after="2026-04-05T00:00:00Z")
add("subdelegation_ancestor_expired", kind="chain", receipt=chain_receipt(CHILD_SHORT),
    grants=[PARENT_SHORT, CHILD_SHORT], expect=["VIOLATED", "ancestor_expired"])

# --- attenuation dimensions the 0.2 check missed (audit #19, #21, #22) ----
CHILD_EARLY = sub(A, A2, PARENT, not_before="2026-03-01T00:00:00Z")  # starts before parent
add("subdelegation_not_before_precedes_parent", kind="chain", receipt=chain_receipt(CHILD_EARLY),
    grants=[PARENT, CHILD_EARLY], expect=["VIOLATED", "attenuation_breach"])
PARENT_P = base_grant(predicate="action.amount.cents < 4000")
CHILD_NOPRED = sub(A, A2, PARENT_P)  # drops the parent's predicate
add("subdelegation_predicate_dropped", kind="chain", receipt=chain_receipt(CHILD_NOPRED),
    grants=[PARENT_P, CHILD_NOPRED], expect=["VIOLATED", "attenuation_breach"])
CHILD_PRED = sub(A, A2, PARENT_P, predicate="action.amount.cents < 4000")  # carried verbatim
add("subdelegation_predicate_carried_indeterminate_without_evaluator", kind="chain",
    receipt=chain_receipt(CHILD_PRED), grants=[PARENT_P, CHILD_PRED],
    expect=["INDETERMINATE", "predicate_unsupported"])
CHILD_EUR = sub(A, A2, PARENT, stateless={
    "amount_currency": "EUR", "amount_cents_per_action_max": 3000,
    "counterparty_allowlist": ["domain:amctheatres.com"], "jurisdictions": ["US-MA"]})
add("subdelegation_currency_changed", kind="chain", receipt=chain_receipt(CHILD_EUR),
    grants=[PARENT, CHILD_EUR], expect=["VIOLATED", "attenuation_breach"])

# --- the root grantor is what trusted_grantors binds, not the leaf's -----
add("subdelegation_untrusted_root_grantor", kind="chain", receipt=chain_receipt(CHILD_OK),
    grants=[PARENT, CHILD_OK], trusted_grantors=[A3.did], expect=["VIOLATED", "untrusted_grantor"])
add("subdelegation_trusted_root_grantor", kind="chain", receipt=chain_receipt(CHILD_OK),
    grants=[PARENT, CHILD_OK], trusted_grantors=[P.did], expect=["SATISFIED", "ok"])

# --- a parent_grant_id cycle has no root: it must terminate, as a verdict -
# Two agents cross-sign each other's grants with explicit ids so each can name
# the other as parent. Continuity and attenuation both hold at every link.
X_ID, Y_ID = "dat:cycle:x", "dat:cycle:y"
CYC_X = sub(A, A2, {"grant_id": Y_ID}, grant_id=X_ID)
CYC_Y = sub(A2, A, {"grant_id": X_ID}, grant_id=Y_ID)
add("subdelegation_chain_cycle", kind="chain", receipt=chain_receipt(CYC_X),
    grants=[CYC_X, CYC_Y], expect=["VIOLATED", "chain_cycle"])

# --- a grant is only used under its own grant_id (0.4.0) -------------------
# The grants map is keyed by the id each grant is presented under. A vector may
# set ``presented_as`` ({grant's own grant_id: key it is presented under}) to
# present one under another key; ``since`` names the first release that checks
# what the vector tests. Here the child names a parent id that no grant carries,
# and the revoked PARENT_R is supplied under that id.
ALIAS_ID = "dat:example:not-the-parents-id"
CHILD_ALIAS = sub(A, A2, {"grant_id": ALIAS_ID})
add("subdelegation_parent_presented_under_another_id", kind="chain", receipt=chain_receipt(CHILD_ALIAS),
    grants=[PARENT_R, CHILD_ALIAS], presented_as={PARENT_R["grant_id"]: ALIAS_ID},
    revocation={"entries": [{"grant_id": PARENT_R["grant_id"], "revoked_at": "2026-04-09T00:00:00Z"}],
                "fetched_at": fresh, "max_age": 86400},
    since="0.4.0", expect=["VIOLATED", "grant_id_mismatch"])


# --- attenuation: every dimension the parent restricts stays restricted (0.4.2) --
# The empty set is a subset of everything, but an absent or empty list means "no
# restriction" (SPEC §4.1): a child under a parent that sets one MUST set a
# non-empty subset. Before 0.4.2 the child templates above dropped the parent's
# jurisdictions and were accepted.
CHILD_NO_JUR = sub(A, A2, PARENT, stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000,
                                              "counterparty_allowlist": ["domain:amctheatres.com"]})
add("subdelegation_jurisdictions_dropped", kind="chain", receipt=chain_receipt(CHILD_NO_JUR, jurisdiction="US-TX"),
    grants=[PARENT, CHILD_NO_JUR], since="0.4.2", expect=["VIOLATED", "attenuation_breach"])
CHILD_NO_CP = sub(A, A2, PARENT, stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000,
                                             "jurisdictions": ["US-MA"]})
add("subdelegation_counterparty_allowlist_dropped", kind="chain",
    receipt=chain_receipt(CHILD_NO_CP, counterparty_label="domain:scalpers.example"),
    grants=[PARENT, CHILD_NO_CP], since="0.4.2", expect=["VIOLATED", "attenuation_breach"])
# A per-period cap is a bound over a window: the same number over a shorter
# window, or over a calendar window under a rolling one, admits more.
PARENT_MONTH = base_grant(stateful={"amount_cents_per_period_max": 5000, "period": "month",
                                    "period_anchor": "rolling"})
CHILD_DAY = sub(A, A2, PARENT_MONTH, stateful={"amount_cents_per_period_max": 5000, "period": "day",
                                               "period_anchor": "rolling"})
add("subdelegation_period_shortened", kind="chain", receipt=chain_receipt(CHILD_DAY),
    grants=[PARENT_MONTH, CHILD_DAY], since="0.4.2", expect=["VIOLATED", "attenuation_breach"])
CHILD_CAL = sub(A, A2, PARENT_MONTH, stateful={"amount_cents_per_period_max": 5000, "period": "month",
                                               "period_anchor": "calendar"})
add("subdelegation_period_anchor_changed", kind="chain", receipt=chain_receipt(CHILD_CAL),
    grants=[PARENT_MONTH, CHILD_CAL], since="0.4.2", expect=["VIOLATED", "attenuation_breach"])
# All amount math is in the grant's one currency (SPEC §4.3). A per-period cap in
# USD with no per-action cap used to sum only USD and admit any amount in EUR.
G_PERIOD_ONLY = base_grant(stateless={"amount_currency": "USD", "counterparty_allowlist": ["domain:amctheatres.com"],
                                      "jurisdictions": ["US-MA", "US-NY"]},
                           stateful={"amount_cents_per_period_max": 5000, "period": "month"})
eur_prior = [{"issued_at": "2026-04-02T10:00:00Z", "authority_chain": [G_PERIOD_ONLY["grant_id"]],
              "action": {"amount": {"cents": 5000, "currency": "EUR"}}}]
add("period_cap_amount_in_other_currency", kind="grant", grant=G_PERIOD_ONLY,
    action=act(amount_cents=5000, currency="EUR", jurisdiction="US-MA"),
    issued_at=PURCHASE, agent_did=A.did, ledger=eur_prior, since="0.4.2",
    expect=["VIOLATED", "amount_currency_mismatch"])


# --- 0.5.0: one signature text, nothing unsigned, nothing from an initial bind ---
# The same 64 signature bytes in another base64 spelling: the last character
# before the padding carries four unused bits, set here. The digest of a grant
# covers the signature text, so a second accepted spelling would be a second
# digest for one grant.
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_sig = G["signature"]
assert _sig.endswith("==") and _B64.index(_sig[-3]) & 0b1111 == 0
G_RESPELLED = {**G, "signature": _sig[:-3] + _B64[_B64.index(_sig[-3]) | 0b0001] + "=="}
assert base64.b64decode(G_RESPELLED["signature"]) == base64.b64decode(_sig)
add("signature_in_another_base64_spelling", kind="grant", grant=G_RESPELLED, action=act(),
    issued_at=PURCHASE, agent_did=A.did, since="0.5.0", expect=["VIOLATED", "bad_signature"])

PARENT_RESPELLED = {**PARENT, "signature": PARENT["signature"][:-3]
                    + _B64[_B64.index(PARENT["signature"][-3]) | 0b1000] + "=="}
assert base64.b64decode(PARENT_RESPELLED["signature"]) == base64.b64decode(PARENT["signature"])
add("subdelegation_parent_signature_in_another_base64_spelling", kind="chain",
    receipt=chain_receipt(CHILD_OK), grants=[PARENT_RESPELLED, CHILD_OK], since="0.5.0",
    expect=["VIOLATED", "bad_signature"])

# evidence.witness_signatures is outside the signed bytes and the digest (the
# canonical form is shared with receipts, which are co-signed after signing).
# A grant has no such member.
G_CARRIER = {**G, "evidence": {"witness_signatures": [{"anything": "nothing signs this"}]}}
add("unsigned_witness_signatures_member", kind="grant", grant=G_CARRIER, action=act(),
    issued_at=PURCHASE, agent_did=A.did, since="0.5.0", expect=["VIOLATED", "malformed"])

# An initial-bind grant signed with a real scope still authorizes nothing (§3.0),
# so nothing can be delegated from it.
BIND_SCOPED = sign_grant(P, {**{k: v for k, v in PARENT.items() if k not in ("signature", "grant_id")},
                            "initial_bind": True, "human_summary": "Initial bind, with a scope."})
CHILD_OF_BIND = sub(A, A2, BIND_SCOPED)
add("subdelegation_from_an_initial_bind", kind="chain", receipt=chain_receipt(CHILD_OF_BIND),
    grants=[BIND_SCOPED, CHILD_OF_BIND], since="0.5.0",
    expect=["VIOLATED", "initial_bind_authorizes_nothing"])

# Hour 24 is not an RFC 3339 hour. Whether a runtime's own date parser accepts
# it must not decide a verdict.
G_HOUR_24 = sign_grant(P, {**{k: v for k, v in G.items() if k not in ("signature", "grant_id")},
                          "not_after": "2026-06-30T24:00:00Z"})
add("timestamp_hour_24", kind="grant", grant=G_HOUR_24, action=act(), issued_at=PURCHASE,
    agent_did=A.did, since="0.5.0", expect=["VIOLATED", "malformed"])


# --- the receipt's jurisdiction.action_locus (ARP §8) (0.6.0) -------------------
# ARP carries where an action was performed on the receipt, not in the action, and
# a current ARP verifier rejects an action with a jurisdiction member. A grant's
# jurisdictions limit reads jurisdiction.action_locus; a jurisdiction member in the
# action is still read, and every jurisdiction stated must be in the set.
def locus_receipt(locus, **act_over):
    return {"issuer_did": A.did, "issued_at": PURCHASE, "authority_chain": [G["grant_id"]],
            "action": act(**act_over), "jurisdiction": {"action_locus": locus}}


add("jurisdiction_action_locus_allowed", kind="chain", receipt=locus_receipt("US-MA"),
    grants=[G], since="0.6.0", expect=["SATISFIED", "ok"])
add("jurisdiction_action_locus_not_allowed", kind="chain", receipt=locus_receipt("US-CA"),
    grants=[G], since="0.6.0", expect=["VIOLATED", "jurisdiction_not_allowed"])
add("jurisdiction_action_locus_disagrees_with_action", kind="chain",
    receipt=locus_receipt("US-CA", jurisdiction="US-MA"),
    grants=[G], since="0.6.0", expect=["VIOLATED", "jurisdiction_not_allowed"])


def main():
    for f in OUT.glob("*.json"):
        f.unlink()
    for i, v in enumerate(vectors):
        (OUT / f"{i:02d}-{v['name']}.json").write_text(json.dumps(v, indent=2, sort_keys=True))
    print(f"wrote {len(vectors)} vectors to {OUT}")


if __name__ == "__main__":
    main()
