# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Tests
- Receipts that carry a `jurisdiction` are issued with `issue_receipt(jurisdiction=...)`
  where the installed sm-arp takes it, through `tests/arp_support.py`. On sm-arp that
  does not (0.8.0 and earlier) the helper adds the member and signs again, as the tests
  did before; a test checks the two give the same bytes.

### Fixed
- **A grant's `jurisdictions` limit reads the receipt's `jurisdiction.action_locus`** (SPEC
  §4.1). ARP records where an action was performed on the receipt (ARP §8), not inside
  `action`, and sm-arp 0.8.0 rejects an `action` with a member its schema does not define.
  The verifier read only `action.jurisdiction`, so no receipt that current sm-arp accepts could
  satisfy a grant that sets `jurisdictions`. `verify_authority_chain` and `make_dat_verifier`
  now read `jurisdiction.action_locus` from the receipt. A `jurisdiction` member inside
  `action` is still read, for actions written before; when both are stated, each must be in
  the set.

### Added
- `verify_grant(..., action_locus=None)`: the receipt's `jurisdiction.action_locus`, for a
  caller that verifies one grant against one receipt.
- `receipt_action_locus(receipt)`: reads it from a receipt; `None` when the receipt states none.
- Vectors `71`–`73` (`since: 0.6.0`): a jurisdiction read from the receipt, allowed, not
  allowed, and disagreeing with the action's own `jurisdiction` member.

## [0.5.0] — 2026-12-09

Two-party grants: the grantee's acceptance and withdrawal, and renewal by the grantor. Plus the
fixes of an independent review of the acceptance code. Nothing changes for a grant without
renewal terms that is verified without asking for acceptances, except the tightenings listed
under "Changed" and "Fixed".

### Added
- **Grantee acceptance (SPEC §6.3, optional).** A grant carries the grantor's signature only.
  When grantor and grantee have different owners, the grantee can sign an acceptance of the
  exact grant: `dat-acceptance/0.1`, a separate object naming the grant's id and the digest of
  the whole signed grant. API: `accept_grant`, `verify_acceptance`,
  `verify_authority_chain_accepted`, `grant_digest`, `AcceptanceRefused`, `ACCEPTANCE_VERSION`.
  `verify_authority_chain_accepted` runs `verify_authority_chain` unchanged and then requires,
  for every grant on a walked path (initial-bind grants need none), an acceptance that counts
  and was made no later than the action; otherwise `INDETERMINATE(acceptance_unknown)`.
  `verify_acceptance` answers for one object: `VIOLATED` with `acceptance_malformed`,
  `acceptance_grant_mismatch`, `acceptance_bad_signature`, `acceptance_not_yet` or
  `acceptance_instant_malformed`.
- **Grantee withdrawal (SPEC §6.3).** `dat-withdrawal/0.1`: the grantee's signed statement
  that from `withdrawn_at` on it does not act under one exact grant, with a `reason`
  (`declined`, `ended`, `key_compromise`, `superseded`, `terms_disputed`). API:
  `withdraw_from_grant`, `verify_withdrawal`, `WITHDRAWAL_VERSION`, `WITHDRAWAL_REASONS`, and
  `verify_authority_chain_accepted(..., withdrawals=)`. A withdrawal that counts, made no later
  than the action, is `VIOLATED(acceptance_withdrawn)`. Only the grantee can withdraw; it is
  final for that grant; actions before it stay authorized. New reasons for one object:
  `withdrawal_malformed`, `withdrawal_grant_mismatch`, `withdrawal_bad_signature`.
- **Renewal (SPEC §7.1, optional).** A grant may carry renewal terms in its signed
  `extensions` (`stellarminds.ai.renewal`: interval and grace, in seconds). It then stands for
  its first interval, and after that only as far as a `dat-renewal/0.1` object signed by its
  grantor reaches (at most one interval each), plus the grace period. API: `renewal_terms`,
  `build_grant(..., renewal=)`, `renew_grant`, `verify_renewal`, `grant_stands_until`,
  `RenewalRefused`, `RENEWAL_VERSION`, `RENEWAL_EXTENSION_KEY`, and `renewals=` on
  `verify_grant`, `verify_authority_chain`, `verify_authority_chain_trace` and
  `make_dat_verifier`. The check is in the verifier core (§5.1 step 4a, and §6.2 step 8a for
  every ancestor): a grant with terms that no held renewal keeps standing at the action's time
  is `INDETERMINATE(renewal_unknown)`; malformed terms are `VIOLATED(renewal_terms_malformed)`.
  New reasons for one renewal: `renewal_malformed`, `renewal_grant_mismatch`,
  `renewal_exceeds_interval`, `renewal_bad_signature`, `renewal_not_required`.
  **Verifiers before 0.5.0 ignore the terms** and treat such a grant as standing until
  `not_after`: upgrade verifiers before issuing grants that rely on renewal.
- Corpora: 59 vectors in `vectors/dat/0.1-acceptance/` (SPEC §12.2) and 52 in
  `vectors/dat/0.1-renewal/` (§12.3), reproducible by `vectors/_generate_acceptance.py` and
  `vectors/_generate_renewal.py`; five new vectors in `vectors/dat/0.1/`, marked
  `since: "0.5.0"`. The existing 66 are byte-identical. Examples:
  `examples/grantee_acceptance.py`, `examples/renewal.py`.

### Changed

- **Held objects are passed as a list, a mapping, or one object.** `renewals=`,
  `acceptances` and `withdrawals=` are read once into a tuple by one rule. A single
  object passed on its own is that object (read as a mapping of objects it would have
  been dropped). Text and a one-shot iterator such as a generator raise `TypeError`:
  an iterator reused for a second verification is empty there, and a withdrawal that
  goes unseen is a grant that wrongly stands.
- **Objects that do not count are passed over** by `verify_authority_chain_accepted` (and by
  the renewal check). A forged, altered or misfiled acceptance, withdrawal or renewal cannot
  stand in for a genuine one, cannot end a grant, and cannot hide a genuine object that is also
  held. `acceptances` may be a list, or a map whose values are acceptances or lists of them;
  the key an object is filed under carries no meaning. Any acceptance made before the action is
  enough, so a grantee that accepts again later does not invalidate earlier actions.
- **`VIOLATED` outranks `INDETERMINATE` across the grants of a chain** in
  `verify_authority_chain_accepted`, as in §5.3: a withdrawal on one grant is reported even when
  another grant has no acceptance.
- **A revocation checker that raises is `INDETERMINATE(revocation_unknown)`.** `verify_grant`
  used to let the exception out, and the chain walk turned it into
  `VIOLATED(malformed_grant)`, blaming the grant for the verifier's own outage.
- **Nothing is delegated from an initial-bind grant.** One signed with a real scope was
  neutral as a cited grant and refused alone, but lent its scope to a child. A child of an
  initial-bind grant is now `VIOLATED(initial_bind_authorizes_nothing)` (SPEC §6.2 step 5a).
- `accept_grant` and `withdraw_from_grant` refuse a grant to oneself (`self_grant`), and an
  empty `accepted_at` / `withdrawn_at` is an error instead of meaning "now".
- A `pq_pin_new` pin is written only when the whole call succeeds: not by
  `verify_authority_chain_accepted` returning anything but `SATISFIED`, and not by
  `accept_grant`, `withdraw_from_grant` or `renew_grant` refusing. The accepted-chain check no
  longer verifies each grant's signatures a second time.

### Fixed
- **A grant signature had 16 accepted spellings, and so 16 digests.** The check required the
  base64 alphabet and padding but not that the unused bits of the last character be zero. The
  digest of a grant covers the signature text, so anyone could re-spell a signed grant in
  transit, with no key, and make a genuine acceptance or an ARP receipt's commitment miss it,
  or present it as "two grants under one id". The signature must now be the one canonical
  spelling, on the grant and on every ancestor; any other is `VIOLATED(bad_signature)`. One
  check (`sm_dat.grant.signature_verifies`) now serves grants, acceptances, withdrawals and
  renewals.
- **A grant could carry content outside its signature.** The canonical form shared with ARP
  receipts leaves `evidence.witness_signatures` out of the signed bytes and the digest. A grant
  with that member is now `VIOLATED(malformed)`.
- **Timestamps no longer depend on the interpreter's date parser.** Hour `24`, minute or
  second `60` and offsets past `23:59` are refused by the RFC 3339 pattern itself.
- CI's reproducibility check now also fails when a generator writes a vector file that was
  never committed.

## [0.4.2] — 2026-12-07

### Fixed
- **Attenuation: a child could drop a list its parent sets.** `check_attenuation` read an
  absent or empty `counterparty_allowlist` / `jurisdictions` on the child as the empty set,
  a subset of anything, while the verifier reads it as "no restriction". A child under a
  parent limited to `["US-CA"]` that set no jurisdictions authorized actions anywhere. Under
  a parent that sets one, the child must now set a non-empty subset (SPEC §6.1).
- **Attenuation: per-period caps must use the parent's window.** A child cap of 100 per day
  under a parent cap of 100 per month passed (`≤` on the number only), as did a calendar
  window under a rolling one. The child's `period` and `period_anchor` must now equal the
  parent's.
- **One currency per grant.** With `amount_currency` set and no per-action cap, an action
  in another currency was not checked, and the per-period sum counted only the grant
  currency: any amount in another currency passed the cap. Such an action is now
  `VIOLATED(amount_currency_mismatch)` (SPEC §4.1, §4.3).
- **Same-instant order without a `receipt_id`.** `verify_grant` without the action's
  `receipt_id` sorted it before every prior receipt at the same `issued_at` and left them
  out of the window sum. If counting them changes the sum, the verdict is now
  `INDETERMINATE(accounting_required)` (SPEC §5.4 O3).
- **RFC 3339 syntax.** `parse_rfc3339` (and `build_grant`) accepted ISO 8601 forms that are
  not RFC 3339 (`20260410T190000Z`, a space for `T`, no seconds, week dates, `+05`, comma
  fractions). They are now malformed.
- **Verifier data no longer depends on the local time zone.** `StaticRevocationList` and
  `LedgerContext` read a timestamp without an offset in the verifier's local zone, so a
  revocation verdict could change with `TZ`. Such a value (or any non-RFC 3339 one) now
  raises `ValueError`; a revocation list parses all its timestamps when it is built.
- **Grantor keys that identify nobody.** A grant "signed" with the constant signature
  `R = identity, S = 0` under a small-order grantor `did:key` verified for any content. Such
  keys, and non-canonical ones (y ≥ p), are refused (`sm_dat.grant.ed25519_key_problem`);
  the signature must be canonical base64.
- **Amounts are non-negative integers in the minor unit** (present before 0.4.2). The window
  sum skipped a prior receipt whose `amount_cents` was a float (`99.0`, which JCS writes the
  same as `99`), and accepted a negative one, which offset later spend: under a 100-per-day
  cap an agent could spend without limit. Wherever a cap reads an amount it must now be a
  non-negative `int` (not `bool`). An action with any other amount is `VIOLATED(malformed)`;
  a prior receipt or ledger entry with one, or with an amount but no currency, is never
  skipped: `LedgerContext.period_sum` raises `LedgerAmountError` (a `ValueError`) and
  `verify_grant` answers `INDETERMINATE(accounting_required)` (SPEC §4.3).
- **`parse_rfc3339` never raises.** A local time that is past year 9999 in UTC
  (`9999-12-31T23:59:59-01:00`) raised `OverflowError` from `verify_grant`,
  `StaticRevocationList` and `LedgerContext`. It is now not a timestamp: `malformed` in a
  grant or an action, `ValueError` in verifier data.

### Vectors
- **Corrected.** The sub-delegation child templates in `vectors/_generate.py` dropped the
  parent's `jurisdictions`, which is the widening fixed above, so vectors 25-28 and 43-60
  were wrong as stated ("valid narrowing"). Their children now carry `jurisdictions:
  ["US-MA"]`; every expected verdict is unchanged. Vector 44's grandchild likewise, and
  vector 56's child, so that the currency is the only dimension it changes.
- **Added** (`since: 0.4.2`): 61 jurisdictions dropped, 62 counterparty allowlist dropped,
  63 period shortened, 64 period anchor changed, 65 period cap with an amount in another
  currency.

### Tests
- Property-based test of the attenuation invariant over every scope dimension, for
  two- and three-level chains: whenever a receipt is SATISFIED through a child, its parent
  and root, presented directly for the same action and ledger history, are SATISFIED.
  A property-based test runner joins the `dev` extra. Boundary tests for windows, caps, depth, the total
  order, revocation edges and the time-zone independence above.
- Amount tests, including a property test that no sequence of integer, negative, float,
  `bool` or absent amounts moves more than a per-period cap.

## [0.4.1] — 2026-12-07

### Changed
- **Trust on first use needs an issuer-aware resolver** (a tightening of an opt-in
  path, SPEC §8.1.4). `pq_trust_inline_pub=True` together with a `pq_key_resolver`
  now raises `ValueError` unless the resolver carries `__sm_pq_issuer_aware__ = True`
  (`PQ_ISSUER_AWARE_MARKER`). A resolver that returned `None` for an enrolled
  grantor's unknown `kid` let a grant's own `pub` stand in for the enrolled key:
  accepted, counted under `pq-required`, and pinned with `pq_pin_new`. The opt-in
  with no resolver is unchanged, and so is every verdict on the default path.
- `Verdict.pq_verified` is `None`, not `True`, for a signature that verified only
  under the grant's own `pub` (`pq_key_source == "inline"`). `pq_status` still says
  `verified`; `pq_verified` now answers "did a key the verifier vouches for sign".

### Added
- `pq_issuer_key_resolver(trusted)`: a resolver over `{grantor_did: [multibase
  ML-DSA public key, ...]}`, marked issuer-aware. For a listed grantor and an
  unknown `kid` it answers with one of that grantor's keys, so the entry fails
  (`kid-mismatch`); it never answers for one grantor with another's key.
- `is_issuer_aware(resolver)`, exported from `sm_dat`: whether a resolver carries the
  marker.

### Fixed
- **A `PQContext` built directly is checked.** Before, constructing it by hand skipped
  every check `PQContext.of` makes, so `sm_dat.pq.check` with an unmarked resolver and
  `trust_inline_pub=True` accepted an attacker's in-grant key. Construction now raises
  for an unknown policy, a non-bool switch, the switch under `classical`, a resolver
  that is not callable, a store or stage without `get` and `pin`, and trust on first
  use with an unmarked resolver; `check` repeats the last check. For that check any
  truthy switch counts as trust, and it runs before the bool check, so a truthy
  non-bool `pq_trust_inline_pub` with an unmarked resolver now raises `ValueError` (it
  raised `TypeError`).
- README and SPEC: `functools.partial`, lambdas and bound methods drop the marker (the
  call then raises); `functools.wraps` and `lru_cache` copy it, so such a wrapper must
  keep the contract. They also state what the helper does for an unknown `kid` of an
  enrolled grantor (`kid-mismatch`, rejected under `auto` too).

Stored vectors are byte-identical, and no vector configuration changed (none
combines a resolver with `pq_trust_inline_pub`).

## [0.4.0] — 2026-12-06

Optional post-quantum signatures on grants (SPEC §8.1). Nothing changes for a
caller that does not use them: the default output of `sign_grant` is
byte-identical, the existing `dat/0.1` vectors are byte-identical (one is
added, see Fixed), and a grant without the new container verifies as before
under the default policy.

### Added
- **Hybrid grants.** `sign_grant(..., pq_signer=, include_pq_pub=True)` adds one
  or more ML-DSA (FIPS 204) signatures in `extensions["stellarminds.ai.hybrid_signatures"]`,
  signed nested: ML-DSA over the envelope, then Ed25519 over the result, so
  removing or altering the post-quantum signature breaks the Ed25519 one. The
  format version stays `dat/0.1`; `extensions` is a new optional member that
  verifiers MUST ignore when they do not know a key. `pq_signing_input(grant)`.
- **Policies on every verify entry point** (`verify_grant`,
  `verify_authority_chain(_trace)`, `make_dat_verifier`, new
  `check_grant_signatures`): `pq_policy` (`classical`, `auto` default,
  `pq-required`), `pq_key_resolver(grantor_did, alg, kid)` (a key is trusted for
  one grantor only), `pq_binding_store`, `pq_trust_inline_pub`, `pq_pin_new`
  (not on `make_dat_verifier`). A
  post-quantum rejection is `VIOLATED(pq_signature)`. The chain walk applies the
  same options to every ancestor, each against its own grantor.
- **Separate reporting.** `Verdict` gains `classical_ok`, `pq_present`,
  `pq_status`, `pq_reason`, `pq_detail`, `pq_key_source`, `pq_pin_required`,
  `pq_grants` and `pq_verified`; "not checked" is never reported as verified.
  These fields do not take part in `Verdict` equality.
- **Pins are written last, and only for a trusted key.** With `pq_pin_new`, a
  key is pinned only when the whole verification is `SATISFIED`, and only if the
  verifier's resolver returned it; a key that only the grant's own `pub` carries
  is pinned only with `pq_trust_inline_pub=True` (trust on first use), under
  every policy. The pins of one verification are written all or none, and
  commits are serialised. `make_dat_verifier` never pins (the caller pins with
  `check_grant_signatures` once its own checks have passed). A binding-store
  failure raises `PQStoreUnavailable` instead of becoming a verdict.
- **With a resolver, an inline-only key is untrusted under `auto` too.** It is
  reported `not-checked` / `key-untrusted` and the grant rests on its Ed25519
  signature, as a grant without a container would; `pq_verified` is never
  `True` for it.
- The optional `pq` extra (`sm-signing[pq]>=0.3.1`). Without it the library
  imports and behaves as before; a container is "not checked" under `auto` and
  rejected under `pq-required`; a pin still rejects.
- 13 post-quantum vectors in `vectors/dat/0.1-pq-signatures/` (SPEC §12.1), each
  with the verdict of a verifier without the profile and, per policy and
  configuration, of one with it. CI replays both corpora against sm-dat 0.3.0
  from PyPI (skipping vectors marked `since` a later release) and runs the
  suite with and without the extra.
- `examples/pq_hybrid_grant.py`.

### Fixed
- **Verdicts, not exceptions, for hostile values in fields that existed before.**
  A wrong-typed value in the scope (a non-numeric cap, an unreadable allowlist, a
  non-object `stateless`, an unknown `period`), a non-object action or receipt,
  or a deeply nested value echoed into `detail` raised from `verify_grant`,
  `check_attenuation` or the chain walk. Each is now `VIOLATED(malformed)`. The
  guards only replace former exceptions: nothing 0.3.0 decided is decided
  differently.
- `grantor_did` and `signature` are length-checked before they are decoded.
- The chain walk checks that each grant it uses carries, as its own
  `grant_id`, the id it was looked up under (an `authority_chain` entry or a
  child's `parent_grant_id`); otherwise the chain is
  `VIOLATED(grant_id_mismatch)` (SPEC §6.2). New vector
  `60-subdelegation_parent_presented_under_another_id`.
- The `make_dat_verifier` callback returns a failure (`violated:malformed`)
  instead of raising for a DAT or receipt that is not an object, a receipt
  without `action`, or a non-string `grant_id`.

### Docs
- SPEC §8 said the Ed25519 `signature` was multibase-encoded; it is, and always
  was, standard base64. Corrected.

## [0.3.0] — 2026-11-11

Audit 2026-11. Requires sm-arp ≥ 0.4.0.

### Breaking
- **`verify_grant(..., agent_did=...)` is a required keyword.** Omitting it is a
  `TypeError`; passing `None` is `INDETERMINATE(grantee_unbound)`. Previously
  `agent_did=None` silently skipped the grantee check.
- A structurally malformed grant reached by the chain walk (e.g. a non-object
  `delegation`) now reports the spec'd `VIOLATED(malformed)` with the defect
  named in `detail`, not the `malformed_grant` catch-all (which remains for
  defects the structural check cannot name).
- Timestamps MUST carry a UTC offset (RFC 3339). A naive `not_before`/
  `not_after`/`issued_at` is `VIOLATED(malformed)`; `build_grant` rejects it at
  construction. Previously it was read in the verifier's local zone.

### Fixed
- **Chain walk: ancestor revocation and validity window** (SPEC §6.2). The walk
  checked ancestor signatures, continuity and attenuation but never whether an
  ancestor was revoked or inside its own window at the action's time, so a
  revoked parent still authorized a child-cited action and an action before the
  parent's `not_before` was `SATISFIED`. New reasons: `ancestor_revoked`,
  `ancestor_not_yet_valid`, `ancestor_expired`; an ancestor declaring a
  revocation source with no checker supplied is `INDETERMINATE(revocation_unknown)`.
  Ancestors are also structure- and self-grant-checked.
- **Depth bound is read from the root, not the leaf.** `max_depth` was taken
  from the leaf grant — the one the delegating agent signs. It is now the
  root's, and `max_depth` is an attenuated dimension (child ≤ parent), so a leaf
  declaring `max_depth: 99` under a root of 4 is `attenuation_breach`. A
  `parent_grant_id` cycle (which has no root) terminates as
  `VIOLATED(chain_cycle)`.
- **Attenuation covers every dimension** (SPEC §6.1): added `not_before`
  (child may not start earlier), `amount_currency` (must equal), `predicate`
  (must be carried verbatim), `max_depth` (≤).
- **Verdicts, not exceptions.** A malformed action `issued_at` or grant
  timestamp returned a `ValueError` from `verify_grant`/`check_attenuation`;
  it is now `VIOLATED(malformed, <field>)`.

### Added
- `require_revocation_source: bool = False` on `verify_grant`,
  `verify_authority_chain(_trace)` and `make_dat_verifier`: when set, a grant or
  ancestor with `revocation: null` is `VIOLATED(no_revocation_source)`. The
  default keeps the documented "revocation only when declared" rule.
- `trusted_grantors: set[str] | None = None` on the same entry points: the
  **root** grantor must be in the set, else `VIOLATED(untrusted_grantor)`.
  `verify_grant` on a child grant cannot see the root and answers
  `INDETERMINATE(root_grantor_unresolved)`; the chain walk resolves it. The ARP
  bridge's existing grantor-to-`principal_did` binding is now documented.
- `parse_rfc3339` exported; `GrantNode`/`ChainTrace` carry the new ancestor
  verdicts.
- 26 conformance vectors (34 → 60) covering every new reason, the four
  attenuation gaps, root-bound depth with a within-bound control, and the
  cycle. The trace-equivalence test no longer skips the grant-kind vectors: each
  is lifted into a one-entry chain so the whole corpus exercises both entry
  points.

### CI
- sm-arp 0.4.0 is merged but not yet on PyPI (latest 0.3.4); `ci.yml` installs
  it from the merged SHA first. Drop that step once 0.4.0 is published.

## [0.2.1]

The ARP verifier bridge rejects a DAT issued by a different principal. Requires sm-arp 0.3.4 or later.

## [0.2.0] — 2026-07-18

### Added
- **`verify_authority_chain_trace`** (SPEC §5.3a) — returns the same
  aggregate `Verdict` as `verify_authority_chain`, plus a per-grant `chains`
  structure (leaf-to-root, one list per `authority_chain` entry) for callers
  that need to inspect *why* a chain is or isn't authorized, not just
  whether it is. `verify_authority_chain` is now a thin wrapper around it;
  behavior is unchanged for every well-formed input (verified by replaying
  the full conformance corpus through both entry points). Walking every
  entry (rather than stopping at the first violation) means a malformed
  grant can now be reached that the old short-circuit would have skipped —
  such an entry reports `VIOLATED(malformed_grant)` rather than raising
  (found in final review; the aggregate still matches what the pre-refactor
  function would have returned, since a genuine earlier violation still
  wins).

## [0.1.1] — 2026-07-18

### Fixed
- **Ancestor grants in a sub-delegation chain were not signature-verified.**
  `verify_authority_chain`'s walk along `delegation.parent_grant_id` called
  only `check_attenuation` (scope narrowing) on each ancestor — never
  `verify_grant_signature`. A forged or unsigned ancestor, submitted under
  the correct `grant_id` in the caller-supplied `grants` map, passed the
  chain walk as long as its scope happened to narrow correctly. Every
  ancestor is now independently signature-verified
  (`VIOLATED(bad_signature)` on failure), and chain continuity is checked
  at every link — `child.grantor_did` MUST equal `parent.grantee_did`
  (`VIOLATED(chain_discontinuity)` otherwise), closing a splice vector
  where an unrelated delegation relationship's grant could be walked as if
  it were part of this chain. SPEC §6 updated to state both as normative
  requirements; previously undocumented. Two new conformance vectors
  (`subdelegation_forged_ancestor_signature`,
  `subdelegation_chain_discontinuity`).

## [0.1.0] — 2026-06-25

Initial release of sm-dat (private phase; publish pending), promoted from `sm-arp`'s `dat-companion.md` sketch.

### Added
- **ARP bridge adapter** (`make_dat_verifier`, SPEC §9.1) — builds the
  `dat_verifier` callback for `sm_arp.verify_authority_chain(..., dats=, dat_verifier=)`
  (requires sm-arp ≥ 0.3.0). Maps the three-valued `Verdict` onto sm-arp's binary
  `VerifyResult` fail-closed (VIOLATED *and* INDETERMINATE → not-ok, reason preserved).
  Completes the bridge end-to-end across both packages. (Closes #1.) Depends on `sm-arp>=0.3.0`.
- **`dat:initial-bind`** (`build_initial_bind`, SPEC §3.0) — the implicit, fail-closed
  principal↔agent bind recorded at registration. Empty scope; authorizes nothing requiring
  a DAT. An action against it alone is `VIOLATED(initial_bind_authorizes_nothing)`, distinct
  from "no grant at all". In an `authority_chain` it is **neutral** — neither authorizes nor
  blocks; the real grants decide and it never short-circuits the chain to authorized. (Closes #3.)
- **Predicate evaluator seam** (SPEC §4.4, `docs/predicate-annex.md`) —
  `verify_grant(..., predicate_evaluator=…)` injects a `(predicate, grant, action) -> bool`
  evaluator. None injected ⇒ `INDETERMINATE(predicate_unsupported)`; false ⇒
  `VIOLATED(predicate_failed)`; raises ⇒ `INDETERMINATE(predicate_error)`. The library bundles
  no expression engine, keeping the core deterministic. (Advances #2; full predicate annex is 0.2.)
- **Delegated Authority Token envelope.** A portable, grantor-signed grant — grantee,
  validity window, and a scope of action categories with constraints. Construct with
  `build_grant`; sign with `sign_grant` (Ed25519 over JCS, reusing `sm_arp`, signed by the
  **grantor** not the agent).
- **Three-valued verification.** `verify_grant(grant, action, …)` returns
  `SATISFIED` / `VIOLATED` / `INDETERMINATE` and never collapses INDETERMINATE into a pass
  or a fail. The verdict is a pure function of `(grant, action, ledger context)`.
- **Stateless / stateful scope split.** Stateless constraints (per-action amount cap,
  counterparty allowlist, jurisdiction) decide from the grant and one action; stateful
  constraints (per-period budgets) require a ledger.
- **`accounting_required` fail-closed.** A per-period cap presented without a ledger
  returns `INDETERMINATE(accounting_required)` — it refuses to guess. Window membership
  uses the total order `(issued_at, receipt_id)` so the sum is deterministic under
  tied timestamps.
- **Receipt-anchored verification.** `verify_authority_chain(receipt, grants)` decides
  authorization against a completed ARP receipt — after the fact, by any third party,
  with no policy-enforcement point in the loop. Multi-grant aggregation: AUTHORIZED iff
  every cited non-bind grant is SATISFIED (a lone INDETERMINATE blocks).
- **Sub-delegation with attenuation.** A child grant's scope must be a subset of its
  parent's (`check_attenuation`); any widening is `VIOLATED(attenuation_breach)`, bounded
  by `max_depth`.
- **Self-grant rejection.** `grantor_did == grantee_did` is `VIOLATED(self_grant)`,
  checked before signature. The deeper grantor-control case is a stated verifier
  obligation (SPEC §3.2, §5.4).
- **Minimal revocation.** A grantor-hosted signed list with a freshness bound
  (`StaticRevocationList`); stale or absent ⇒ `INDETERMINATE(revocation_unknown)`.
- **Conformance corpus.** 33 deterministic vectors under `vectors/dat/0.1/`, regenerable
  from `vectors/_generate.py` and replayed by `tests/`. CI runs them on 3.11 / 3.12 and
  asserts the corpus is reproducible.

### Reserved / deferred to 0.2
- `authorization_ceremony` (WebAuthn/passkey grantor binding), expression-language scope predicates,
  and distributed/transparency-log revocation. (`dat:initial-bind` and the ARP-side
  `dat_grant_id` bridge ship in 0.1 — see Added above and SPEC §13.)
