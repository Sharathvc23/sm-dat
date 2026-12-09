# sm-dat — Delegated Authority Token

**The portable, cryptographically signed grant a human gives an agent — what it's allowed to do,
for how long, under what limits. Runtime-agnostic, vendor-neutral, MIT-licensed.**

ARP records *what an agent did*. DAT records *what an agent was allowed to do*. Together they
answer the two halves of every accountability question — **"did this happen?"** (ARP) and
**"was it authorized?"** (DAT). DAT is the missing first half: ARP receipts ship today and
already carry an `authority_chain` field waiting for the grants that fill it.

A DAT is signed by the **principal's** key, not the agent's — so it is a non-repudiable
statement by the human: *"I permitted this, within these bounds."*

```python
from sm_arp import Identity, build_action
from sm_dat import (LedgerContext, StaticRevocationList, build_grant, sign_grant,
                    verify_grant, check_attenuation)

principal, agent = Identity.generate(), Identity.generate()

grant = sign_grant(principal, build_grant(
    grantee_did=agent.did,
    action_categories=["purchase"],
    stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000,
               "counterparty_allowlist": ["domain:amctheatres.com"]},
    stateful={"amount_cents_per_period_max": 50000, "period": "month"},
    not_before="2026-04-01T00:00:00Z",
    not_after="2026-06-30T23:59:59Z",
    revocation={"list_url": "https://principal.example/revocations.json"},
    human_summary="Buy movie tickets, ≤$50/mo, AMC only.",
))

buy = build_action(category="purchase", human_summary="two tickets",
                   amount_cents=3000, currency="USD",
                   counterparty_label="domain:amctheatres.com")

ledger = LedgerContext.from_receipts([], grant["grant_id"])   # the agent's prior receipts
live = StaticRevocationList([], fetched_at="2026-04-10T19:00:00Z")

v = verify_grant(grant, buy, "2026-04-10T19:00:00Z", agent_did=agent.did,
                 ledger_context=ledger, revocation_checker=live)
print(v.status, v.reason)          # SATISFIED / VIOLATED / INDETERMINATE
```

The full version of this — over-cap, the third outcome, an actual revocation, and a
delegation attenuation check — is [`examples/quickstart.py`](./examples/quickstart.py),
and it runs (real output, 2026-07-13):

```text
in-bounds    : SATISFIED ok
over cap     : VIOLATED amount_cap_exceeded
no checker   : INDETERMINATE revocation_unknown
revoked      : VIOLATED revoked
attenuation  : SATISFIED
```

(Two semantics worth noticing there: the revocation gate runs **only for grants that
declare a revocation source** — and once declared, verifying without a checker is
`INDETERMINATE`, never a silent pass. And a child grant that omits a cap its parent has
is a *widening* — `check_attenuation` rejects it.)

Two switches let a relying party refuse what the defaults accept. Neither loosens anything:

```python
verify_grant(grant, buy, when, agent_did=agent.did,
             require_revocation_source=True,      # a grant with revocation=None → VIOLATED(no_revocation_source)
             trusted_grantors={principal.did})    # root grantor not in the set → VIOLATED(untrusted_grantor)
```

`agent_did` is required (since 0.3.0): a verdict that never compared the actor to the
grantee vouches for nobody; pass `None` only to get `INDETERMINATE(grantee_unbound)` back.

In a sub-delegation chain (`verify_authority_chain`), every ancestor is held to the same
standard as the leaf — signature, continuity, attenuation on every dimension, **its own
validity window and revocation at the action's time** — and the depth bound is the **root**
grant's `max_depth`, never the leaf's. A revoked or not-yet-valid parent cannot lend
authority to a child, however well the child narrows. (`SPEC.md` §6.2 has the algorithm.)
The ARP bridge (`make_dat_verifier`) additionally binds the grantor to the receipt's
`principal_did` before evaluating anything.

## Two owners: the grantee accepts, and can withdraw (optional)

A grant is signed by the one who gives it. When the grantee is someone else's agent, that is
half of an agreement: nothing shows the grantee saw the grant, or which terms it saw. The
grantee can sign an **acceptance** of the exact grant, by digest, and later a **withdrawal**
from it. Both are separate objects; the grant does not change, and verifiers that never ask
for them behave as before.

```python
from sm_dat import (accept_grant, verify_acceptance, verify_authority_chain_accepted,
                    withdraw_from_grant)

acceptance = accept_grant(hired_agent, grant)      # refuses a grant that does not verify,
                                                   # or one made out to someone else
verify_acceptance(acceptance, grant, at="2026-04-10T19:00:00Z")      # -> Verdict

# verify_authority_chain, and every grant the verdict rests on was accepted before the action
v = verify_authority_chain_accepted(receipt, grants, [acceptance])

# later: the hired agent stops acting under the grant, for good
withdrawal = withdraw_from_grant(hired_agent, grant, reason="ended")
v = verify_authority_chain_accepted(receipt, grants, [acceptance], withdrawals=[withdrawal])
```

- No acceptance that counts is `INDETERMINATE(acceptance_unknown)`, not a refusal: one may
  exist that the verifier was not given.
- A withdrawal made before the action is `VIOLATED(acceptance_withdrawn)`. Only the grantee
  can withdraw, it is final for that grant, and actions taken before it stay authorized.
- Forged, altered or misfiled objects are passed over. They cannot stand in for an
  acceptance, end a grant, or hide a genuine object that is also held.
- A grantor that re-signs different terms under the same `grant_id` is caught: the acceptance
  is for other bytes.
- Acceptance never rescues a chain. A chain that is `VIOLATED` or `INDETERMINATE` stays so.
- `accepted_at` and `withdrawn_at` are the grantee's own claims. Neither object carries a
  post-quantum signature in this revision.

`SPEC.md` §6.3 has the rules; [`examples/grantee_acceptance.py`](./examples/grantee_acceptance.py)
runs them.

## A grant that must be kept alive: renewal (optional)

Revocation only works if the bad news arrives: a verifier that never hears of it goes on
accepting until `not_after`. A grant can instead say that it stands only while its grantor
keeps **renewing** it. If the grantor stops, the grant runs out by itself.

```python
from sm_dat import build_grant, renew_grant, renewal_terms, sign_grant, verify_grant

grant = sign_grant(principal, build_grant(
    ..., renewal=renewal_terms(interval_seconds=86400, grace_seconds=3600)))

renewal = renew_grant(principal, grant)            # the grantor signs one per interval

v = verify_grant(grant, action, issued_at, agent_did=agent.did, renewals=[renewal])
```

- The grant stands for its first interval without a renewal, then as far as the renewals the
  verifier holds reach, plus the grace period. Past that it is
  `INDETERMINATE(renewal_unknown)`: the grantor may have renewed and the verifier not been
  given it. It is never `SATISFIED`.
- Only the grantor's signature renews, one renewal reaches at most one interval, and renewal
  never outlasts `not_after`. In a chain every grant with terms needs its own grantor's renewal.
- `grant_stands_until(grant, renewals, at=...)` tells the grantor when to renew by.
- **Verifiers before 0.5.0 ignore renewal terms** and treat the grant as standing until
  `not_after`. Upgrade verifiers before issuing such grants, and keep `not_after` no further
  out than you could live with on an old verifier.

`SPEC.md` §7.1 has the rules; [`examples/renewal.py`](./examples/renewal.py) runs them.

## Post-quantum signatures (optional)

A grant is long-lived, and a forged grant makes every action under it look authorized. A
grantor can add an ML-DSA (FIPS 204) signature next to the Ed25519 one; the verifier decides what
it requires of it. Install the extra: `pip install 'sm-dat[pq]'`.

```python
from sm_signing import SigAlg, load_signer

pq_key = load_signer(SigAlg.ML_DSA_65, secret_bytes)          # the principal's ML-DSA key
grant = sign_grant(principal, build_grant(...), pq_signer=pq_key)

def trusted_keys(grantor_did, alg, kid):                       # keys you hold, PER GRANTOR
    return pq_key.public_key_bytes() if grantor_did == principal.did else None

v = verify_grant(grant, buy, when, agent_did=agent.did,
                 pq_policy="pq-required", pq_key_resolver=trusted_keys)
print(v.status, v.reason, v.pq_status, v.pq_reason, v.pq_key_source)
# SATISFIED ok verified verified resolver
```

- The Ed25519 signature, the identity (`did:key`) and the format version (`dat/0.1`) do not
  change. The container sits in a new `extensions` member, signed by both keys (SPEC §8.1).
- `pq_policy="auto"` (default) rejects a post-quantum signature that is present and wrong, and
  otherwise accepts on Ed25519 while saying the post-quantum signature was **not checked** and
  why. `"pq-required"` needs a signature verified under a key *you* trust: from your
  `pq_key_resolver`, asked about each grant's own grantor, or pinned in a `pq_binding_store`. A
  key the grant carries in `pub` does not count there, nor under `"auto"` once you supply a
  resolver (the grant is then accepted on Ed25519 and reported `not-checked` / `key-untrusted`).
  `"classical"` ignores the container.
- `pq_pin_new=True` pins a grantor's key only after the whole verification succeeded, and only a
  key your resolver returned; a key from the grant's own `pub` is pinned only with
  `pq_trust_inline_pub=True` (trust on first use). `make_dat_verifier` never pins.
- Trust on first use together with a resolver needs a resolver that can say "this grantor is
  enrolled": build it with `pq_issuer_key_resolver({grantor_did: [multibase ML-DSA key, ...]})`,
  or set `__sm_pq_issuer_aware__ = True` on your own resolver once it never returns `None` for a
  grantor it holds keys for. Any other resolver with `pq_trust_inline_pub=True` raises
  `ValueError`. `Verdict.pq_verified` is `True` only for a key from your resolver or a pin.
- The marker is a promise about behaviour, kept as a plain attribute. `functools.partial`, a
  lambda and a bound method that wrap a marked resolver do not carry it, so the opt-in with one
  of them raises `ValueError` (mark the wrapper yourself if it keeps the rule). `functools.wraps`
  and `functools.lru_cache` copy it, so such a wrapper must keep the rule: never swallow an
  exception the resolver raises, never return `None` for a grantor it holds keys for. For an
  unknown `kid` of an enrolled grantor, `pq_issuer_key_resolver` answers with one of that
  grantor's keys, so the grant fails `kid-mismatch` (`VIOLATED(pq_signature)` under `auto` too)
  and nothing is pinned. `is_issuer_aware(resolver)` tells whether a resolver is marked.
- Every verdict reports `classical_ok`, `pq_present`, `pq_status` (`verified` / `failed` /
  `not-checked`), `pq_reason` and `pq_key_source` separately from its status. A post-quantum
  rejection is `VIOLATED(pq_signature)`. The chain walk applies the policy to every ancestor.
- Without the extra the library behaves as before; a container is reported "not checked"
  under `auto` and rejected under `pq-required`.
- Upgrade verifiers before issuers. sm-dat 0.3.0 accepts a hybrid grant as an ordinary grant
  (CI proves it on every vector), but `dat/0.1` never required other verifiers to ignore
  unknown members.
- A binding is only as good as the record of it made before Ed25519 can be forged: pin or log
  ML-DSA keys early. [`examples/pq_hybrid_grant.py`](./examples/pq_hybrid_grant.py) walks
  through each policy.

## The one decision that defines this library

Authorization checks have **three** outcomes, not two: `SATISFIED`, `VIOLATED`, and
`INDETERMINATE`. A per-period budget cap ("≤$50/month") cannot be decided from one action alone —
the verifier must sum it against prior actions. If it lacks that ledger, `sm-dat` returns
`INDETERMINATE(accounting_required)` — it **never** silently passes a guarantee it could not
recompute. That "recompute, don't trust" discipline is inherited straight from `sm-parc`.

## Demo

An interactive page recomputes the verdict in the browser (a faithful port of `verify_grant`) —
pick a scenario, watch the three-valued verdict and the decision trace update live. Try it at
**[demodat.stellarminds.ai](https://demodat.stellarminds.ai)**. The three states:

**In scope → `SATISFIED`**

![sm-dat demo — SATISFIED](docs/images/demo-satisfied.png)

**Over the per-action cap → `VIOLATED(amount_cap_exceeded)`** — the real reason, not a bare "no":

![sm-dat demo — VIOLATED](docs/images/demo-violated.png)

**A per-period budget with no ledger supplied → `INDETERMINATE(accounting_required)`** — it
refuses to guess a budget it cannot compute:

![sm-dat demo — INDETERMINATE](docs/images/demo-indeterminate.png)

## Where it sits

| Question | Library |
|----------|---------|
| Who is this agent? | `sm-arp` / `did:key` |
| Did it happen, signed by the agent? | `sm-arp` |
| **Was it permitted by the principal?** | **`sm-dat`** |
| Is the agent trustworthy? | `sm-parc` |
| Approve *this* action, human-in-the-loop, now? | `sm-oversight` |
| What may the agent's plugins touch? | `sm-airlock` |

`sm-oversight` is *synchronous per-action* approval; `sm-dat` is *standing autonomous*
authorization granted ahead of time. `sm-airlock` is the agent's sandbox; `sm-dat` is the
principal's leash. No overlap.

Downstream, the **dissociation-receipt suite** consumes `sm-dat` as its authority leg:
[`sm-dissociation-receipt`](https://github.com/Sharathvc23/sm-dissociation-receipt)'s
`[arp]` extra pins this package at an exact git SHA and wraps `verify_authority_chain`
behind its `make_authority_adapter` — "was this principal entitled to order a memory
exclusion?" is answered by a DAT grant.

## Status

- **[WHITEPAPER.md](./WHITEPAPER.md)** — the motivation, design axioms, and what's novel: the
  three-valued post-hoc recomputable verdict, receipt-anchored verification, and the
  `accounting_required` budget cap that refuses to guess.
- **[SPEC.md](./SPEC.md)** — the normative draft: envelope, scope model, verification procedure,
  attenuation, revocation, verifier obligations, conformance corpus plan.
- Promoted from `sm-arp`'s `dat-companion.md` sketch. Targets `dat/0.1` published parallel to
  ARP v0.2; `dat/1.0` and ARP v1.0 in lockstep.

Depends on `sm-arp` for identity, canonicalization, signatures, and the Agency Log — it never
re-implements crypto.

## License

MIT © 2026 StellarMinds. See [LICENSE](./LICENSE).

---

Built by [StellarMinds](https://stellarminds.ai).
