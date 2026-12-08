# Contributing to sm-dat

Contributions are accepted under the Developer Certificate of Origin (DCO)
sign-off model. Add `Signed-off-by: Your Name <you@example.com>` to every commit
(`git commit -s`).

## Change process

1. Open a PR that updates the **spec (`SPEC.md`), the conformance vectors, and any
   affected code together**. Drift between these is a defect — the vectors under
   `vectors/dat/0.1/` and the `tests/` suite are the authoritative behavioural
   specification.
2. Regenerate vectors with `python vectors/_generate.py` and commit the result;
   CI fails if `vectors/` drifts from the generator.
3. CI runs the conformance corpus and the examples on Python 3.11 and 3.12. PRs
   that change existing vectors must either (a) update them with rationale in the
   PR description or (b) be rejected.
4. Every new guarantee needs a happy-path vector; every new rejection and every
   new `INDETERMINATE` reason needs its own vector. The negative and
   INDETERMINATE cases are the point.

## House rules

- **`INDETERMINATE` must never be collapsed** into a pass or a fail by the
  library. If the verifier lacks the data to decide (no ledger, stale revocation,
  no predicate evaluator), it says so — the caller owns the policy.
- **No new crypto.** Identity, canonicalization, and signatures are reused from
  `sm-arp`. Do not re-implement them.
- **No expansion of the envelope or verification surface without an RFC-style PR
  to `SPEC.md` first.**
- **No domain- or deployment-specific content** — this is a generic primitive.
- Keep the core dependency-free and deterministic: optional engines (e.g. an expression-language
  predicate evaluator) are *injected*, never bundled.

## Local checks before pushing

```sh
pip install -e ".[dev,pq]"
SM_DAT_REQUIRE_PQ=1 python -m pytest -q   # conformance corpus + unit tests, hybrid tests included
python vectors/_generate.py && git diff --exit-code vectors/   # reproducible
python examples/grant_and_verify.py # examples must run
python examples/pq_hybrid_grant.py
```

Run the suite once more in an environment **without** the `pq` extra
(`pip install -e ".[dev]"`, then `SM_DAT_EXPECT_NO_PQ=1 python -m pytest -q`): the
library must behave as before when it is missing.

The post-quantum vectors (`vectors/dat/0.1-pq-signatures/`) are not reproducible
byte for byte, because ML-DSA signing is randomized. `python vectors/_generate_pq.py`
writes only missing files; `--force` re-signs all of them, which is a change to
existing vectors and needs the rationale in the PR description.

## What goes here vs. companions

- The DAT envelope, the verification procedure, the vectors, and the
  `sm-arp` bridge adapter — here.
- The receipt format (ARP), reputation (PARC), human approval (sm-oversight) —
  their own repos. See `GOVERNANCE.md` for the full scope boundary.
