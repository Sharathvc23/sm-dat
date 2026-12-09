"""Replay every conformance vector against whichever ``sm_dat`` is importable and
compare it with the vector's ``expect`` (the verdict of a ``dat/0.1`` verifier
that does not implement the post-quantum profile).

CI runs it against the last release from PyPI, installed alone in its own
virtual environment, to prove that the release reaches the stated verdict on
both corpora: the plain ``vectors/dat/0.1/`` one and the hybrid grants of
``vectors/dat/0.1-pq-signatures/``. That is the compatibility claim of SPEC
§8.1.2 in testable form: a hybrid grant is an ordinary grant to a verifier that
has never heard of the container.

A vector with ``since`` tests a check first made in that release; against an
older release it is listed as skipped, not replayed. A vector with
``presented_as`` supplies a grant under a key other than its own ``grant_id``.

Usage: ``python -I vectors/_replay_released.py <vectors dir> [expected version]``.
Run it with ``-I`` from outside the source tree, so that the installed release is
what gets imported. Uses only the API of sm-dat 0.3.0. Against a release that
has the post-quantum profile it passes ``pq_policy="classical"`` (the verdict
``expect`` states) and prints that the post-quantum signature was NOT checked.
"""

from __future__ import annotations

import inspect
import json
import pathlib
import re
import sys

import sm_dat
from sm_dat import LedgerContext, StaticRevocationList, verify_authority_chain, verify_grant


def _revocation(v):
    r = v.get("revocation")
    if not r:
        return None
    return StaticRevocationList(r["entries"], fetched_at=r["fetched_at"], max_age_seconds=r["max_age"])


PQ_KEY = "stellarminds.ai.hybrid_signatures"

#: The corpora a release is replayed against. Others under the same directory
#: (grantee acceptance, SPEC §12.2) test API a ``dat/0.1`` verifier need not have.
CORPORA = ("0.1", "0.1-pq-signatures")


def _switches(v):
    return {
        "require_revocation_source": bool(v.get("require_revocation_source", False)),
        "trusted_grantors": set(v["trusted_grantors"]) if "trusted_grantors" in v else None,
    }


#: Releases with the post-quantum profile are asked for the legacy verdict
#: explicitly; 0.3.0 has no such argument.
LEGACY = {"pq_policy": "classical"} if "pq_policy" in inspect.signature(verify_grant).parameters else {}


def _policy(v):
    return {**_switches(v), **LEGACY}


def verdict(v):
    if v["kind"] == "grant":
        ledger = LedgerContext.from_receipts(v["ledger"], v["grant"]["grant_id"]) if v.get("ledger") else None
        return verify_grant(v["grant"], v["action"], v["issued_at"], agent_did=v.get("agent_did"),
                            receipt_id=v.get("receipt_id", ""), ledger_context=ledger,
                            revocation_checker=_revocation(v), **_policy(v))
    presented_as = v.get("presented_as", {})
    grants = {presented_as.get(g["grant_id"], g["grant_id"]): g for g in v["grants"]}
    ledgers = ({gid: LedgerContext.from_receipts(v["ledger"], gid) for gid in grants} if v.get("ledger") else None)
    return verify_authority_chain(v["receipt"], grants, ledger_contexts=ledgers,
                                  revocation_checker=_revocation(v), **_policy(v))


def _version(text):
    return tuple(int(re.match(r"\d*", part).group() or 0) for part in text.split(".")[:3])


def main() -> int:
    root = pathlib.Path(sys.argv[1])
    want_version = sys.argv[2] if len(sys.argv) > 2 else None
    print(f"sm_dat {sm_dat.__version__} from {sm_dat.__file__}")
    if want_version and sm_dat.__version__ != want_version:
        print(f"expected sm_dat {want_version}")
        return 2
    files = sorted(path for corpus in CORPORA for path in (root / corpus).glob("*.json"))
    bad = skipped = 0
    for path in files:
        v = json.loads(path.read_text())
        if "since" in v and _version(sm_dat.__version__) < _version(v["since"]):
            skipped += 1
            print(f"skip {path.parent.name}/{path.name}: tests a check added in {v['since']}")
            continue
        got = verdict(v)
        ok = [got.status, got.reason] == v["expect"]
        bad += not ok
        grants = [v["grant"]] if v["kind"] == "grant" else v["grants"]
        present = any(isinstance(g.get("extensions"), dict) and PQ_KEY in g["extensions"] for g in grants)
        pq = ""
        if present:
            pq = "; post-quantum signature present, NOT checked " + (
                f"({got.pq_reason})" if LEGACY else "(verifier without the profile)")
        print(f"{'ok  ' if ok else 'FAIL'} {path.parent.name}/{path.name}: {got.status} {got.reason}{pq}"
              + ("" if ok else f" (expected {v['expect']})"))
    replayed = len(files) - skipped
    print(f"{replayed - bad}/{replayed} vectors reach their stated verdict ({skipped} skipped: newer than this release)")
    return 1 if bad or not replayed else 0


if __name__ == "__main__":
    sys.exit(main())
