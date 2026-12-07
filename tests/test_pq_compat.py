"""The library without the ``pq`` extra (SPEC §8.1.3, last paragraph).

These tests need no ML-DSA backend: they read hybrid grants from the stored
corpus and, where the extra is installed, hide it. CI runs the whole suite once
without the extra and sets ``SM_DAT_EXPECT_NO_PQ=1`` there, so that the absence
is real and asserted, not assumed.

Without the extra the library must import and behave exactly as before: a
container is ``not-checked`` / ``backend-unavailable`` under ``auto``, a
rejection under ``pq-required``, never ``verified``; a pin still rejects.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from typing import Any

import pytest
from pq_support import PQ_VECTORS, A, load

import sm_dat.pq as pq_module
from sm_dat import (
    PQ_ISSUER_AWARE_MARKER,
    PQUnavailableError,
    check_grant_signatures,
    pq_available,
    pq_issuer_key_resolver,
    pq_signing_input,
    sign_grant,
    verify_authority_chain,
    verify_grant,
)

HYBRID = next(p for p in PQ_VECTORS if p.name.startswith("pq-00-"))
PLAIN = next(p for p in PQ_VECTORS if p.name.startswith("pq-06-"))
CHAIN = next(p for p in PQ_VECTORS if p.name.startswith("pq-10-"))


@pytest.fixture(autouse=True)
def _no_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pq_module, "_load_verify_hybrid", lambda: None)


class DictStore:
    """A binding store with nothing from the extra behind it."""

    def __init__(self, pins: dict[str, Any]) -> None:
        self.pins = pins

    def get(self, subject: str) -> Any:
        return self.pins.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        raise AssertionError("nothing may be pinned without the extra")


def run(path: Any, **kw: Any) -> Any:
    v = load(path)
    if v["kind"] == "chain":
        return verify_authority_chain(v["receipt"], {g["grant_id"]: g for g in v["grants"]}, **kw)
    return verify_grant(v["grant"], v["action"], v["issued_at"], agent_did=v["agent_did"], **kw)


def test_absence_is_real_where_ci_says_so() -> None:
    if os.environ.get("SM_DAT_EXPECT_NO_PQ") != "1":
        pytest.skip("only asserted in the job that runs without the extra")
    assert importlib.util.find_spec("sm_signing") is None


def test_importing_and_verifying_a_plain_grant_never_imports_the_extra() -> None:
    code = (
        "import sys, json, sm_dat;"
        f"v = json.load(open({str(PLAIN)!r}));"
        "r = sm_dat.verify_grant(v['grant'], v['action'], v['issued_at'], agent_did=v['agent_did']);"
        "assert r.ok and r.pq_reason == 'no-container', r;"
        "assert 'sm_signing' not in sys.modules"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_without_the_extra_a_container_is_not_checked_under_auto() -> None:
    assert not pq_available()
    for path in (HYBRID, CHAIN):
        v = run(path)
        assert (v.status, v.reason, v.pq_present, v.pq_status, v.pq_reason, v.pq_verified) == (
            "SATISFIED", "ok", True, "not-checked", "backend-unavailable", None)


def test_without_the_extra_pq_required_rejects() -> None:
    for path in (HYBRID, PLAIN, CHAIN):
        v = run(path, pq_policy="pq-required", pq_key_resolver=lambda *a: None)
        assert (v.status, v.reason, v.pq_status) == ("VIOLATED", "pq_signature", "not-checked")


def test_without_the_extra_a_pin_still_rejects_under_auto() -> None:
    grantor = load(HYBRID)["grant"]["grantor_did"]
    v = run(HYBRID, pq_binding_store=DictStore({grantor: object()}))
    assert (v.status, v.reason, v.pq_pin_required) == ("VIOLATED", "pq_signature", True)
    v = run(PLAIN, pq_binding_store=DictStore({grantor: object()}))
    assert (v.status, v.pq_reason) == ("VIOLATED", "no-container")
    assert run(HYBRID, pq_binding_store=DictStore({})).ok  # no pin: nothing changes


def test_without_the_extra_classical_is_the_old_behaviour() -> None:
    for path in (HYBRID, PLAIN, CHAIN):
        v = run(path, pq_policy="classical")
        assert v.ok and v.pq_reason == "policy-classical"


def test_without_the_extra_issuing_a_hybrid_grant_raises() -> None:
    grant = {k: x for k, x in load(PLAIN)["grant"].items() if k != "signature"}
    from sm_arp import Identity

    with pytest.raises(PQUnavailableError):
        sign_grant(Identity.from_seed(b"\x01" * 32), grant, pq_signer=object())  # type: ignore[arg-type]
    with pytest.raises(PQUnavailableError):
        pq_signing_input(load(HYBRID)["grant"])


def test_check_grant_signatures_without_the_extra() -> None:
    v = check_grant_signatures(load(HYBRID)["grant"])
    assert (v.status, v.pq_status, v.pq_reason) == ("SATISFIED", "not-checked", "backend-unavailable")
    assert check_grant_signatures(load(HYBRID)["grant"], pq_policy="pq-required").reason == "pq_signature"
    assert A.did == load(HYBRID)["grant"]["grantee_did"]


def test_without_the_extra_trust_on_first_use_still_needs_an_issuer_aware_resolver() -> None:
    def bare(grantor: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        run(HYBRID, pq_key_resolver=bare, pq_trust_inline_pub=True)
    setattr(bare, PQ_ISSUER_AWARE_MARKER, True)
    v = run(HYBRID, pq_key_resolver=bare, pq_trust_inline_pub=True)
    assert (v.status, v.pq_status, v.pq_reason) == ("SATISFIED", "not-checked", "backend-unavailable")


def test_without_the_extra_the_issuer_aware_resolver_cannot_be_built() -> None:
    if os.environ.get("SM_DAT_EXPECT_NO_PQ") != "1":
        pytest.skip("only asserted in the job that runs without the extra")
    with pytest.raises(PQUnavailableError):
        pq_issuer_key_resolver({A.did: []})
