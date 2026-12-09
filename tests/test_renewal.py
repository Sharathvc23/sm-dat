"""Renewal (SPEC §7.1).

VECTORS     the corpus in vectors/dat/0.1-renewal/ reaches its pinned verdicts
TERMS       renewal terms are one exact shape; anything else in their place refuses
RENEW       renew_grant checks the grant, who signs and how far before signing
COUNTS      a renewal belongs to one exact grant, its grantor, and one interval
TIME        the grant stands to its first deadline, then as far as renewals reach
CHAIN       every grant on a path that has terms needs its own grantor's renewal
HELD        how a verifier hands its renewals over
BRIDGE      the ARP bridge enforces the same gate
HOSTILE     junk is a verdict, never an error
UNTOUCHED   a grant without terms behaves exactly as before
"""

from __future__ import annotations

import base64
import copy
import json
import pathlib
from datetime import datetime, timezone

import pytest
from sm_arp import (
    Identity,
    build_action,
    canonical_bytes,
    dat_digest,
    dat_grant_payload,
    issue_receipt,
)
from sm_arp import verify_authority_chain as arp_verify_authority_chain

from sm_dat import (
    INDETERMINATE,
    RENEWAL_EXTENSION_KEY,
    RENEWAL_VERSION,
    SATISFIED,
    VIOLATED,
    RenewalRefused,
    build_grant,
    check_grant_signatures,
    grant_stands_until,
    make_dat_verifier,
    renew_grant,
    renewal_terms,
    sign_grant,
    verify_authority_chain,
    verify_authority_chain_trace,
    verify_grant,
    verify_renewal,
)

VEC = pathlib.Path(__file__).parent.parent / "vectors" / "dat" / "0.1-renewal"
FILES = sorted(VEC.glob("*.json"))

P = Identity.from_seed(b"\x21" * 32)
A = Identity.from_seed(b"\x22" * 32)
B = Identity.from_seed(b"\x23" * 32)
X = Identity.from_seed(b"\x24" * 32)
DAY, HOUR = 86400, 3600
WINDOW = dict(not_before="2026-04-01T00:00:00Z", not_after="2026-06-30T23:59:59Z")
BUY = build_action(category="purchase", human_summary="2 tickets", amount_cents=2500, currency="USD")
LAPSED = (INDETERMINATE, "renewal_unknown")


def _grant(grantor=P, grantee=A, *, renewal=renewal_terms(DAY, HOUR), **over):
    kw = dict(grantee_did=grantee.did, action_categories=["purchase"],
              human_summary="Buy tickets, <=$50 each, renewed daily.",
              stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000},
              renewal=renewal, **WINDOW)
    kw.update(over)
    return sign_grant(grantor, build_grant(**kw))


def _with_terms(raw, grantor=P):
    """A grant whose renewal terms are ``raw``, signed as it stands."""
    body = {k: v for k, v in _grant(renewal=None).items() if k != "signature"}
    body["extensions"] = {RENEWAL_EXTENSION_KEY: raw}
    return sign_grant(grantor, body)


def _resign(signer, renewal):
    body = {k: v for k, v in renewal.items() if k != "signature"}
    body["signature"] = base64.b64encode(
        signer.sign(canonical_bytes(body, include_signature=False))).decode("ascii")
    return body


def _at(grant, issued_at, renewals=None, *, agent=A, **options):
    verdict = verify_grant(grant, BUY, issued_at, agent_did=agent.did, renewals=renewals, **options)
    return verdict.status, verdict.reason


# ── VECTORS ───────────────────────────────────────────────────────────


def test_corpus_is_present_and_covers_every_reason():
    assert len(FILES) == 52
    reasons = {tuple(json.loads(p.read_text())["expect"]) for p in FILES}
    assert {("SATISFIED", "ok"), ("INDETERMINATE", "renewal_unknown"),
            ("VIOLATED", "renewal_terms_malformed"), ("VIOLATED", "renewal_malformed"),
            ("VIOLATED", "renewal_grant_mismatch"), ("VIOLATED", "renewal_exceeds_interval"),
            ("VIOLATED", "renewal_bad_signature"), ("VIOLATED", "renewal_not_required"),
            ("VIOLATED", "expired"), ("VIOLATED", "bad_signature")} <= reasons


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_vector(path):
    v = json.loads(path.read_text())
    if v["kind"] == "renewal":
        verdict = verify_renewal(v["renewal"], v["grant"])
    elif v["kind"] == "renewed_grant":
        verdict = verify_grant(v["grant"], v["action"], v["issued_at"], agent_did=v["agent_did"],
                               renewals=v["renewals"])
    elif v["kind"] == "renewed_chain":
        grants = {g["grant_id"]: g for g in v["grants"]}
        verdict = verify_authority_chain(v["receipt"], grants, renewals=v["renewals"])
        trace = verify_authority_chain_trace(v["receipt"], grants, renewals=v["renewals"])
        assert trace.aggregate == verdict
    else:
        pytest.fail(f"unknown vector kind {v['kind']!r}")
    assert [verdict.status, verdict.reason] == v["expect"], f"{path.stem}: {verdict.detail}"


def test_renewals_only_ever_help_in_the_corpus():
    """Holding renewals never turns a verdict into a refusal: without them each
    grant vector is its pinned verdict or ``renewal_unknown``."""
    for path in FILES:
        v = json.loads(path.read_text())
        if v["kind"] != "renewed_grant":
            continue
        bare = verify_grant(v["grant"], v["action"], v["issued_at"], agent_did=v["agent_did"])
        assert [bare.status, bare.reason] in (v["expect"], list(LAPSED)), path.stem


# ── TERMS ─────────────────────────────────────────────────────────────


def test_renewal_terms_is_the_one_shape():
    assert renewal_terms(DAY) == {"v": 1, "interval_seconds": DAY, "grace_seconds": 0}
    assert renewal_terms(1, 10**9) == {"v": 1, "interval_seconds": 1, "grace_seconds": 10**9}
    for interval, grace in ((0, 0), (-1, 0), (DAY, -1), (1.5, 0), (DAY, 0.0), (True, 0), (DAY, False),
                            ("86400", 0), (None, 0), (10**9 + 1, 0), (DAY, 10**9 + 1)):
        with pytest.raises(ValueError, match="whole number"):
            renewal_terms(interval, grace)


def test_build_grant_writes_the_terms_into_the_signed_extensions():
    g = _grant()
    assert g["extensions"] == {RENEWAL_EXTENSION_KEY: {"v": 1, "interval_seconds": DAY,
                                                      "grace_seconds": HOUR}}
    assert check_grant_signatures(g).ok
    tampered = copy.deepcopy(g)
    tampered["extensions"][RENEWAL_EXTENSION_KEY]["interval_seconds"] = 90 * DAY
    assert check_grant_signatures(tampered).reason == "bad_signature"
    stripped = {k: v for k, v in g.items() if k != "extensions"}
    assert check_grant_signatures(stripped).reason == "bad_signature"


def test_build_grant_refuses_terms_it_would_not_verify():
    for bad in ({"v": 1, "interval_seconds": 0, "grace_seconds": 0}, {"interval_seconds": DAY},
                "daily", 86400, []):
        with pytest.raises(ValueError):
            _grant(renewal=bad)
    assert "extensions" not in _grant(renewal=None)


@pytest.mark.parametrize("raw", [
    None, "daily", 86400, [], {}, {"v": 1}, {"v": 1, "interval_seconds": DAY},
    {"v": 1, "interval_seconds": DAY, "grace_seconds": 0, "unit": "s"},
    {"v": 2, "interval_seconds": DAY, "grace_seconds": 0},
    {"v": True, "interval_seconds": DAY, "grace_seconds": 0},
    {"v": "1", "interval_seconds": DAY, "grace_seconds": 0},
    {"v": 1.0, "interval_seconds": DAY, "grace_seconds": 0.5},
    {"v": 1, "interval_seconds": 0, "grace_seconds": 0},
    {"v": 1, "interval_seconds": -DAY, "grace_seconds": 0},
    {"v": 1, "interval_seconds": DAY, "grace_seconds": -1},
    {"v": 1, "interval_seconds": 1.5, "grace_seconds": 0},
    {"v": 1, "interval_seconds": True, "grace_seconds": 0},
    {"v": 1, "interval_seconds": "86400", "grace_seconds": 0},
    {"v": 1, "interval_seconds": 10**9 + 1, "grace_seconds": 0},
    {"v": 1, "interval_seconds": DAY, "grace_seconds": 2**53},
], ids=repr)
def test_terms_that_are_not_well_formed_refuse_the_grant(raw):
    """The grantor asked for something the verifier cannot read. Carrying on as
    if it had not would grant more than was given, at any time and whatever is held."""
    g = _with_terms(raw)
    assert check_grant_signatures(g).ok       # an ordinary, validly signed grant
    for issued_at in ("2026-04-01T12:00:00Z", "2026-05-01T00:00:00Z"):
        assert _at(g, issued_at) == (VIOLATED, "renewal_terms_malformed")
        assert _at(g, issued_at, [{"junk": 1}]) == (VIOLATED, "renewal_terms_malformed")
    assert verify_renewal({}, g).reason == "renewal_terms_malformed"
    assert grant_stands_until(g, [], at="2026-04-01T12:00:00Z") is None
    with pytest.raises(RenewalRefused) as refused:
        renew_grant(P, g, renewed_at="2026-04-01T12:00:00Z")
    assert refused.value.verdict.reason == "renewal_terms_malformed"


def test_an_extensions_member_that_is_not_an_object_carries_no_terms():
    body = {k: v for k, v in _grant(renewal=None).items() if k != "signature"}
    for extensions in ("stellarminds.ai.renewal", [RENEWAL_EXTENSION_KEY], 7):
        g = sign_grant(P, {**body, "extensions": extensions})
        assert _at(g, "2026-05-01T00:00:00Z") == (SATISFIED, "ok")


def test_other_extension_keys_are_not_terms():
    body = {k: v for k, v in _grant(renewal=None).items() if k != "signature"}
    g = sign_grant(P, {**body, "extensions": {"example.com.renewal": renewal_terms(1)}})
    assert _at(g, "2026-05-01T00:00:00Z") == (SATISFIED, "ok")


# ── RENEW ─────────────────────────────────────────────────────────────


def test_renew_grant_signs_the_seven_members_over_the_grant_digest():
    g = _grant()
    r = renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z")
    assert set(r) == {"version", "grant_id", "grant_digest", "grantor_did", "renewed_at",
                      "valid_until", "signature"}
    assert r["version"] == RENEWAL_VERSION == "dat-renewal/0.1"
    assert r["grant_id"] == g["grant_id"] and r["grant_digest"] == dat_digest(g)
    assert r["grantor_did"] == P.did and r["valid_until"] == "2026-04-02T23:00:00Z"
    assert verify_renewal(r, g).ok and verify_renewal(r, g).grant_id == g["grant_id"]


def test_renew_grant_defaults_to_now_and_one_interval():
    g = _grant(not_before="2020-01-01T00:00:00Z", not_after="2999-01-01T00:00:00Z")
    r = renew_grant(P, g)
    assert verify_renewal(r, g).ok
    span = datetime.fromisoformat(r["valid_until"].replace("Z", "+00:00")) - \
        datetime.fromisoformat(r["renewed_at"].replace("Z", "+00:00"))
    assert 0 < span.total_seconds() <= DAY


def test_renew_grant_never_reaches_past_not_after_by_default():
    g = _grant()
    r = renew_grant(P, g, renewed_at="2026-06-30T12:00:00Z")
    assert r["valid_until"] == "2026-06-30T23:59:59Z" and verify_renewal(r, g).ok


def test_renew_grant_takes_a_shorter_reach_but_not_a_longer_one():
    g = _grant()
    short = renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z", valid_until="2026-04-02T05:00:00Z")
    assert verify_renewal(short, g).ok
    exact = renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z", valid_until="2026-04-03T01:00:00+02:00")
    assert verify_renewal(exact, g).ok
    with pytest.raises(ValueError, match="at most one interval"):
        renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z", valid_until="2026-04-02T23:00:01Z")
    for not_after_start in ("2026-04-01T23:00:00Z", "2026-04-01T22:00:00Z"):
        with pytest.raises(ValueError, match="after renewed_at"):
            renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z", valid_until=not_after_start)
    for bad in ("2026-04-02", "2026-04-02T23:00:00", "tomorrow"):
        with pytest.raises(ValueError, match="RFC 3339"):
            renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z", valid_until=bad)
        with pytest.raises(ValueError, match="RFC 3339"):
            renew_grant(P, g, renewed_at=bad)


def test_renew_grant_refuses_anyone_but_the_grantor():
    g = _grant()
    for other in (A, X):
        with pytest.raises(RenewalRefused) as refused:
            renew_grant(other, g, renewed_at="2026-04-01T23:00:00Z")
        assert refused.value.verdict.reason == "grantor_mismatch"


def test_renew_grant_refuses_a_grant_that_does_not_verify_or_has_no_terms():
    g = _grant()
    with pytest.raises(RenewalRefused) as forged:
        renew_grant(P, {**g, "human_summary": "Buy anything."})
    assert forged.value.verdict.reason == "bad_signature"
    with pytest.raises(RenewalRefused) as plain:
        renew_grant(P, _grant(renewal=None))
    assert plain.value.verdict.reason == "renewal_not_required"
    with pytest.raises(RenewalRefused) as junk:
        renew_grant(P, {"grant_id": "x"})
    assert junk.value.verdict.reason == "malformed"


def test_a_renewal_past_the_window_is_refused_at_signing_when_it_cannot_reach():
    g = _grant()
    with pytest.raises(ValueError, match="after renewed_at"):
        renew_grant(P, g, renewed_at="2026-07-01T00:00:00Z")     # after not_after: nothing to renew


# ── COUNTS ────────────────────────────────────────────────────────────


def _renewed():
    g = _grant()
    return g, renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z")


def test_only_the_grantor_keeps_a_grant_alive():
    g, r = _renewed()
    when = "2026-04-02T12:00:00Z"
    assert _at(g, when, [r]) == (SATISFIED, "ok")
    for forged in (_resign(X, r), _resign(A, r),                       # the grantor's name, another key
                   _resign(A, {**r, "grantor_did": A.did}),            # the grantee, in its own name
                   _resign(X, {**r, "grantor_did": X.did})):           # a third party, in its own name
        assert not verify_renewal(forged, g).ok
        assert _at(g, when, [forged]) == LAPSED


def test_a_renewal_does_not_carry_over_to_another_grant_or_a_regranted_id():
    g, r = _renewed()
    other = _grant(human_summary="Another grant, renewed daily.")
    assert verify_renewal(r, other).reason == "renewal_grant_mismatch"
    assert _at(other, "2026-04-02T12:00:00Z", [r]) == LAPSED

    # Same grant_id, new terms: the interval the renewal was signed against is gone.
    body = {k: v for k, v in g.items() if k != "signature"}
    regranted = sign_grant(P, {**body, "extensions": {RENEWAL_EXTENSION_KEY: renewal_terms(30 * DAY)}})
    assert regranted["grant_id"] == g["grant_id"]
    assert verify_renewal(r, regranted).reason == "renewal_grant_mismatch"
    relabelled = {**r, "grant_digest": dat_digest(regranted)}          # not re-signed
    assert verify_renewal(relabelled, regranted).reason == "renewal_bad_signature"


def test_a_renewal_reaches_at_most_one_interval():
    g, r = _renewed()
    for valid_until in ("2026-04-02T23:00:01Z", "2026-06-30T23:59:59Z", "9999-12-31T23:59:59Z"):
        long = _resign(P, {**r, "valid_until": valid_until})           # the grantor really signed it
        assert verify_renewal(long, g).reason == "renewal_exceeds_interval"
        assert _at(g, "2026-04-02T12:00:00Z", [long]) == LAPSED
    for valid_until in (r["renewed_at"], "2026-04-01T22:59:59Z"):
        backwards = _resign(P, {**r, "valid_until": valid_until})
        assert verify_renewal(backwards, g).reason == "renewal_exceeds_interval"


def test_editing_a_signed_renewal_breaks_it():
    g, r = _renewed()
    for member, value in (("valid_until", "2026-04-02T22:00:00Z"), ("renewed_at", "2026-04-01T23:30:00Z")):
        edited = {**r, member: value}
        assert verify_renewal(edited, g).reason == "renewal_bad_signature"
        assert _at(g, "2026-04-02T12:00:00Z", [edited]) == LAPSED


def test_a_renewal_signature_has_one_spelling():
    g, r = _renewed()
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sig = r["signature"]
    respelled = sig[:-3] + alphabet[alphabet.index(sig[-3]) | 1] + "=="
    assert base64.b64decode(respelled) == base64.b64decode(sig) and respelled != sig
    for other in (respelled, sig.rstrip("="), sig + "\n", " " + sig,
                  sig.replace("+", "-").replace("/", "_")):
        if other == sig:
            continue
        assert verify_renewal({**r, "signature": other}, g).reason == "renewal_bad_signature", other


def test_a_grant_signature_has_one_spelling_too():
    """The same rule for the grant itself: one signature, one base64 spelling."""
    g = _grant(renewal=None)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sig = g["signature"]
    respelled = sig[:-3] + alphabet[alphabet.index(sig[-3]) | 1] + "=="
    assert base64.b64decode(respelled) == base64.b64decode(sig) and respelled != sig
    assert check_grant_signatures(g).ok
    for other in (respelled, sig.rstrip("="), sig + "\n"):
        assert check_grant_signatures({**g, "signature": other}).reason == "bad_signature", other


def test_a_renewal_of_a_grant_without_terms_is_refused_as_not_required():
    g, r = _renewed()
    plain = _grant(renewal=None)
    stray = _resign(P, {**r, "grant_id": plain["grant_id"], "grant_digest": dat_digest(plain)})
    assert verify_renewal(stray, plain).reason == "renewal_not_required"
    assert _at(plain, "2026-05-01T00:00:00Z", [stray, r]) == (SATISFIED, "ok")


# ── TIME ──────────────────────────────────────────────────────────────


def test_the_grant_stands_to_its_first_deadline_and_through_grace():
    g = _grant()
    assert _at(g, "2026-04-01T00:00:00Z") == (SATISFIED, "ok")
    assert _at(g, "2026-04-02T00:00:00Z") == (SATISFIED, "ok")       # the deadline itself
    assert _at(g, "2026-04-02T01:00:00Z") == (SATISFIED, "ok")       # the last instant of grace
    assert _at(g, "2026-04-02T01:00:00.000001Z") == LAPSED
    assert _at(g, "2026-04-02T03:00:00+02:00") == (SATISFIED, "ok")  # the same instant, with an offset
    assert _at(g, "2026-04-02T03:00:01+02:00") == LAPSED


def test_no_grace_means_the_deadline_is_the_end():
    g = _grant(renewal=renewal_terms(DAY))
    assert _at(g, "2026-04-02T00:00:00Z") == (SATISFIED, "ok")
    assert _at(g, "2026-04-02T00:00:01Z") == LAPSED


def test_a_lapse_is_indeterminate_never_a_refusal():
    """The grantor may have renewed and this verifier not been given it."""
    g = _grant()
    verdict = verify_grant(g, BUY, "2026-04-10T00:00:00Z", agent_did=A.did)
    assert (verdict.status, verdict.reason, verdict.grant_id) == (*LAPSED, g["grant_id"])
    assert not verdict.ok and "renew" in verdict.detail


def test_a_renewal_does_not_reach_back_before_it_was_signed():
    g = _grant()
    late = renew_grant(P, g, renewed_at="2026-04-02T06:00:00Z")
    assert _at(g, "2026-04-02T02:00:00Z", [late]) == LAPSED
    assert _at(g, "2026-04-02T05:59:59Z", [late]) == LAPSED
    assert _at(g, "2026-04-02T06:00:00Z", [late]) == (SATISFIED, "ok")
    assert _at(g, "2026-04-03T07:00:00Z", [late]) == (SATISFIED, "ok")   # its reach plus grace
    assert _at(g, "2026-04-03T07:00:01Z", [late]) == LAPSED


def test_renewals_chain_day_after_day_and_a_gap_stays_a_gap():
    g = _grant()
    renewals = [renew_grant(P, g, renewed_at=f"2026-04-{day:02d}T23:00:00Z") for day in (1, 2, 3)]
    for when in ("2026-04-02T12:00:00Z", "2026-04-03T12:00:00Z", "2026-04-04T12:00:00Z"):
        assert _at(g, when, renewals) == (SATISFIED, "ok")
        assert _at(g, when, list(reversed(renewals))) == (SATISFIED, "ok")
    assert _at(g, "2026-04-05T00:00:01Z", renewals) == LAPSED
    revived = [*renewals, renew_grant(P, g, renewed_at="2026-04-09T00:00:00Z")]
    assert _at(g, "2026-04-07T00:00:00Z", revived) == LAPSED          # inside the gap
    assert _at(g, "2026-04-09T12:00:00Z", revived) == (SATISFIED, "ok")


def test_a_shorter_renewal_never_shortens_what_a_longer_one_gave():
    g = _grant()
    full = renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z")
    short = renew_grant(P, g, renewed_at="2026-04-01T23:30:00Z", valid_until="2026-04-02T00:30:00Z")
    assert _at(g, "2026-04-02T12:00:00Z", [full, short]) == (SATISFIED, "ok")
    assert _at(g, "2026-04-02T12:00:00Z", [short, full]) == (SATISFIED, "ok")
    assert _at(g, "2026-04-02T12:00:00Z", [short]) == LAPSED


def test_renewal_never_outlasts_or_precedes_the_window():
    g = _grant()
    end = renew_grant(P, g, renewed_at="2026-06-30T12:00:00Z")
    assert _at(g, "2026-06-30T23:59:59Z", [end]) == (SATISFIED, "ok")
    assert _at(g, "2026-07-01T00:00:00Z", [end]) == (VIOLATED, "expired")
    # A renewal the grantor signed to reach past not_after still does not.
    past = _resign(P, {**end, "valid_until": "2026-07-01T12:00:00Z"})
    assert verify_renewal(past, g).ok
    assert _at(g, "2026-07-01T06:00:00Z", [past]) == (VIOLATED, "expired")
    assert _at(g, "2026-03-31T23:59:59Z", [end]) == (VIOLATED, "not_yet_valid")


def test_checks_that_come_before_renewal_still_come_first():
    g, r = _renewed()
    lapsed = "2026-04-10T00:00:00Z"
    assert _at({**g, "human_summary": "Buy anything."}, lapsed) == (VIOLATED, "bad_signature")
    assert _at(g, lapsed, agent=X) == (VIOLATED, "grantee_mismatch")
    assert _at(g, lapsed, trusted_grantors={X.did}) == (VIOLATED, "untrusted_grantor")
    assert _at(g, "2027-01-01T00:00:00Z", [r]) == (VIOLATED, "expired")


def test_a_lapsed_grant_says_so_before_scope_is_looked_at():
    g = _grant()
    dear = build_action(category="purchase", human_summary="x", amount_cents=999999, currency="USD")
    lapsed = verify_grant(g, dear, "2026-04-10T00:00:00Z", agent_did=A.did)
    assert (lapsed.status, lapsed.reason) == LAPSED
    inside = verify_grant(g, dear, "2026-04-01T12:00:00Z", agent_did=A.did)
    assert (inside.status, inside.reason) == (VIOLATED, "amount_cap_exceeded")


def test_revocation_still_refuses_a_renewed_grant():
    g = _grant(revocation={"type": "status_list", "uri": "https://example.com/status/1"})
    r = renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z")
    when = "2026-04-02T12:00:00Z"
    assert _at(g, when, [r], revocation_checker=lambda _gid, _at: False) == (SATISFIED, "ok")
    assert _at(g, when, [r], revocation_checker=lambda _gid, _at: True) == (VIOLATED, "revoked")
    asked = []
    assert _at(g, "2026-04-10T00:00:00Z", [r],
               revocation_checker=lambda gid, at: asked.append(gid) or True) == LAPSED
    assert asked == []     # the lapse is decided first; the checker is not consulted


def test_grant_stands_until_tells_the_grantor_when_to_renew_by():
    g = _grant()
    utc = timezone.utc
    assert grant_stands_until(g, [], at="2026-04-01T12:00:00Z") == datetime(2026, 4, 2, 1, tzinfo=utc)
    assert grant_stands_until(g, None, at="2026-04-01T12:00:00Z") == datetime(2026, 4, 2, 1, tzinfo=utc)
    r = renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z")
    assert grant_stands_until(g, [r], at="2026-04-01T22:59:59Z") == datetime(2026, 4, 2, 1, tzinfo=utc)
    assert grant_stands_until(g, [r], at="2026-04-01T23:00:00Z") == datetime(2026, 4, 3, 0, tzinfo=utc)
    end = renew_grant(P, g, renewed_at="2026-06-30T12:00:00Z")
    assert grant_stands_until(g, [end], at="2026-06-30T12:00:00Z") == \
        datetime(2026, 6, 30, 23, 59, 59, tzinfo=utc)                 # never past not_after
    assert grant_stands_until(_grant(renewal=None), [], at="2026-04-01T12:00:00Z") == \
        datetime(2026, 6, 30, 23, 59, 59, tzinfo=utc)
    assert grant_stands_until(g, [r], at="yesterday") is None
    assert grant_stands_until({**g, "human_summary": "Buy anything."}, [r], at="2026-04-02T00:00:00Z") is None
    assert grant_stands_until("grant", [r], at="2026-04-02T00:00:00Z") is None


def test_grant_stands_until_agrees_with_the_verifier():
    g = _grant()
    renewals = [renew_grant(P, g, renewed_at="2026-04-01T23:00:00Z"),
                renew_grant(P, g, renewed_at="2026-04-04T00:00:00Z")]
    for when in ("2026-04-01T12:00:00Z", "2026-04-02T12:00:00Z", "2026-04-03T00:00:00Z",
                 "2026-04-03T00:00:01Z", "2026-04-03T12:00:00Z", "2026-04-04T12:00:00Z",
                 "2026-04-05T01:00:00Z", "2026-04-05T01:00:01Z"):
        moment = datetime.fromisoformat(when.replace("Z", "+00:00"))
        stands = moment <= grant_stands_until(g, renewals, at=when)
        assert (_at(g, when, renewals) == (SATISFIED, "ok")) is stands, when


def test_the_end_of_the_calendar_is_not_an_error():
    g = _grant(not_before="9990-01-01T00:00:00Z", not_after="9999-12-31T23:59:59Z",
               renewal=renewal_terms(10**9, 10**9))
    assert _at(g, "9999-06-01T00:00:00Z") == (SATISFIED, "ok")
    assert grant_stands_until(g, [], at="9999-06-01T00:00:00Z") == \
        datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
    r = renew_grant(P, g, renewed_at="9999-06-01T00:00:00Z")
    assert r["valid_until"] == "9999-12-31T23:59:59Z" and verify_renewal(r, g).ok
    assert _at(g, "9999-12-01T00:00:00Z", [r]) == (SATISFIED, "ok")


# ── CHAIN ─────────────────────────────────────────────────────────────


def _delegation(child_terms=None):
    parent = _grant()
    child = _grant(A, B, parent_grant_id=parent["grant_id"], renewal=child_terms,
                   human_summary="Sub: <=$30 each.",
                   stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000})
    return parent, child, {parent["grant_id"]: parent, child["grant_id"]: child}


def _receipt(leaf, issuer, issued_at):
    return {"issuer_did": issuer.did, "issued_at": issued_at,
            "authority_chain": [leaf["grant_id"]], "action": BUY}


def test_an_ancestor_that_lapsed_stops_the_chain():
    parent, child, grants = _delegation()
    assert verify_authority_chain(_receipt(child, B, "2026-04-01T12:00:00Z"), grants).ok
    lapsed = verify_authority_chain(_receipt(child, B, "2026-04-02T12:00:00Z"), grants)
    assert (lapsed.status, lapsed.reason) == LAPSED
    assert lapsed.detail.startswith("ancestor grant: ")
    r = renew_grant(P, parent, renewed_at="2026-04-01T23:00:00Z")
    assert verify_authority_chain(_receipt(child, B, "2026-04-02T12:00:00Z"), grants, renewals=[r]).ok


def test_a_delegate_cannot_renew_the_grant_above_it():
    parent, child, grants = _delegation()
    r = renew_grant(P, parent, renewed_at="2026-04-01T23:00:00Z")
    receipt = _receipt(child, B, "2026-04-02T12:00:00Z")
    for forged in (_resign(A, r), _resign(A, {**r, "grantor_did": A.did}),
                   _resign(B, {**r, "grantor_did": B.did})):
        verdict = verify_authority_chain(receipt, grants, renewals=[forged])
        assert (verdict.status, verdict.reason) == LAPSED


def test_each_link_with_terms_needs_its_own_grantors_renewal():
    parent, child, grants = _delegation(child_terms=renewal_terms(DAY, HOUR))
    rp = renew_grant(P, parent, renewed_at="2026-04-01T23:00:00Z")
    rc = renew_grant(A, child, renewed_at="2026-04-01T23:30:00Z")
    receipt = _receipt(child, B, "2026-04-02T12:00:00Z")
    assert verify_authority_chain(receipt, grants, renewals=[rp, rc]).ok
    assert verify_authority_chain(receipt, grants, renewals=(rc, rp)).ok
    for held in ([rp], [rc], []):
        verdict = verify_authority_chain(receipt, grants, renewals=held)
        assert (verdict.status, verdict.reason) == LAPSED
    # The parent's grantor cannot renew the child for the agent in the middle.
    by_root = _resign(P, {**rc, "grantor_did": P.did})
    assert verify_renewal(by_root, child).reason == "renewal_grant_mismatch"
    assert not verify_authority_chain(receipt, grants, renewals=[rp, by_root]).ok


def test_a_child_may_add_terms_its_parent_does_not_have():
    parent = _grant(renewal=None)
    child = _grant(A, B, parent_grant_id=parent["grant_id"], renewal=renewal_terms(HOUR),
                   human_summary="Sub, renewed hourly.",
                   stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000})
    grants = {parent["grant_id"]: parent, child["grant_id"]: child}
    assert verify_authority_chain(_receipt(child, B, "2026-04-01T00:30:00Z"), grants).ok
    lapsed = verify_authority_chain(_receipt(child, B, "2026-04-01T02:00:00Z"), grants)
    assert (lapsed.status, lapsed.reason) == LAPSED
    assert verify_authority_chain(_receipt(parent, A, "2026-04-01T02:00:00Z"), grants).ok


def test_malformed_terms_on_an_ancestor_refuse_the_chain():
    parent = _with_terms("daily")
    child = _grant(A, B, parent_grant_id=parent["grant_id"], renewal=None,
                   human_summary="Sub: <=$30 each.",
                   stateless={"amount_currency": "USD", "amount_cents_per_action_max": 3000})
    grants = {parent["grant_id"]: parent, child["grant_id"]: child}
    verdict = verify_authority_chain(_receipt(child, B, "2026-04-01T12:00:00Z"), grants)
    assert (verdict.status, verdict.reason) == (VIOLATED, "renewal_terms_malformed")


def test_the_trace_shows_which_grant_lapsed():
    parent, child, grants = _delegation()
    trace = verify_authority_chain_trace(_receipt(child, B, "2026-04-02T12:00:00Z"), grants)
    assert (trace.aggregate.status, trace.aggregate.reason) == LAPSED
    assert trace.aggregate == verify_authority_chain(_receipt(child, B, "2026-04-02T12:00:00Z"), grants)


# ── HELD ──────────────────────────────────────────────────────────────


def test_renewals_are_held_as_a_list_a_mapping_or_one_object_never_text():
    g, r = _renewed()
    when = "2026-04-02T12:00:00Z"
    for held in ([r], (r,), {r["grant_id"]: r}, {"anything": r}, {"k": [r]}, r, {"k": r}.values()):
        assert _at(g, when, held) == (SATISFIED, "ok")
    for one_shot in (iter([r]), (x for x in [r])):
        with pytest.raises(TypeError, match="one-shot iterator"):
            _at(g, when, one_shot)
        with pytest.raises(TypeError, match="one-shot iterator"):
            grant_stands_until(g, one_shot, at=when)
    for none in (None, [], {}, ()):
        assert _at(g, when, none) == LAPSED
    for text in ("renewals", b"renewals", bytearray(b"renewals")):
        with pytest.raises(TypeError, match="not text"):
            _at(g, when, text)
        with pytest.raises(TypeError, match="not text"):
            verify_authority_chain(_receipt(g, A, when), {g["grant_id"]: g}, renewals=text)
        with pytest.raises(TypeError, match="not text"):
            grant_stands_until(g, text, at=when)


def test_many_renewals_for_other_grants_do_not_get_in_the_way():
    g, r = _renewed()
    others = []
    for i in range(40):
        other = _grant(human_summary=f"Grant {i}, renewed daily.")
        others.append(renew_grant(P, other, renewed_at="2026-04-01T23:00:00Z"))
    assert _at(g, "2026-04-02T12:00:00Z", [*others, r, *others]) == (SATISFIED, "ok")
    assert _at(g, "2026-04-02T12:00:00Z", others) == LAPSED


# ── BRIDGE ────────────────────────────────────────────────────────────


def test_the_arp_bridge_enforces_renewal():
    dat = _grant()
    granted = issue_receipt(P, principal_did=P.did, action=build_action(
        category="authority_granted", human_summary="Granted.", machine_payload=dat_grant_payload(dat)))

    def acted(issued_at):
        return issue_receipt(A, principal_did=P.did, issued_at=issued_at, action=build_action(
            category="purchase", human_summary="tickets", amount_cents=2500, currency="USD",
            granted_by_receipt_id=granted["receipt_id"]))

    def check(issued_at, **options):
        return arp_verify_authority_chain(
            acted(issued_at), {granted["receipt_id"]: granted}, dats={dat["grant_id"]: dat},
            dat_verifier=make_dat_verifier(**options))

    assert check("2026-04-01T12:00:00Z").ok
    lapsed = check("2026-04-02T12:00:00Z")
    assert not lapsed.ok and lapsed.detail == "indeterminate:renewal_unknown"
    r = renew_grant(P, dat, renewed_at="2026-04-01T23:00:00Z")
    assert check("2026-04-02T12:00:00Z", renewals=[r]).ok
    assert not check("2026-04-02T12:00:00Z", renewals=[_resign(X, r)]).ok
    with pytest.raises(TypeError, match="not text"):
        make_dat_verifier(renewals="renewals")


# ── HOSTILE ───────────────────────────────────────────────────────────


def test_junk_renewals_are_a_verdict_not_an_error():
    g, r = _renewed()
    junk = [None, "renewed", 7, 1.5, [], {}, {"version": RENEWAL_VERSION}, {**r, "signature": 7},
            {**r, "grant_id": ["x"]}, {**r, "renewed_at": None}, {**r, "valid_until": 20260402},
            {**r, "grantor_did": {"did": P.did}}, {**r, "extra": 1},
            {k: v for k, v in r.items() if k != "signature"}]
    for one in junk:
        verdict = verify_renewal(one, g)
        assert (verdict.status, verdict.reason) == (VIOLATED, "renewal_malformed"), one
        assert _at(g, "2026-04-02T12:00:00Z", [one]) == LAPSED
    for bad_time in ("2026-04-01", "2026-04-01T23:00:00", "2026-04-01 23:00:00Z", "", "9999-12-31T23:59:59-01:00"):
        assert verify_renewal(_resign(P, {**r, "renewed_at": bad_time}), g).reason == "renewal_malformed"
        assert verify_renewal(_resign(P, {**r, "valid_until": bad_time}), g).reason == "renewal_malformed"
    for bad_sig in ("", "AA==", "not base64!", "A" * 5000):
        assert verify_renewal({**r, "signature": bad_sig}, g).reason == "renewal_bad_signature"
    assert _at(g, "2026-04-02T12:00:00Z", [*junk, r, *junk]) == (SATISFIED, "ok")
    assert _at(g, "2026-04-10T12:00:00Z", junk) == LAPSED


def test_junk_grants_are_a_verdict_not_an_error():
    _g, r = _renewed()
    for junk in (None, "grant", [], {}, {"grant_id": "x"}):
        verdict = verify_renewal(r, junk)
        assert (verdict.status, verdict.reason) == (VIOLATED, "malformed")
        assert grant_stands_until(junk, [r], at="2026-04-02T00:00:00Z") is None


def test_verifying_changes_nothing_it_was_given():
    g, r = _renewed()
    grant_before, renewal_before = copy.deepcopy(g), copy.deepcopy(r)
    held = [r, {"junk": 1}]
    verify_renewal(r, g)
    _at(g, "2026-04-02T12:00:00Z", held)
    grant_stands_until(g, held, at="2026-04-02T12:00:00Z")
    assert g == grant_before and r == renewal_before and held == [renewal_before, {"junk": 1}]


# ── UNTOUCHED ─────────────────────────────────────────────────────────


def test_a_grant_without_terms_is_the_same_grant_as_before():
    with_none = _grant(renewal=None)
    plain = sign_grant(P, build_grant(
        grantee_did=A.did, action_categories=["purchase"],
        human_summary="Buy tickets, <=$50 each, renewed daily.",
        stateless={"amount_currency": "USD", "amount_cents_per_action_max": 5000}, **WINDOW))
    assert with_none == plain and "extensions" not in plain
    _g, r = _renewed()
    for held in (None, [], [r], [{"junk": 1}]):
        verdict = verify_grant(plain, BUY, "2026-06-01T00:00:00Z", agent_did=A.did, renewals=held)
        assert verdict == verify_grant(plain, BUY, "2026-06-01T00:00:00Z", agent_did=A.did)
        assert verdict.ok


def test_the_main_corpus_has_no_grant_with_terms():
    main = pathlib.Path(__file__).parent.parent / "vectors" / "dat" / "0.1"
    assert RENEWAL_EXTENSION_KEY not in "".join(p.read_text() for p in main.glob("*.json"))
