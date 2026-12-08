"""Optional post-quantum signatures on grants (SPEC §8.1).

A grant keeps its Ed25519 ``signature`` and MAY carry one or more ML-DSA
(FIPS 204) signatures next to it, in a container stored under one key of the
grant's ``extensions`` object::

    "extensions": {
      "stellarminds.ai.hybrid_signatures": {
        "v": 1,
        "signatures": [
          {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
        ]
      }
    }

``extensions`` is part of the signed envelope, so the Ed25519 signature covers
the whole container, and the grant stays a valid ``dat/0.1`` grant for a
verifier that has never heard of it.

This module is the only place ``sm_dat`` touches the hybrid profile. The profile
itself (container layout, signing input, policies, key binding) is implemented by
the ``sm-signing`` package, installed by the ``pq`` extra
(``pip install 'sm-dat[pq]'``). It is imported lazily, inside the functions that
need it: importing ``sm_dat``, and issuing or verifying a grant that has no
container, never imports it (unless a binding store is given, whose pins also
govern a grant without a container). Without it a container cannot be checked,
which is reported as ``not-checked`` / ``backend-unavailable``, never as verified.

**A key is trusted for one grantor.** The verifier's resolver is asked
``(grantor_did, alg, kid)``, with the ``grantor_did`` of the grant being checked,
and a pin is looked up under that ``grantor_did``. A key the verifier holds for
another grantor is not a trusted key for this one. ``pq-required`` counts only a
key the verifier trusts (resolver or pin): a signature that verifies under
nothing but the grant's own ``pub`` is ``not-checked`` / ``key-untrusted`` there,
because whoever can forge the Ed25519 signature can put a key of their own in
``pub``. Under ``auto`` the same holds as soon as the verifier supplies a
resolver; the grant is then accepted on its Ed25519 signature, as one without a
container would be, and is never reported as post-quantum verified.

**A pin is only ever written for a trusted key.** With ``pq_pin_new`` a key is
pinned only if the resolver returned it, or, with ``pq_trust_inline_pub``, if
the grant's own ``pub`` carried it (trust on first use); under every policy, and
only after the whole verification is ``SATISFIED``.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

from sm_arp import pubkey_from_did

if TYPE_CHECKING:
    from sm_signing import BindingStore, PinnedBinding, SigAlg, Signer

#: The ``extensions`` key that holds the hybrid container.
PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"

#: Identifier of the hybrid profile the container follows. The post-quantum
#: signing input is this identifier, one zero byte, then the grant's canonical
#: bytes (see :func:`sm_dat.pq_signing_input`).
PQ_PROFILE = "sm-signing/hybrid/v1"

#: Verification policies. ``auto`` is the default.
PQ_POLICIES = ("classical", "auto", "pq-required")

#: ``Verdict.pq_status`` values. ``not-checked`` is never ``verified``.
PQ_VERIFIED = "verified"
PQ_FAILED = "failed"
PQ_NOT_CHECKED = "not-checked"
PQ_STATUSES = (PQ_VERIFIED, PQ_FAILED, PQ_NOT_CHECKED)

#: ``Verdict.pq_reason`` when the post-quantum check did not run at all:
#: verification stopped before it (a malformed or self-issued grant, a bad
#: Ed25519 signature), or nothing was verified.
PQ_NOT_EVALUATED = "not-evaluated"

#: ``Verdict.pq_key_source`` values: where the ML-DSA key behind ``pq_status``
#: came from. ``resolver``: the verifier's key resolver returned it. ``pinned``:
#: it is the key pinned for the grantor in the binding store. ``inline``: only
#: the grant's own ``pub`` vouches for it.
PQ_KEY_RESOLVER = "resolver"
PQ_KEY_PINNED = "pinned"
PQ_KEY_INLINE = "inline"
PQ_KEY_SOURCES = (PQ_KEY_RESOLVER, PQ_KEY_PINNED, PQ_KEY_INLINE)

#: The ``Verdict.reason`` of a grant rejected because of its post-quantum
#: signature (``Verdict.pq_reason`` says why). The same name as the failure
#: stage of the receipt verifier in ``sm-arp``.
PQ_SIGNATURE_REASON = "pq_signature"

#: ``resolver(grantor_did, alg, kid) -> bytes | None``: the raw ML-DSA public key
#: the verifier trusts **for that grantor**, or ``None`` when it holds none.
#:
#: ``grantor_did`` is the Ed25519 ``did:key`` that signed the grant being checked
#: (the grant itself, or an ancestor in a delegation chain, each with its own
#: grantor). ``alg`` and ``kid`` are those of the container entry, as plain
#: strings. A resolver must never answer for one grantor with a key it holds for
#: another, or any party whose key the verifier holds could sign as any other.
#:
#: It is asked for every container entry, with or without ``pub``, and a key it
#: returns is the key that is used: it is checked against ``kid``, and an entry
#: whose ``pub`` is a different key fails (``key-conflict``). When it returns
#: ``None``, the entry's own ``pub`` is not trusted in its place: the entry is
#: ``not-checked`` / ``key-untrusted`` (rejected under ``pq-required``, left to
#: the Ed25519 signature under ``auto``) unless ``pq_trust_inline_pub`` is set.
#: A resolver that holds a key for the grantor and is asked about another
#: ``kid`` should return the grantor's key all the same: the entry then fails
#: (``kid-mismatch``) and the grant is rejected under ``auto`` too. If it raises,
#: or returns anything but key bytes or ``None``, the grant is rejected
#: (``resolver-error``).
#:
#: ``pq_trust_inline_pub=True`` together with a resolver needs a resolver marked
#: issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`): one built by
#: :func:`pq_issuer_key_resolver`, or one the caller has marked after making sure
#: it never returns ``None`` for a grantor it holds keys for. A resolver that
#: answers ``None`` for an enrolled grantor's unknown ``kid`` cannot be told apart
#: from one that has never heard of the grantor, and trust on first use would
#: then let the grant's own ``pub`` stand in for the enrolled key.
PQKeyResolver = Callable[[str, str, str], bytes | None]

#: The attribute that marks a key resolver as issuer-aware. Set to ``True`` by
#: :func:`pq_issuer_key_resolver` on what it returns; a caller may set it on a
#: resolver of their own that follows the same rule. Trust on first use
#: (``pq_trust_inline_pub=True``) together with a resolver is refused unless the
#: resolver carries it.
PQ_ISSUER_AWARE_MARKER = "__sm_pq_issuer_aware__"

#: Bounds on the map given to :func:`pq_issuer_key_resolver`.
MAX_TRUSTED_GRANTORS = 10_000
MAX_KEYS_PER_GRANTOR = 16
MAX_PUB_CHARS = 8_192

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-dat[pq]'"

#: The longest ``grantor_did`` this module hands to anything that decodes it. The
#: canonical Ed25519 ``did:key`` is 56 characters; the profile's own bound is 64.
MAX_GRANTOR_DID_CHARS = 64


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


class PQStoreUnavailable(RuntimeError):
    """The verifier's binding store raised while it was read or written.

    It says the store is unavailable, which is not a property of the grant, so
    it propagates out of every verify function instead of becoming a verdict.
    The store's own exception is the ``__cause__``.
    """


class _GuardedStore:
    """The verifier's store (or the pin stage in front of it), with every
    failure other than a pin conflict turned into :class:`PQStoreUnavailable`.
    The chain walk turns unexpected errors into ``malformed_grant`` verdicts; this
    is how a store outage is told apart from a malformed grant there."""

    def __init__(self, store: Any) -> None:
        self._store = store

    def get(self, subject: str) -> Any:
        try:
            return self._store.get(subject)
        except Exception as exc:  # noqa: BLE001 - re-raised, typed
            raise PQStoreUnavailable(f"binding store get() failed: {type(exc).__name__}") from exc

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        from sm_signing import BindingConflict

        try:
            return self._store.pin(subject, alg, kid, pub=pub)
        except BindingConflict:
            raise
        except Exception as exc:  # noqa: BLE001 - re-raised, typed
            raise PQStoreUnavailable(f"binding store pin() failed: {type(exc).__name__}") from exc


@dataclass(frozen=True)
class PQCheck:
    """What the container establishes for a grant whose Ed25519 signature verified."""

    #: The decision under the policy (the Ed25519 signature is already known good).
    accepted: bool
    #: The grant carries the container.
    present: bool
    #: ``verified`` / ``failed`` / ``not-checked``.
    status: str
    #: Why ``status`` is what it is.
    reason: str
    #: One sentence for a human.
    detail: str
    #: ``resolver`` / ``pinned`` / ``inline``; ``None`` when no key was used.
    key_source: str | None = None
    #: The binding store held a pin for the grantor, so a verified signature from
    #: the pinned key was required, under ``auto`` as well.
    pin_required: bool = False


def check_policy(policy: object) -> str:
    """Return ``policy`` if it names a policy; raise ``ValueError`` otherwise.

    A policy is the verifier's choice, never the grant's, and an unknown name is
    a programming error: it must not silently select a weaker policy.
    """
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    return policy


def pq_available() -> bool:
    """Whether the hybrid profile implementation (the ``pq`` extra) can be imported.

    ``True`` does not promise that ML-DSA itself is usable: that also needs a
    build of the cryptography library with ML-DSA support, which the extra requires. A
    container whose signature cannot be computed for that reason is reported as
    ``not-checked`` / ``backend-unavailable``. An installed ``sm-signing`` older
    than the version the extra requires does not count.
    """
    return _load_verify_hybrid() is not None


def _load_verify_hybrid() -> Callable[..., Any] | None:
    """``sm_signing.verify_hybrid``, or ``None`` when the ``pq`` extra is missing.

    ``KeySource`` is imported with it on purpose: it exists only in the releases
    that apply the trusted-key rule of ``pq-required``, never pin implicitly and
    bound their input. An older install is treated as absent instead of being
    asked to enforce rules it does not have.
    """
    try:
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        return None
    return cast(Callable[..., Any], verify_hybrid)


def _require_implementation(what: str) -> None:
    """Raise :class:`PQUnavailableError` unless the profile implementation is
    installed. Issuing is gated on the same probe as verifying, so an issuer
    cannot produce grants it could not check itself."""
    if _load_verify_hybrid() is None:
        raise PQUnavailableError(f"{what} needs the hybrid profile implementation; {_INSTALL_HINT}")


def canonical_grantor(subject: object) -> bool:
    """Whether ``subject`` is an Ed25519 ``did:key`` this module may decode: a
    string of at most :data:`MAX_GRANTOR_DID_CHARS` characters that names a key.
    The length is checked before anything is decoded."""
    if not isinstance(subject, str) or len(subject) > MAX_GRANTOR_DID_CHARS:
        return False
    try:
        pubkey_from_did(subject)
    except Exception:  # noqa: BLE001 - any failure means "not a key"
        return False
    return True


def is_issuer_aware(resolver: object) -> bool:
    """Whether ``resolver`` carries :data:`PQ_ISSUER_AWARE_MARKER` set to ``True``."""
    return getattr(resolver, PQ_ISSUER_AWARE_MARKER, False) is True


def pq_issuer_key_resolver(trusted: Mapping[str, Iterable[str]]) -> PQKeyResolver:
    """A :data:`PQKeyResolver` over ``trusted``: for each grantor (an Ed25519
    ``did:key``), the ML-DSA public keys the verifier trusts **for that grantor**,
    each written as a container's ``pub`` member is (multibase base58btc of
    ``multicodec || raw public key``).

    It returns a key only for the grantor it is listed under. Asked about a
    ``kid`` it does not hold for a listed grantor, it returns one of that
    grantor's keys (one of the same suite if there is one), so the entry fails
    (``kid-mismatch``) and the grant is rejected under ``auto`` as well: an
    enrolled grantor never gets ``None``, so ``pq_trust_inline_pub`` can never
    put a key the grant carries in place of the enrolled one. Asked about a
    grantor it lists no key for, it returns ``None``.

    What it returns is marked issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`), so it
    may be combined with ``pq_trust_inline_pub=True`` (trust on first use for
    grantors it does not list).

    Raises ``TypeError`` / ``ValueError`` for a map that is not of this shape (a
    grantor that is not an Ed25519 ``did:key``, a key that is not a multibase
    ML-DSA public key, more than :data:`MAX_TRUSTED_GRANTORS` grantors or
    :data:`MAX_KEYS_PER_GRANTOR` keys for one), and :class:`PQUnavailableError`
    without the ``pq`` extra.
    """
    try:
        from sm_signing import SigningError, key_id, multikey_decode
    except ImportError as exc:
        raise PQUnavailableError(f"a resolver over ML-DSA public keys needs the hybrid profile; {_INSTALL_HINT}") from exc
    if not isinstance(trusted, Mapping):
        raise TypeError("trusted keys must be a mapping: grantor did:key -> list of multibase public keys")
    if len(trusted) > MAX_TRUSTED_GRANTORS:
        raise ValueError(f"more than {MAX_TRUSTED_GRANTORS} grantors")
    held: dict[str, dict[tuple[str, str], bytes]] = {}
    for grantor, keys in trusted.items():
        if not canonical_grantor(grantor):
            raise ValueError("a grantor is not an Ed25519 did:key")
        if isinstance(keys, str | bytes) or not isinstance(keys, Iterable):
            raise TypeError(f"the keys of {grantor} must be a list of multibase public keys")
        listed = list(keys)
        if len(listed) > MAX_KEYS_PER_GRANTOR:
            raise ValueError(f"more than {MAX_KEYS_PER_GRANTOR} keys for {grantor}")
        for encoded in listed:
            if not isinstance(encoded, str) or len(encoded) > MAX_PUB_CHARS:
                raise ValueError(f"a key of {grantor} is not a multibase ML-DSA public key")
            try:
                alg, raw = multikey_decode(encoded)
            except (ValueError, SigningError) as exc:
                raise ValueError(f"a key of {grantor} is not a multibase ML-DSA public key: {exc}") from exc
            if not alg.is_post_quantum:
                raise ValueError(f"a key of {grantor} is an {alg} key, not an ML-DSA public key")
            held.setdefault(grantor, {})[(str(alg), str(key_id(raw)))] = bytes(raw)

    def resolve(grantor_did: str, alg: str, kid: str) -> bytes | None:
        keys = held.get(grantor_did)
        if not keys:
            return None
        found = keys.get((str(alg), kid))
        if found is not None:
            return found
        same_suite = [k for (a, _), k in keys.items() if a == str(alg)]
        return same_suite[0] if same_suite else next(iter(keys.values()))

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


def find_container(grant: object) -> tuple[bool, Any]:
    """``(present, value)`` for the hybrid container of ``grant``.

    ``present`` is true when ``extensions`` is an object that has the
    :data:`PQ_EXTENSION_KEY` member, whatever its value. An ``extensions`` member
    that is not an object carries no container. Never raises.
    """
    if not isinstance(grant, dict):
        return False, None
    extensions = grant.get("extensions")
    if not isinstance(extensions, dict) or PQ_EXTENSION_KEY not in extensions:
        return False, None
    return True, extensions[PQ_EXTENSION_KEY]


def sign_container(
    signers: Signer | Sequence[Signer],
    canonical_for: Callable[[dict[str, Any]], bytes],
    prepared: dict[str, Any],
) -> dict[str, Any]:
    """Fill the ``sig`` of every entry of ``prepared`` (from :func:`prepare`).

    ``canonical_for(container)`` returns the grant's canonical bytes with
    ``container`` embedded and without the Ed25519 ``signature``.
    """
    _require_implementation("issuing a hybrid grant")
    from sm_signing import complete_container

    completed: dict[str, Any] = complete_container(prepared, signers, canonical_for(prepared))
    return completed


def prepare(signers: Signer | Sequence[Signer], *, include_pub: bool) -> dict[str, Any]:
    """The container for ``signers`` with ``alg``, ``kid`` (and ``pub``) but no ``sig``."""
    _require_implementation("issuing a hybrid grant")
    from sm_signing import prepare_container

    prepared: dict[str, Any] = prepare_container(signers, include_pub=include_pub)
    return prepared


def signing_input(container: Any, canonical_for: Callable[[dict[str, Any]], bytes]) -> bytes:
    """The exact bytes an ML-DSA key signs for a grant that carries ``container``."""
    _require_implementation("computing the post-quantum signing input")
    from sm_signing import hybrid_signing_input, strip_signatures

    message: bytes = hybrid_signing_input(canonical_for(strip_signatures(container)))
    return message


#: Held by :meth:`PinStage.commit` across its read and write passes.
_COMMIT_LOCK = threading.RLock()


class PinStage:
    """A binding store that holds new pins back until the verdict is in.

    Reads go through to the verifier's store. A pin requested during a
    verification (``pq_pin_new``) is recorded here instead of being written, and
    is visible to the rest of that verification: a second grant of the same
    grantor in one chain is then held to the staged key. :meth:`commit` writes the
    staged pins, and is called only after the whole verification is
    ``SATISFIED``. A grant rejected or left ``INDETERMINATE``, at whatever step,
    leaves the verifier's store as it was.
    """

    def __init__(self, store: BindingStore) -> None:
        self._store = store
        self._staged: dict[str, PinnedBinding] = {}

    def get(self, subject: str) -> PinnedBinding | None:
        staged = self._staged.get(subject)
        return staged if staged is not None else self._store.get(subject)

    def pin(self, subject: str, alg: SigAlg, kid: str, *, pub: str | None = None) -> PinnedBinding:
        # Only the profile implementation calls this, so it is importable here.
        from sm_signing import BindingConflict, PinnedBinding

        existing = self.get(subject)
        if existing is not None:
            if (existing.alg, existing.kid) == (alg, kid):
                return existing
            raise BindingConflict(
                f"{subject} is already pinned to {existing.alg} {existing.kid}; refusing {alg} {kid}"
            )
        binding = PinnedBinding(subject=subject, alg=alg, kid=kid, first_seen=time.time(), pub=pub)
        self._staged[subject] = binding
        return binding

    @property
    def pending(self) -> bool:
        """Whether any pin is waiting to be written."""
        return bool(self._staged)

    def discard(self) -> None:
        """Drop every staged pin without writing it."""
        self._staged = {}

    def commit(self) -> str | None:
        """Write the staged pins to the verifier's store, all of them or none.

        Returns ``None`` when every pin was written, otherwise the reason they
        were refused: another verification pinned a different key for one of the
        grantors in the meantime. Every staged grantor is read before anything is
        written, so a conflict writes nothing, and the read and write passes run
        under one lock shared by every commit in this process, so two
        verifications by this library cannot interleave between them. Each write
        is also the store's own atomic compare-and-set.

        The binding-store interface has no transaction and no delete. A store that
        other code writes to directly can therefore still pin a conflicting key
        between the two passes; then the commit stops at that grantor, returns the
        conflict, and pins already written for earlier grantors stay (each one a
        key this verification verified). A deployment where that matters gives
        the store a single writer, or serialises its own writers with this one.
        """
        from sm_signing import BindingConflict

        staged, self._staged = self._staged, {}
        with _COMMIT_LOCK:
            for subject, binding in staged.items():
                current = self._store.get(subject)
                if current is not None and (current.alg, current.kid) != (binding.alg, binding.kid):
                    return (
                        f"{subject} was pinned to {current.alg} {current.kid} while this "
                        f"grant was being verified; refusing {binding.alg} {binding.kid}"
                    )
            for subject, binding in staged.items():
                try:
                    written = self._store.pin(subject, binding.alg, binding.kid, pub=binding.pub)
                except BindingConflict as exc:
                    return str(exc)
                if (written.alg, written.kid) != (binding.alg, binding.kid):
                    return f"{subject} is pinned to {written.alg} {written.kid}; refusing {binding.alg} {binding.kid}"
        return None


def _require_issuer_aware(resolver: object, trust_inline_pub: object) -> None:
    """Raise ``ValueError`` when ``trust_inline_pub`` is truthy and ``resolver`` is
    given but not marked issuer-aware. Any truthy switch counts as trust here, so a
    switch that is not a ``bool`` cannot slip past this check."""
    if trust_inline_pub and resolver is not None and not is_issuer_aware(resolver):
        raise ValueError(
            "pq_trust_inline_pub=True with a pq_key_resolver needs an issuer-aware resolver: build it with "
            f"sm_dat.pq_issuer_key_resolver(...), or set {PQ_ISSUER_AWARE_MARKER} = True on a resolver that "
            "never returns None for a grantor it holds keys for"
        )


def check_pq_args(
    pq_policy: object,
    pq_key_resolver: object,
    pq_binding_store: object,
    pq_trust_inline_pub: object,
    pq_pin_new: object,
) -> None:
    """Reject post-quantum arguments that are programming errors. They raise
    instead of returning a verdict: an unknown policy must not silently select a
    weaker one, and a switch that widens what is trusted or writes a pin must be
    an actual ``bool``, not something truthy."""
    check_policy(pq_policy)
    _require_issuer_aware(pq_key_resolver, pq_trust_inline_pub)
    for name, value in (("pq_trust_inline_pub", pq_trust_inline_pub), ("pq_pin_new", pq_pin_new)):
        if not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
    if pq_pin_new and pq_binding_store is None:
        raise ValueError("pq_pin_new needs pq_binding_store: there is nowhere to pin a key")
    if pq_policy == "classical":
        for name, value in (("pq_trust_inline_pub", pq_trust_inline_pub), ("pq_pin_new", pq_pin_new)):
            if value:
                raise ValueError(f"{name} has no effect under pq_policy='classical'")
    if pq_key_resolver is not None and not callable(pq_key_resolver):
        raise TypeError("pq_key_resolver must be callable: (grantor_did, alg, kid) -> public key bytes or None")
    if pq_binding_store is not None and not (
        callable(getattr(pq_binding_store, "get", None)) and callable(getattr(pq_binding_store, "pin", None))
    ):
        raise TypeError("pq_binding_store must provide get(subject) and pin(subject, alg, kid, *, pub=None)")


@dataclass
class PQContext:
    """The post-quantum arguments of one verification, validated once and handed
    unchanged to every signature check it makes: the grant, each ancestor in its
    delegation chain, and each grant of a multi-grant ``authority_chain``. No
    nested check builds its own, so none can fall back to the defaults."""

    policy: str = "auto"
    resolver: PQKeyResolver | None = None
    #: What the checks read pins from: the caller's store, or, with
    #: ``pq_pin_new``, the stage in front of it.
    store: BindingStore | None = None
    trust_inline_pub: bool = False
    #: Set with ``pq_pin_new``. Pins requested along the way wait here.
    stage: PinStage | None = None
    #: Every grant whose signatures were checked, in order.
    reports: list[Any] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Built directly, the context gets the checks :meth:`of` makes on the same
        # values: a caller mistake raises, it never selects a weaker check.
        check_policy(self.policy)
        _require_issuer_aware(self.resolver, self.trust_inline_pub)
        if not isinstance(self.trust_inline_pub, bool):
            raise TypeError(f"trust_inline_pub must be a bool, got {type(self.trust_inline_pub).__name__}")
        if self.policy == "classical" and self.trust_inline_pub:
            raise ValueError("trust_inline_pub has no effect under policy 'classical'")
        if self.resolver is not None and not callable(self.resolver):
            raise TypeError("resolver must be callable: (grantor_did, alg, kid) -> public key bytes or None")
        for name, value in (("store", self.store), ("stage", self.stage)):
            if value is not None and not (
                callable(getattr(value, "get", None)) and callable(getattr(value, "pin", None))
            ):
                raise TypeError(f"{name} must provide get(subject) and pin(subject, alg, kid, *, pub=None)")

    @classmethod
    def of(
        cls,
        pq_policy: str = "auto",
        pq_key_resolver: PQKeyResolver | None = None,
        pq_binding_store: BindingStore | None = None,
        pq_trust_inline_pub: bool = False,
        pq_pin_new: bool = False,
    ) -> PQContext:
        check_pq_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
        stage = (
            PinStage(cast("BindingStore", _GuardedStore(pq_binding_store)))
            if pq_pin_new and pq_binding_store is not None
            else None
        )
        inner = stage if stage is not None else pq_binding_store
        store = cast("BindingStore | None", _GuardedStore(inner)) if inner is not None else None
        return cls(pq_policy, pq_key_resolver, store, pq_trust_inline_pub, stage)

    def commit(self, accepted: bool) -> str | None:
        """Write staged pins if ``accepted`` (the whole verification is
        ``SATISFIED``), else drop them. Returns a conflict reason, or ``None``."""
        if self.stage is None:
            return None
        if not accepted:
            self.stage.discard()
            return None
        return self.stage.commit()


def _resolver_for_grantor(
    resolver: PQKeyResolver | None, grantor_did: str
) -> Callable[[Any, str], bytes | None] | None:
    """The verifier's resolver, narrowed to one grantor.

    The profile implementation asks ``(alg, kid)``. What it is given is a closure
    over the ``grantor_did`` of the grant being checked, so the verifier's
    resolver always answers the question "is this the key of *this* grantor".
    """
    if resolver is None:
        return None

    def resolve(alg: Any, kid: str) -> bytes | None:
        return resolver(grantor_did, str(alg), kid)

    return resolve


def _check_without_implementation(
    present: bool, *, required: bool, binding_store: BindingStore | None, subject: str
) -> PQCheck:
    """The verdict of a verifier that has no profile implementation. Nothing in
    the container is examined.

    A binding store is still honoured as far as it can be: a pin is a commitment
    that a signature from the pinned key verifies, and that cannot be established
    here, so a grant from a pinned grantor is rejected under ``auto`` too. Accepting
    it as "not checked" would let a missing dependency silently undo the pin.
    """
    status, reason = PQ_NOT_CHECKED, "backend-unavailable" if present else "no-container"
    detail = (
        f"the post-quantum container was not checked; {_INSTALL_HINT}"
        if present
        else "the grant carries no post-quantum container"
    )
    if binding_store is None:
        return PQCheck(not required, present, status, reason, detail)
    if not canonical_grantor(subject):
        return PQCheck(
            False, present, PQ_FAILED, "invalid-subject",
            "a binding store needs grantor_did to be a canonical Ed25519 did:key",
        )
    pinned = binding_store.get(subject) is not None
    if pinned:
        detail = f"{subject} has a pinned post-quantum key, so a verified signature from that key is required; {detail}"
    return PQCheck(not required and not pinned, present, status, reason, detail, pin_required=pinned)


def check(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    pq: PQContext,
    subject: str,
) -> PQCheck:
    """Decide what the container adds, under ``pq.policy``, for a grant whose
    Ed25519 signature has already verified under ``subject`` (its ``grantor_did``).

    ``subject`` is the grantor the resolver is asked about, and what a pin is
    looked up (and, with ``pq_pin_new``, staged) under. Never raises for a bad
    grant, nor for a resolver that raises. An exception raised by the binding
    store itself propagates: it says the store is unavailable, which is not a
    property of the grant.

    A context with a truthy ``trust_inline_pub`` and a resolver that is not marked
    issuer-aware raises ``ValueError`` (a caller mistake, checked again here however
    the context was built or changed).
    """
    _require_issuer_aware(pq.resolver, pq.trust_inline_pub)
    if pq.policy == "classical":
        return PQCheck(True, present, PQ_NOT_CHECKED, "policy-classical",
                       "policy 'classical' ignores the post-quantum container")
    required = pq.policy == "pq-required"
    if not present and pq.store is None:
        # Nothing to check and no pin to consult: the profile implementation is
        # not needed, and not imported.
        return PQCheck(not required, False, PQ_NOT_CHECKED, "no-container",
                       "the grant carries no post-quantum container")
    verify_hybrid = _load_verify_hybrid()
    if verify_hybrid is None:
        return _check_without_implementation(present, required=required, binding_store=pq.store, subject=subject)
    if present and container is None:
        return PQCheck(False, True, PQ_FAILED, "malformed-container", "container must be a JSON object")
    # A verifier that supplied a resolver has said which keys it trusts. Under
    # `auto` a key that only the grant's own `pub` vouches for is then not a
    # trusted key either: the entry is `not-checked` / `key-untrusted`, exactly as
    # under `pq-required`, and the grant rests on its Ed25519 signature, as a grant
    # without a container would (SPEC §8.1.4). The profile implementation applies
    # that rule only under `pq-required`, so the check runs under that policy and
    # the decision is taken back to `auto` below.
    inline_untrusted = pq.policy == "auto" and pq.resolver is not None and not pq.trust_inline_pub
    try:
        result = verify_hybrid(
            container if present else None,
            canonical_for,
            classical_ok=True,
            policy="pq-required" if inline_untrusted else pq.policy,
            resolver=_resolver_for_grantor(pq.resolver, subject),
            binding_store=pq.store,
            subject=subject if pq.store is not None else None,
            trust_inline_pub=pq.trust_inline_pub,
            pin_new=_may_pin(pq),
        )
    except RecursionError:
        return PQCheck(False, present, PQ_FAILED, "malformed-container", "container is nested too deeply to process")
    status, detail = str(result.pq_status), str(result.detail)
    accepted = bool(result.accepted)
    if inline_untrusted:
        accepted, detail = _as_auto(status, detail, pinned=bool(result.pin_required), subject=subject)
    return PQCheck(
        accepted,
        present,
        status,
        str(result.reason),
        detail,
        key_source=None if result.key_source is None else str(result.key_source),
        pin_required=bool(result.pin_required),
    )


def _may_pin(pq: PQContext) -> bool:
    """Whether a check may stage a pin (``pq_pin_new``) at all.

    A pin is written only for a key the verifier vouches for: one its resolver
    returned. A key that only the grant's own ``pub`` vouches for is pinned only
    when the caller also set ``pq_trust_inline_pub`` (trust on first use). This
    holds under every policy. Without it, whoever can forge the grantor's Ed25519
    signature could pin an ML-DSA key of their own, after which the pin would
    reject every genuine grant of that grantor. With no resolver and no opt-in
    every key a check could verify is inline (or already pinned, and an existing
    pin is never re-pinned), so nothing may be staged. With a resolver and no
    opt-in the check runs under the trusted-key rule (see :func:`check`), so only
    resolver keys verify and only they can be staged.
    """
    return pq.stage is not None and (pq.resolver is not None or pq.trust_inline_pub)


_STRICT_PREFIXES = ("accepted under 'pq-required': ", "rejected under 'pq-required': ")


def _as_auto(status: str, detail: str, *, pinned: bool, subject: str) -> tuple[bool, str]:
    """The ``auto`` decision for a check that ran under the trusted-key rule.

    A pinned grantor needs a verified signature from the pinned key under
    ``auto`` as well, so the strict decision stands. Otherwise only a failed entry
    rejects; ``not-checked`` (an untrusted inline key, no key, no container)
    leaves the grant to its Ed25519 signature. ``detail`` is reworded to name the
    policy the caller chose.
    """
    accepted = status == PQ_VERIFIED if pinned else status != PQ_FAILED
    why = detail
    for prefix in _STRICT_PREFIXES:
        if detail.startswith(prefix):
            why = detail[len(prefix):]
            break
    if accepted:
        return True, f"accepted under 'auto' (a key resolver was supplied, so only trusted keys count): {why}"
    if pinned and status == PQ_NOT_CHECKED:
        why = f"{subject} has a pinned post-quantum key, so a verified signature from that key is required; {why}"
    return False, f"rejected under 'auto': {why}"
