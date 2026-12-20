"""sm-dat — Delegated Authority Token.

The principal-signed grant defining what an agent is allowed to do. The
"was it authorized?" half of agent accountability; companion to sm-arp's
"did it happen?". See SPEC.md.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError as _PackageNotFoundError
from importlib.metadata import version as _dist_version

from sm_arp import Identity  # re-export the shared identity primitive

# Derived from installed distribution metadata, never hand-maintained. A literal
# here is a second copy of pyproject's ``version`` with nothing comparing them —
# the shape that shipped sm-provision 0.1.0 reporting "0.0.1" and sm-authority
# 0.1.0 reporting the same wrong value from the same template. Correct today is
# not the test; it drifts at the next bump.
try:  # pragma: no cover - trivial branch, both sides asserted in tests
    __version__ = _dist_version("sm-dat")
except _PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0.dev0"

from .acceptance import (
    ACCEPTANCE_VERSION,
    WITHDRAWAL_REASONS,
    WITHDRAWAL_VERSION,
    AcceptanceRefused,
    accept_grant,
    grant_digest,
    verify_acceptance,
    verify_authority_chain_accepted,
    verify_withdrawal,
    withdraw_from_grant,
)
from .bridge import make_dat_verifier
from .grant import (
    DAT_VERSION,
    build_grant,
    build_initial_bind,
    pq_signing_input,
    sign_grant,
    verify_grant_signature,
)
from .ledger import LedgerContext
from .pq import (
    PQ_EXTENSION_KEY,
    PQ_ISSUER_AWARE_MARKER,
    PQ_KEY_SOURCES,
    PQ_POLICIES,
    PQ_PROFILE,
    PQ_SIGNATURE_REASON,
    PQ_STATUSES,
    PQKeyResolver,
    PQStoreUnavailable,
    PQUnavailableError,
    is_issuer_aware,
    pq_available,
    pq_issuer_key_resolver,
)
from .renewal import (
    RENEWAL_EXTENSION_KEY,
    RENEWAL_VERSION,
    RenewalRefused,
    grant_stands_until,
    renew_grant,
    renewal_terms,
    verify_renewal,
)
from .revocation import StaticRevocationList
from .verify import (
    INDETERMINATE,
    SATISFIED,
    VIOLATED,
    ChainTrace,
    GrantNode,
    PQGrantReport,
    Verdict,
    check_attenuation,
    check_grant_signatures,
    parse_rfc3339,
    receipt_action_locus,
    verify_authority_chain,
    verify_authority_chain_trace,
    verify_grant,
)

__all__ = [
    "DAT_VERSION",
    "Identity",
    "build_grant",
    "build_initial_bind",
    "sign_grant",
    "verify_grant_signature",
    "verify_grant",
    "receipt_action_locus",
    "verify_authority_chain",
    "verify_authority_chain_trace",
    "GrantNode",
    "ChainTrace",
    "make_dat_verifier",
    # grantee acceptance (SPEC §6.3)
    "ACCEPTANCE_VERSION",
    "AcceptanceRefused",
    "accept_grant",
    "grant_digest",
    "verify_acceptance",
    "verify_authority_chain_accepted",
    "WITHDRAWAL_REASONS",
    "WITHDRAWAL_VERSION",
    "verify_withdrawal",
    "withdraw_from_grant",
    # renewal (SPEC §7.1)
    "RENEWAL_EXTENSION_KEY",
    "RENEWAL_VERSION",
    "RenewalRefused",
    "grant_stands_until",
    "renew_grant",
    "renewal_terms",
    "verify_renewal",
    "check_attenuation",
    "parse_rfc3339",
    "LedgerContext",
    "StaticRevocationList",
    "Verdict",
    "SATISFIED",
    "VIOLATED",
    "INDETERMINATE",
    # optional post-quantum signatures (SPEC §8.1; the `pq` extra)
    "PQ_EXTENSION_KEY",
    "PQ_ISSUER_AWARE_MARKER",
    "PQ_KEY_SOURCES",
    "PQ_POLICIES",
    "PQ_PROFILE",
    "PQ_SIGNATURE_REASON",
    "PQ_STATUSES",
    "PQGrantReport",
    "PQKeyResolver",
    "PQStoreUnavailable",
    "PQUnavailableError",
    "check_grant_signatures",
    "is_issuer_aware",
    "pq_available",
    "pq_issuer_key_resolver",
    "pq_signing_input",
]
