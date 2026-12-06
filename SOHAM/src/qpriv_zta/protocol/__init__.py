"""Test-side protocol components for the E8 replay evaluation.

The repository did not contain a client/verifier session layer, a nonce store
or a replay policy manager before E8. This package implements the minimum
stateful verifier needed to exercise replay defenses around the frozen E7
Groth16 statement. It is a research harness, not a production protocol.
"""

from qpriv_zta.protocol.packet import (
    PUBLIC_SIGNAL_NAMES,
    AuthPacket,
    Challenge,
    RequestContext,
)
from qpriv_zta.protocol.verifier import (
    ChallengeStore,
    ProofResult,
    ProofVerifier,
    ReplayVerifier,
    VerificationResult,
)

__all__ = [
    "PUBLIC_SIGNAL_NAMES",
    "AuthPacket",
    "Challenge",
    "RequestContext",
    "ChallengeStore",
    "ProofResult",
    "ProofVerifier",
    "ReplayVerifier",
    "VerificationResult",
]
