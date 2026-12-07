"""Security primitives added for E4.

The QPriv-ZTA repository did not contain a commitment implementation when E4
was added.  :mod:`src.security.commitment` therefore provides a clearly
labelled *reference* commitment used only to measure the verification structure
of the attacker scenarios.  It is not the paper's final Poseidon commitment.
"""

from .commitment import (
    COMMITMENT_CONSTRUCTION,
    commitment_matches,
    commitment_metadata,
    reference_commitment,
)

__all__ = [
    "COMMITMENT_CONSTRUCTION",
    "commitment_matches",
    "commitment_metadata",
    "reference_commitment",
]
