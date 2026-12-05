"""Test-only key material and constants for E11.

These seeds are deterministic and are used only by tests and test-configuration
generation. They are not production keys and are never written into the
public-key-only trust-store configuration.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from qpriv_zta.crypto import SigKeyPair, generate_sig_keypair

REPO_ROOT = Path(__file__).resolve().parents[2]
TRUST_STORE_PATH = REPO_ROOT / "configs" / "E11_trust_store.json"

SERVER_A_ID = "server-a"
SERVER_B_ID = "server-b"
DEFAULT_RESOURCE = "resource:docs"
FROZEN_NOW = 1_800_000_000


def _seed(label: str) -> bytes:
    return hashlib.sha256(label.encode("ascii")).digest()


SERVER_A_SIGNING_SEED = _seed(
    "QPriv-ZTA-E11 test-only server A ML-DSA signing key"
)
SERVER_B_SIGNING_SEED = _seed(
    "QPriv-ZTA-E11 test-only server B ML-DSA signing key"
)


def server_a_signing_keypair() -> SigKeyPair:
    return generate_sig_keypair(SERVER_A_SIGNING_SEED)


def server_b_signing_keypair() -> SigKeyPair:
    return generate_sig_keypair(SERVER_B_SIGNING_SEED)


def trust_store_mapping() -> dict[str, bytes]:
    return {
        SERVER_A_ID: server_a_signing_keypair().public_key,
        SERVER_B_ID: server_b_signing_keypair().public_key,
    }
