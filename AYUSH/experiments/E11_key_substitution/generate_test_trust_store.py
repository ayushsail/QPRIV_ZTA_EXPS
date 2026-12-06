"""Generate the public-key-only E11 trust-store configuration.

Test-only ML-DSA private seeds live in ``e11_fixtures.py``; this script writes
only the corresponding public keys. It refuses to write if an unexpected
top-level structure would be produced.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
SRC_DIR = REPO_ROOT / "src"

for path in (SRC_DIR, SCRIPT_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from e11_fixtures import (  # noqa: E402
    SERVER_A_ID,
    SERVER_B_ID,
    TRUST_STORE_PATH,
    server_a_signing_keypair,
    server_b_signing_keypair,
)
from qpriv_zta.trust import TRUST_STORE_FORMAT  # noqa: E402


def main() -> None:
    document = {
        "format": TRUST_STORE_FORMAT,
        "servers": {
            SERVER_A_ID: server_a_signing_keypair().public_key.hex(),
            SERVER_B_ID: server_b_signing_keypair().public_key.hex(),
        },
    }
    if set(document) != {"format", "servers"}:
        raise RuntimeError("refusing to write unexpected trust-store structure")

    TRUST_STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
    TRUST_STORE_PATH.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {TRUST_STORE_PATH}")


if __name__ == "__main__":
    main()
