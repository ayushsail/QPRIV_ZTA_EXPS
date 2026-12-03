#!/usr/bin/env python
"""Print the detected liboqs / ML-DSA environment without running a benchmark."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qpriv_zta.crypto import pqc  # noqa: E402


def main() -> int:
    try:
        info = pqc.backend_info()
    except Exception as exc:
        print(f"liboqs unavailable: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
