"""Run the P3 attack harness and write machine-readable evidence.

The run is deterministic in its outcomes and rejection reasons. ML-DSA
signatures are randomized by the installed library, so public transcript hashes
vary between runs. The output contains no private keys, seeds, shared secrets,
session keys or confirmation tags.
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

import attacks  # noqa: E402

OUTPUT_PATH = SCRIPT_DIR / "P3_evidence.json"


def main() -> int:
    evidence = attacks.run_all()
    OUTPUT_PATH.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    summary = evidence["summary"]
    print(
        f"P3 evidence written to {OUTPUT_PATH} "
        f"({summary['passed']}/{summary['total']} passed)"
    )
    for item in evidence["tests"]:
        reason = item.get("rejection_reason")
        print(
            f"  {item['test_id']}: {item['status']} "
            f"({item['actual_outcome']}"
            f"{', ' + reason if reason else ''})"
        )
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
