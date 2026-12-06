"""Run the P4 negative-control comparison and write machine-readable evidence.

Every scenario executes the same canonical attack payload against the unchanged
protected reference and against an isolated naive control with explicitly named
protections disabled. Outcomes and rejection reasons are deterministic; ML-DSA
signatures are randomized, so public payload/transcript hashes vary between
runs. The output contains no private keys, seeds, shared secrets, session keys
or confirmation tags.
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

import p4_harness  # noqa: E402

OUTPUT_PATH = SCRIPT_DIR / "P4_evidence.json"


def _side_summary(side: dict) -> str:
    if "first" in side:
        first = side.get("first") or {}
        second = side.get("second") or {}
        first_text = "accepted" if first.get("accepted") else "rejected"
        second_text = "accepted" if second.get("accepted") else "rejected"
        if first.get("reason"):
            first_text += f"/{first['reason']}"
        if second.get("reason"):
            second_text += f"/{second['reason']}"
        return f"first={first_text}, second={second_text}"
    outcome = side.get("actual_outcome", "unknown")
    reason = side.get("rejection_reason")
    return f"{outcome}{'/' + reason if reason else ''}"


def main() -> int:
    evidence = p4_harness.run_all()
    OUTPUT_PATH.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    summary = evidence["summary"]
    print(
        f"P4 evidence written to {OUTPUT_PATH} "
        f"({summary['passed']}/{summary['total']} passed)"
    )
    for item in evidence["tests"]:
        print(
            f"  {item['test_id']}: {item['status']} "
            f"(protected={_side_summary(item['protected'])}; "
            f"naive={_side_summary(item['naive'])})"
        )
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
