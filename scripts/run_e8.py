#!/usr/bin/env python
"""Run experiment E8 (replay attack evaluation)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qpriv_zta.experiments.e8 import DEFAULT_CONFIG, run_e8  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run QPriv-ZTA experiment E8 (replay attack evaluation)"
    )
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_CONFIG, help="E8 YAML configuration"
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=None,
        help="Override trials per case (default: config value)",
    )
    parser.add_argument(
        "--append",
        action="store_true",
        help="Append to an existing raw CSV instead of starting a new one",
    )
    args = parser.parse_args(argv)

    result = run_e8(args.config, trials=args.trials, append=args.append)
    print()
    print(f"E8 status: {result['status']}")
    print(f"Run ID: {result['run_id']}")
    print(f"Counts: {result['counts']}")
    print(f"Security checks: {result['security_checks']}")
    print(f"Raw results: {result['raw_path']}")
    print(f"Summary: {result['summary_path']}")
    print(f"Report: {result['report_path']}")
    print(f"Manifest: {result['manifest_path']}")
    return 0 if result["status"] == "COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
