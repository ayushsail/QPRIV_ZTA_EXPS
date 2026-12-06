#!/usr/bin/env python
"""Run experiment E9 (input-injection evaluation)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qpriv_zta.experiments.e9 import DEFAULT_CONFIG, run_e9  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run QPriv-ZTA experiment E9 (input injection)"
    )
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_CONFIG, help="E9 YAML configuration"
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=None,
        help="Override trials per target per class (default: config value)",
    )
    parser.add_argument(
        "--targets",
        type=int,
        default=None,
        help="Override synthetic target-account count (default: config value)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Override master seed (use a separate seed for pilots)",
    )
    parser.add_argument(
        "--tag",
        default=None,
        help="Suffix for pilot outputs (for example: pilot); omit for measured run",
    )
    args = parser.parse_args(argv)

    result = run_e9(
        args.config,
        trials_per_target=args.trials,
        target_users=args.targets,
        master_seed=args.seed,
        tag=args.tag,
        repo_root=REPO_ROOT,
    )
    print()
    print(f"E9 status: {result['status']}")
    print(f"Run ID: {result['run_id']}")
    print(f"Counts: {result['counts']}")
    print(f"Security checks: {result['security_checks']}")
    print(f"Raw results: {result['raw_path']}")
    print(f"Summary: {result['summary_path']}")
    print(f"Figure: {result['figure_path']}")
    print(f"Report: {result['report_path']}")
    print(f"Manifest: {result['manifest_path']}")
    return 0 if result["status"] == "COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
