#!/usr/bin/env python
"""Run experiment E6 (ML-DSA benchmark)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qpriv_zta.experiments.e6 import DEFAULT_CONFIG, run_e6  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run QPriv-ZTA experiment E6 (ML-DSA benchmark)")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="E6 YAML configuration")
    parser.add_argument("--iterations", type=int, default=None, help="Override measured iterations")
    parser.add_argument("--warmup", type=int, default=None, help="Override warm-up iterations")
    parser.add_argument("--batch-size", type=int, default=None, help="Override batch size")
    parser.add_argument("--negative-trials", type=int, default=None, help="Override trials per verification case")
    args = parser.parse_args(argv)

    result = run_e6(
        args.config,
        iterations=args.iterations,
        warmup_iterations=args.warmup,
        batch_size=args.batch_size,
        negative_trials=args.negative_trials,
    )
    print()
    print(f"E6 status: {result['status']}")
    print(f"Run ID: {result['run_id']}")
    print(f"Parameter sets executed: {', '.join(result['parameter_sets_executed'])}")
    print(f"Measured iterations per operation/parameter set: {result['iterations']}")
    print(f"Warm-up iterations per operation/parameter set: {result['warmup_iterations']}")
    print(f"Negative trials per case: {result['negative_trials']}")
    print(f"Manifest: {result['manifest_path']}")
    analysis = result["analysis"]
    print(f"Raw results: {REPO_ROOT / 'results' / 'raw' / 'E6_mldsa.csv'}")
    print(f"Summary: {analysis['summary_csv']}")
    print(f"Verification summary: {analysis['verification_summary_csv']}")
    print(f"Report: {analysis['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
