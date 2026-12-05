#!/usr/bin/env python
"""Run experiment E7 (Groth16 verify-not-decode ZKP benchmark)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qpriv_zta.experiments.e7 import DEFAULT_CONFIG, run_e7  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run QPriv-ZTA experiment E7 (Groth16 benchmark)"
    )
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_CONFIG, help="E7 YAML configuration"
    )
    parser.add_argument(
        "--skip-setup",
        action="store_true",
        help="Reuse the existing local Groth16 setup instead of rerunning it",
    )
    parser.add_argument(
        "--witness-iterations",
        type=int,
        default=None,
        help="Override measured witness-generation iterations",
    )
    parser.add_argument(
        "--prove-iterations",
        type=int,
        default=None,
        help="Override measured proof-generation iterations",
    )
    parser.add_argument(
        "--verify-iterations",
        type=int,
        default=None,
        help="Override measured verification iterations",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Use a small smoke-test iteration count",
    )
    args = parser.parse_args(argv)

    result = run_e7(
        args.config,
        skip_setup=args.skip_setup,
        witness_iterations=args.witness_iterations,
        prove_iterations=args.prove_iterations,
        verify_iterations=args.verify_iterations,
        quick=args.quick,
    )
    print()
    print(f"E7 status: {result['status']}")
    print(f"Run ID: {result['run_id']}")
    print(f"Iterations: {result['iterations']}")
    print(f"Manifest: {result['manifest_path']}")
    print(f"Latest manifest: {result['latest_manifest_path']}")
    print(f"Raw results: {REPO_ROOT / 'results' / 'raw' / 'E7_zkp.csv'}")
    print(f"Summary: {result['analysis']['summary_csv']}")
    print(f"Report: {result['analysis']['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
