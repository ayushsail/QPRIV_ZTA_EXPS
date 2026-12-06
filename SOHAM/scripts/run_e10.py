"""Command-line runner for Experiment E10: database compromise evaluation."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from qpriv_zta.paths import REPO_ROOT
from qpriv_zta.experiments.e10 import DEFAULT_CONFIG, run_experiment


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run Experiment E10: database compromise evaluation."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help="Path to the frozen E10 configuration YAML.",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        default=None,
        help="Path for the per-account per-scenario results CSV.",
    )
    parser.add_argument(
        "--database-dump",
        type=Path,
        default=None,
        help="Path for the serialized server database dump (JSON).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    result = run_experiment(
        config_path=args.config,
        output_csv=args.output_csv,
        database_dump=args.database_dump,
    )

    print(f"[E10] run {result['run_id']}")
    print(f"[E10] database dump: {result['database_dump']}")
    print(f"[E10] database SHA-256: {result['database_sha256']}")
    print(f"[E10] results CSV: {result['csv']}")
    print(f"[E10] manifest: {result['manifest']}")
    for res in result["results"]:
        status = (
            "recovered" if res.codeword_recovered else "oracle-only"
        ) if res.scenario.has_device_secret else "no-oracle"
        print(
            f"[E10] {res.account_pseudonym:22s} {res.scenario.scenario_id:38s} "
            f"guesses={res.guesses_tested} recovered={res.codeword_recovered} "
            f"oracle={res.commitment_verification_oracle} "
            f"verified={res.commitment_verification_success} "
            f"impersonation={res.impersonation_success} ({res.attack_time_s}s)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
