#!/usr/bin/env python
"""Regenerate the E8 summary, figure and report from retained raw data."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qpriv_zta.experiments.e8_analysis import generate_report  # noqa: E402


def _default_manifest(run_id: str | None) -> Path:
    if run_id:
        candidate = (
            REPO_ROOT / "results" / "raw" / "manifests" / f"E8_run_{run_id}.json"
        )
        if candidate.exists():
            return candidate
    return REPO_ROOT / "results" / "raw" / "E8_run_manifest.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarise E8 raw measurements")
    parser.add_argument(
        "--raw", type=Path, default=REPO_ROOT / "results" / "raw" / "E8_replay.csv"
    )
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument(
        "--run-id", default=None, help="Run ID to summarise; defaults to the latest"
    )
    parser.add_argument(
        "--processed-dir", type=Path, default=REPO_ROOT / "results" / "processed"
    )
    parser.add_argument("--figures-dir", type=Path, default=REPO_ROOT / "figures")
    parser.add_argument("--report", type=Path, default=REPO_ROOT / "E8_REPORT.md")
    args = parser.parse_args(argv)

    manifest = args.manifest or _default_manifest(args.run_id)
    result = generate_report(
        raw_path=args.raw,
        summary_path=args.processed_dir / "E8_summary.csv",
        report_path=args.report,
        figure_path=args.figures_dir / "E8_reject_latency.png",
        manifest_path=manifest,
        run_id=args.run_id,
    )
    print(f"Summarised run {result['run_id']}")
    print(f"Summary: {result['summary_path']}")
    print(f"Report: {result['report_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
