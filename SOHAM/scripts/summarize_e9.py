#!/usr/bin/env python
"""Regenerate E9 summary, figure and report from the raw CSV."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qpriv_zta.experiments.e9 import DEFAULT_CONFIG  # noqa: E402
from qpriv_zta.experiments.e9_analysis import summarize_run  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize QPriv-ZTA experiment E9 results"
    )
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_CONFIG, help="E9 YAML configuration"
    )
    parser.add_argument("--raw", type=Path, default=None, help="Raw E9 CSV")
    parser.add_argument("--summary", type=Path, default=None, help="Summary CSV output")
    parser.add_argument("--figure", type=Path, default=None, help="Figure output")
    parser.add_argument("--report", type=Path, default=None, help="Report output")
    parser.add_argument("--manifest", type=Path, default=None, help="Run manifest")
    args = parser.parse_args(argv)

    result = summarize_run(
        config_path=args.config,
        repo_root=REPO_ROOT,
        raw_path=args.raw,
        summary_path=args.summary,
        figure_path=args.figure,
        report_path=args.report,
        manifest_path=args.manifest,
    )
    print(f"Run ID: {result['run_id']}")
    print(f"Raw results: {result['raw_path']}")
    print(f"Summary: {result['summary_path']}")
    print(f"Figure: {result['figure_path']}")
    print(f"Report: {result['report_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
