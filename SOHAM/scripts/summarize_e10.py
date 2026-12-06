"""Regenerate the E10 summary, scenario-comparison figure and report from retained measurements."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qpriv_zta.paths import REPO_ROOT
from qpriv_zta.experiments.e10_analysis import generate_report, load_rows, write_summary
from qpriv_zta.experiments.e10_schema import BENCHMARK_FIELDS  # noqa: F401 (schema reference)
from qpriv_zta.paths import ensure_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Summarize Experiment E10 database-compromise measurements."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=REPO_ROOT / "configs" / "e10_config.yaml",
        help="Path to the frozen E10 configuration YAML.",
    )
    parser.add_argument(
        "--raw-csv",
        type=Path,
        default=None,
        help="Path to the raw E10 results CSV (default: results/raw/E10_database_compromise.csv).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to the E10 run manifest (default: latest E10_run_manifest_*.json).",
    )
    return parser


def _latest_manifest(repo_root: Path) -> Path:
    manifests = sorted((repo_root / "results" / "raw").glob("E10_run_manifest_*.json"))
    if not manifests:
        raise FileNotFoundError("no E10 run manifest found in results/raw/")
    return manifests[-1]


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    import yaml

    with args.config.open("r", encoding="utf-8") as handle:
        config = yaml.safe_load(handle)

    raw_csv = args.raw_csv or (REPO_ROOT / "results" / "raw" / "E10_database_compromise.csv")
    manifest_path = args.manifest or _latest_manifest(REPO_ROOT)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    run_id = manifest["run_id"]

    frame = load_rows(raw_csv, run_id=run_id)
    if frame.empty:
        print(f"[E10 summarize] no raw rows for run {run_id} in {raw_csv}")
        return 1

    summary_path = REPO_ROOT / "results" / "processed" / "E10_database_compromise_summary.csv"
    figure_path = REPO_ROOT / "figures" / "E10_scenario_comparison.png"
    report_path = REPO_ROOT / "E10_REPORT.md"

    summary = write_summary(frame, summary_path, config=config)
    figure = _figure_or_none(summary, figure_path)
    generate_report(
        rows=frame.to_dict("records"),
        summary=summary,
        config=config,
        run_id=run_id,
        database_dump_sha256=manifest.get("database_dump_sha256", ""),
        database_dump_path=Path(manifest.get("database_dump", "results/raw/database_dumps")),
        csv_path=raw_csv,
        figure_path=figure_path,
        report_path=report_path,
        repo_root=REPO_ROOT,
    )

    print(f"[E10 summarize] run {run_id}")
    print(f"[E10 summarize] summary: {summary_path}")
    print(f"[E10 summarize] figure: {figure_path}" + ("" if figure else " (matplotlib unavailable)"))
    print(f"[E10 summarize] report: {report_path}")
    return 0


def _figure_or_none(summary, figure_path: Path):
    try:
        from qpriv_zta.experiments.e10_analysis import _figure

        return _figure(summary, figure_path)
    except Exception:
        return None


if __name__ == "__main__":
    sys.exit(main())
