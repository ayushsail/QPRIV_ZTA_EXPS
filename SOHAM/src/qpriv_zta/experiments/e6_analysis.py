"""Analysis, tables and figures for E6 ML-DSA measurements."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Iterable

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from qpriv_zta.experiments.e6_schema import as_bool  # noqa: E402
from qpriv_zta.paths import ensure_directory  # noqa: E402

PARAMETER_ORDER = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
OPERATION_ORDER = ["keygen", "sign", "verify"]
OPERATION_LABELS = {"keygen": "Key generation", "sign": "Signing", "verify": "Verification"}
PARAMETER_COLORS = {
    "ML-DSA-44": "#4C78A8",
    "ML-DSA-65": "#F58518",
    "ML-DSA-87": "#54A24B",
}


def _to_bool(series: pd.Series) -> pd.Series:
    return series.astype(str).str.strip().str.lower().isin({"true", "1", "yes", "y"})


def _numeric(df: pd.DataFrame, columns: Iterable[str]) -> pd.DataFrame:
    for column in columns:
        if column in df.columns:
            df[column] = pd.to_numeric(df[column], errors="coerce")
    return df


def _decode_raw(df: pd.DataFrame) -> pd.DataFrame:
    for column in ("success", "reportable", "gc_disabled"):
        if column in df.columns:
            df[column] = _to_bool(df[column])
    return _numeric(
        df,
        [
            "batch",
            "iteration",
            "duration_ns",
            "duration_ms",
            "message_bytes",
            "public_key_bytes",
            "secret_key_bytes",
            "signature_bytes",
        ],
    )


def load_all_runs(raw_path: Path) -> pd.DataFrame:
    """Load every retained run from a raw benchmark CSV."""
    raw_path = Path(raw_path)
    if not raw_path.exists():
        raise FileNotFoundError(f"raw E6 results not found: {raw_path}")
    df = pd.read_csv(raw_path)
    if df.empty:
        raise ValueError(f"raw E6 results are empty: {raw_path}")
    if "run_id" not in df.columns:
        raise ValueError("raw E6 results do not contain a run_id column")
    return _decode_raw(df)


def load_run(raw_path: Path, run_id: str | None = None) -> tuple[str, pd.DataFrame]:
    """Load a raw benchmark CSV and select one run."""
    df = load_all_runs(raw_path)
    if run_id is None:
        run_ids = sorted(str(value) for value in df["run_id"].dropna().unique())
        if not run_ids:
            raise ValueError("raw E6 results contain no run IDs")
        run_id = run_ids[-1]
    df = df[df["run_id"].astype(str) == str(run_id)].copy()
    if df.empty:
        raise ValueError(f"run {run_id!r} not found in {Path(raw_path)}")
    return str(run_id), df


def _load_boolean_csv(path: Path, run_id: str, bool_columns: Iterable[str]) -> pd.DataFrame:
    path = Path(path)
    if not path.exists():
        return pd.DataFrame()
    df = pd.read_csv(path)
    if df.empty or "run_id" not in df.columns:
        return pd.DataFrame()
    df = df[df["run_id"].astype(str) == str(run_id)].copy()
    for column in bool_columns:
        if column in df.columns:
            df[column] = _to_bool(df[column])
    return _numeric(df, ["trial", "duration_ns", "duration_ms"])


def load_verification(path: Path, run_id: str) -> pd.DataFrame:
    return _load_boolean_csv(path, run_id, ("expected_accept", "observed_accept", "passed"))


def load_descriptors(path: Path, run_id: str) -> pd.DataFrame:
    return _load_boolean_csv(path, run_id, ("initial_verification",))


def load_manifest(path: Path) -> dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _parameter_order(values: Iterable[str]) -> list[str]:
    present = {str(value) for value in values}
    ordered = [value for value in PARAMETER_ORDER if value in present]
    ordered.extend(sorted(present.difference(ordered)))
    return ordered


def _operation_order(values: Iterable[str]) -> list[str]:
    present = {str(value) for value in values}
    ordered = [value for value in OPERATION_ORDER if value in present]
    ordered.extend(sorted(present.difference(ordered)))
    return ordered


def _stats(values: np.ndarray) -> dict[str, float]:
    values = np.asarray(values, dtype=float)
    values = values[np.isfinite(values)]
    if values.size == 0:
        return {
            "median_ms": float("nan"),
            "p95_ms": float("nan"),
            "min_ms": float("nan"),
            "max_ms": float("nan"),
            "mean_ms": float("nan"),
            "std_ms": float("nan"),
        }
    return {
        "median_ms": float(np.median(values)),
        "p95_ms": float(np.percentile(values, 95, method="linear")),
        "min_ms": float(np.min(values)),
        "max_ms": float(np.max(values)),
        "mean_ms": float(np.mean(values)),
        "std_ms": float(np.std(values, ddof=1)) if values.size > 1 else float("nan"),
    }


def compute_latency_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Compute per-parameter/per-operation latency statistics.

    P95 uses NumPy's linear interpolation. Std is the sample standard
    deviation (ddof=1). Latency statistics use successful measured calls only;
    failed trials remain in n_total and n_failure.
    """
    measured = df[(df["phase"] == "measured") & (df["reportable"])].copy()
    rows: list[dict[str, Any]] = []
    if measured.empty:
        return pd.DataFrame()
    for (parameter_set, operation), group in measured.groupby(
        ["parameter_set", "operation"], sort=False
    ):
        successful = group[group["success"]]
        stats = _stats(successful["duration_ms"].to_numpy(dtype=float))
        rows.append(
            {
                "parameter_set": str(parameter_set),
                "operation": str(operation),
                "n_total": int(len(group)),
                "n_success": int(len(successful)),
                "n_failure": int(len(group) - len(successful)),
                "success_rate": float(len(successful) / len(group)) if len(group) else float("nan"),
                **stats,
            }
        )
    summary = pd.DataFrame(rows)
    summary["parameter_set"] = pd.Categorical(
        summary["parameter_set"], categories=_parameter_order(summary["parameter_set"]), ordered=True
    )
    summary["operation"] = pd.Categorical(
        summary["operation"], categories=_operation_order(summary["operation"]), ordered=True
    )
    return summary.sort_values(["parameter_set", "operation"]).reset_index(drop=True)


def compute_all_run_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Compute latency statistics separately for every retained run."""
    frames: list[pd.DataFrame] = []
    for run_id in sorted(str(value) for value in df["run_id"].dropna().unique()):
        summary = compute_latency_summary(df[df["run_id"].astype(str) == run_id])
        if summary.empty:
            continue
        summary = summary.copy()
        summary.insert(0, "run_id", run_id)
        frames.append(summary)
    if not frames:
        return pd.DataFrame()
    columns = [
        "run_id",
        "parameter_set",
        "operation",
        "n_total",
        "n_success",
        "n_failure",
        "median_ms",
        "p95_ms",
        "min_ms",
        "max_ms",
        "mean_ms",
        "std_ms",
    ]
    return pd.concat(frames, ignore_index=True)[columns]


def compute_batch_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Compute the same statistics per measurement batch."""
    measured = df[(df["phase"] == "measured") & (df["reportable"])].copy()
    rows: list[dict[str, Any]] = []
    if measured.empty:
        return pd.DataFrame()
    for (parameter_set, operation, batch), group in measured.groupby(
        ["parameter_set", "operation", "batch"], sort=False
    ):
        successful = group[group["success"]]
        stats = _stats(successful["duration_ms"].to_numpy(dtype=float))
        rows.append(
            {
                "parameter_set": str(parameter_set),
                "operation": str(operation),
                "batch": int(batch),
                "n_total": int(len(group)),
                "n_success": int(len(successful)),
                "n_failure": int(len(group) - len(successful)),
                **stats,
            }
        )
    summary = pd.DataFrame(rows)
    summary["parameter_set"] = pd.Categorical(
        summary["parameter_set"], categories=_parameter_order(summary["parameter_set"]), ordered=True
    )
    summary["operation"] = pd.Categorical(
        summary["operation"], categories=_operation_order(summary["operation"]), ordered=True
    )
    return summary.sort_values(["parameter_set", "operation", "batch"]).reset_index(drop=True)


def _first_number(series: pd.Series) -> float | None:
    values = pd.to_numeric(series, errors="coerce").dropna()
    return float(values.iloc[0]) if not values.empty else None


def compute_size_summary(
    df: pd.DataFrame,
    descriptors: pd.DataFrame,
    expected_sizes: dict[str, dict[str, int]],
) -> pd.DataFrame:
    """Summarise actual object sizes and compare them with FIPS 204 expectations."""
    rows: list[dict[str, Any]] = []
    parameters = _parameter_order(df["parameter_set"].dropna().unique()) if not df.empty else []
    for parameter_set in parameters:
        group = df[(df["parameter_set"] == parameter_set) & (df["phase"] == "measured")]
        keygen = group[(group["operation"] == "keygen") & (group["success"])]
        sign = group[(group["operation"] == "sign") & (group["success"])]
        descriptor = descriptors[descriptors["parameter_set"] == parameter_set]
        expected = expected_sizes.get(parameter_set, {})
        actual_public = _first_number(keygen["public_key_bytes"]) if "public_key_bytes" in keygen else None
        actual_secret = _first_number(keygen["secret_key_bytes"]) if "secret_key_bytes" in keygen else None
        actual_signature = _first_number(sign["signature_bytes"]) if "signature_bytes" in sign else None
        actual_message = (
            _first_number(descriptor["descriptor_bytes"])
            if not descriptor.empty and "descriptor_bytes" in descriptor
            else _first_number(group["message_bytes"])
        )
        expected_public = int(expected["public_key"]) if "public_key" in expected else None
        expected_secret = int(expected["secret_key"]) if "secret_key" in expected else None
        expected_signature = int(expected["signature"]) if "signature" in expected else None

        def match(actual: float | None, wanted: int | None) -> bool:
            return actual is not None and wanted is not None and int(actual) == int(wanted)

        rows.append(
            {
                "parameter_set": parameter_set,
                "message_bytes": int(actual_message) if actual_message is not None else None,
                "public_key_bytes": int(actual_public) if actual_public is not None else None,
                "secret_key_bytes": int(actual_secret) if actual_secret is not None else None,
                "signature_bytes": int(actual_signature) if actual_signature is not None else None,
                "expected_public_key_bytes": expected_public,
                "expected_secret_key_bytes": expected_secret,
                "expected_signature_bytes": expected_signature,
                "match_public_key": match(actual_public, expected_public),
                "match_secret_key": match(actual_secret, expected_secret),
                "match_signature": match(actual_signature, expected_signature),
            }
        )
    return pd.DataFrame(rows)


def compute_verification_summary(verification: pd.DataFrame) -> pd.DataFrame:
    """Aggregate positive and negative verification tests by case."""
    rows: list[dict[str, Any]] = []
    if verification.empty:
        return pd.DataFrame()
    for (parameter_set, case_id, case_description, expected_accept), group in verification.groupby(
        ["parameter_set", "case_id", "case_description", "expected_accept"], sort=False
    ):
        accepted = int(group["observed_accept"].sum())
        trials = int(len(group))
        errors = int(
            group["error_type"].astype("string").fillna("").str.len().gt(0).sum()
        )
        passed = int(group["passed"].sum())
        stats = _stats(group["duration_ms"].to_numpy(dtype=float))
        rows.append(
            {
                "parameter_set": str(parameter_set),
                "case_id": str(case_id),
                "case_description": str(case_description),
                "expected_accept": bool(expected_accept),
                "trials": trials,
                "accepted_count": accepted,
                "rejected_count": trials - accepted,
                "error_count": errors,
                "passed_count": passed,
                "failed_count": trials - passed,
                "all_passed": passed == trials,
                **stats,
            }
        )
    summary = pd.DataFrame(rows)
    summary["parameter_set"] = pd.Categorical(
        summary["parameter_set"], categories=_parameter_order(summary["parameter_set"]), ordered=True
    )
    return summary.sort_values(["parameter_set", "case_id"]).reset_index(drop=True)


def _fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, np.integer)):
        return str(int(value))
    if isinstance(value, (float, np.floating)):
        if math.isnan(float(value)):
            return "n/a"
        return f"{float(value):.{digits}f}"
    return str(value)


def markdown_table(headers: Iterable[str], rows: Iterable[Iterable[Any]]) -> str:
    """Render a compact GitHub-flavoured Markdown table."""
    headers = list(headers)
    lines = ["| " + " | ".join(str(header) for header in headers) + " |"]
    lines.append("|" + "|".join("---" for _ in headers) + "|")
    for row in rows:
        values = []
        for value in row:
            text = _fmt(value)
            values.append(text.replace("|", "\\|").replace("\n", " "))
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines)


def plot_latency_median(summary: pd.DataFrame, path: Path, run_id: str) -> None:
    """Grouped bars of median latency with observed min/max whiskers."""
    if summary.empty:
        return
    operations = _operation_order(summary["operation"].dropna().unique())
    fig, axes = plt.subplots(1, len(operations), figsize=(4.2 * len(operations), 4.0), squeeze=False)
    for axis, operation in zip(axes[0], operations):
        data = summary[summary["operation"] == operation].copy()
        data["parameter_set"] = data["parameter_set"].astype(str)
        data = data.sort_values("parameter_set")
        x = np.arange(len(data))
        medians = data["median_ms"].to_numpy(dtype=float)
        lower = np.nan_to_num(medians - data["min_ms"].to_numpy(dtype=float), nan=0.0)
        upper = np.nan_to_num(data["max_ms"].to_numpy(dtype=float) - medians, nan=0.0)
        colors = [PARAMETER_COLORS.get(name, "#777777") for name in data["parameter_set"]]
        bars = axis.bar(
            x,
            medians,
            yerr=np.vstack([lower, upper]),
            capsize=5,
            color=colors,
            edgecolor="black",
            linewidth=0.6,
        )
        axis.set_xticks(x)
        axis.set_xticklabels(data["parameter_set"], rotation=0)
        axis.set_title(OPERATION_LABELS.get(operation, operation))
        axis.set_ylabel("Latency (ms)")
        axis.grid(axis="y", alpha=0.3)
        for bar, value in zip(bars, medians):
            if np.isfinite(value):
                axis.annotate(
                    f"{value:.4f}",
                    (bar.get_x() + bar.get_width() / 2.0, value),
                    textcoords="offset points",
                    xytext=(0, 5),
                    ha="center",
                    fontsize=8,
                    bbox={"facecolor": "white", "edgecolor": "none", "alpha": 0.85, "pad": 0.4},
                )
    fig.suptitle(f"E6 ML-DSA latency (median, min-max whiskers), run {run_id}")
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    path = Path(path)
    ensure_directory(path.parent)
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def plot_latency_distribution(df: pd.DataFrame, path: Path, run_id: str) -> None:
    """Box plots of measured latency distributions by operation and parameter set."""
    measured = df[(df["phase"] == "measured") & (df["reportable"]) & (df["success"])].copy()
    if measured.empty:
        return
    operations = _operation_order(measured["operation"].dropna().unique())
    parameters = _parameter_order(measured["parameter_set"].dropna().unique())
    fig, axes = plt.subplots(1, len(operations), figsize=(4.2 * len(operations), 4.0), squeeze=False)
    for axis, operation in zip(axes[0], operations):
        series = []
        labels = []
        for parameter_set in parameters:
            values = measured[
                (measured["operation"] == operation)
                & (measured["parameter_set"] == parameter_set)
            ]["duration_ms"].dropna()
            series.append(values.to_numpy(dtype=float))
            labels.append(f"{parameter_set}\n(n={len(values)})")
        box = axis.boxplot(series, patch_artist=True, showfliers=True)
        for patch, parameter_set in zip(box["boxes"], parameters):
            patch.set_facecolor(PARAMETER_COLORS.get(parameter_set, "#777777"))
            patch.set_alpha(0.75)
        axis.set_xticklabels(labels)
        axis.set_title(OPERATION_LABELS.get(operation, operation))
        axis.set_ylabel("Latency (ms, log scale)")
        if all(values.size and np.all(values > 0) for values in series):
            axis.set_yscale("log")
        axis.grid(axis="y", alpha=0.3)
    fig.suptitle(f"E6 ML-DSA latency distributions, run {run_id}")
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    path = Path(path)
    ensure_directory(path.parent)
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def plot_sizes(size_summary: pd.DataFrame, path: Path, run_id: str) -> None:
    """Grouped bars comparing message, key and signature sizes."""
    if size_summary.empty:
        return
    groups = [
        ("message_bytes", "Message"),
        ("public_key_bytes", "Public key"),
        ("secret_key_bytes", "Secret key"),
        ("signature_bytes", "Signature"),
    ]
    parameters = [
        value for value in _parameter_order(size_summary["parameter_set"]) if value in size_summary["parameter_set"].values
    ]
    x = np.arange(len(groups))
    width = 0.8 / max(len(parameters), 1)
    fig, axis = plt.subplots(figsize=(7.5, 4.2))
    for index, parameter_set in enumerate(parameters):
        row = size_summary[size_summary["parameter_set"] == parameter_set].iloc[0]
        values = [row.get(column, np.nan) for column, _ in groups]
        positions = x - 0.4 + width * (index + 0.5)
        bars = axis.bar(
            positions,
            values,
            width=width,
            label=parameter_set,
            color=PARAMETER_COLORS.get(parameter_set, "#777777"),
            edgecolor="black",
            linewidth=0.5,
        )
        for bar, value in zip(bars, values):
            if pd.notna(value):
                axis.annotate(
                    str(int(value)),
                    (bar.get_x() + bar.get_width() / 2.0, value),
                    textcoords="offset points",
                    xytext=(0, 3),
                    ha="center",
                    fontsize=8,
                )
    axis.set_xticks(x)
    axis.set_xticklabels([label for _, label in groups])
    axis.set_ylabel("Bytes")
    axis.set_title(f"E6 ML-DSA object sizes, run {run_id}")
    axis.legend()
    axis.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    path = Path(path)
    ensure_directory(path.parent)
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def _metric(summary: pd.DataFrame, parameter_set: str, operation: str, column: str = "median_ms") -> float | None:
    if summary.empty:
        return None
    rows = summary[
        (summary["parameter_set"].astype(str) == parameter_set)
        & (summary["operation"].astype(str) == operation)
    ]
    if rows.empty:
        return None
    value = rows.iloc[0].get(column)
    if isinstance(value, (float, np.floating)) and math.isnan(float(value)):
        return None
    return float(value) if isinstance(value, (int, float, np.integer, np.floating)) else None


def _run_label(run_id: str) -> str:
    parts = str(run_id).split("-")
    return parts[1] if len(parts) >= 3 else str(run_id)


def _describe_metric(summary: pd.DataFrame, operation: str, label: str) -> str:
    values = []
    for parameter_set in PARAMETER_ORDER:
        value = _metric(summary, parameter_set, operation)
        if value is not None:
            values.append((parameter_set, value))
    if not values:
        return f"{label}: no successful measured trials were available."
    text = ", ".join(f"{name} {value:.4f} ms" for name, value in values)
    lowest = min(values, key=lambda item: item[1])
    return f"{label}: {text}. The lowest median in this run was {lowest[0]} ({lowest[1]:.4f} ms)."


def render_report(
    *,
    run_id: str,
    manifest: dict[str, Any],
    summary: pd.DataFrame,
    batch_summary: pd.DataFrame,
    all_run_summary: pd.DataFrame,
    run_manifests: list[dict[str, Any]],
    size_summary: pd.DataFrame,
    verification_summary: pd.DataFrame,
    descriptors: pd.DataFrame,
    availability: pd.DataFrame,
    raw_df: pd.DataFrame,
    verification_df: pd.DataFrame,
    figures: dict[str, Path],
    report_path: Path,
    repo_root: Path,
) -> None:
    """Render E6_REPORT.md from measured CSV data and the run manifest."""
    environment = manifest.get("environment", {})
    backend = manifest.get("backend", {})
    build = environment.get("liboqs_build", {})
    packages = environment.get("python_packages", {})
    status = manifest.get("status", "UNKNOWN")
    start = manifest.get("started_at_utc", "")
    finish = manifest.get("finished_at_utc", "")
    expected_sizes = (
        manifest.get("config_snapshot", {}).get("signature", {}).get("expected_sizes", {})
    )
    size_columns = ["match_public_key", "match_secret_key", "match_signature"]
    sizes_all_match = bool(
        not size_summary.empty and size_summary[size_columns].all().all()
    )
    verification_all_passed = bool(
        not verification_summary.empty and verification_summary["all_passed"].all()
    )
    statuses = (
        availability["status"].astype(str).tolist()
        if not availability.empty and "status" in availability
        else []
    )
    unavailable = [status for status in statuses if status != "AVAILABLE"]
    retained_run_ids = (
        sorted(str(value) for value in all_run_summary["run_id"].dropna().unique())
        if not all_run_summary.empty and "run_id" in all_run_summary
        else [run_id]
    )

    lines: list[str] = []
    lines.append("# E6 — ML-DSA Benchmark Report")
    lines.append("")
    lines.append("**Project:** QPriv-ZTA — Privacy-Preserving Behavioral Biometric Continuous Authentication for Zero Trust Architectures")
    lines.append("")
    lines.append(f"**Run ID:** `{run_id}`")
    lines.append("")
    lines.append(f"**Status:** **{status}**")
    lines.append("")
    lines.append(f"**Started (UTC):** {start}")
    lines.append("")
    lines.append(f"**Finished (UTC):** {finish}")
    lines.append("")
    lines.append(
        "This report contains only measurements produced by the run identified above. "
        "Every latency row is retained in `results/raw/E6_mldsa.csv`; failed trials, if any, "
        "remain in that file and are not silently removed."
    )
    lines.append("")
    lines.append("## 1. Objective and scope")
    lines.append("")
    lines.append(
        "Benchmark the standardized ML-DSA-44, ML-DSA-65 and ML-DSA-87 parameter sets through "
        "the Open Quantum Safe liboqs Python binding. The experiment measures key generation, "
        "signing and verification, verifies that valid descriptors are accepted, and checks that "
        "modified descriptors, modified signatures and unrelated signing keys are rejected."
    )
    lines.append("")
    lines.append("**Measured boundary:** one Python call into the locally built liboqs shared library, including ctypes argument marshalling and returned-byte allocation. Network, TLS, storage, ZKP proving and policy-engine latency are outside E6.")
    lines.append("")
    lines.append("## 2. Implementation and provenance")
    lines.append("")
    env_rows = [
        ("Operating system", environment.get("os")),
        ("CPU", environment.get("cpu")),
        ("Physical / logical cores", f"{environment.get('cpu_physical_cores')} / {environment.get('cpu_logical_cores')}"),
        ("RAM", f"{environment.get('ram_total_gb')} GB"),
        ("Python", environment.get("python_version")),
        ("Python executable", environment.get("python_executable")),
        ("liboqs", backend.get("native_liboqs_version")),
        ("liboqs-python", backend.get("python_binding_version")),
        ("liboqs install prefix", backend.get("install_prefix")),
        ("liboqs shared library", backend.get("shared_library")),
        ("liboqs shared library SHA-256", backend.get("shared_library_sha256")),
        ("liboqs source commit", build.get("commit")),
        ("liboqs source tag", build.get("describe")),
        ("liboqs build type", build.get("build_type")),
        ("BUILD_SHARED_LIBS", build.get("shared_library")),
        ("OQS_USE_OPENSSL", build.get("openssl")),
        ("Minimal build", build.get("minimal_build")),
        ("Compiler", f"{build.get('compiler', {}).get('path')} (version {build.get('compiler', {}).get('version')})"),
        ("CMake", environment.get("tools", {}).get("cmake")),
        ("Ninja", environment.get("tools", {}).get("ninja")),
        ("Git", environment.get("tools", {}).get("git")),
        ("Repository commit", environment.get("git_commit")),
        ("Config SHA-256", manifest.get("config_sha256")),
    ]
    lines.append(markdown_table(["Item", "Value"], env_rows))
    lines.append("")
    lines.append("**Python packages:** " + ", ".join(f"`{name}` {version}" for name, version in packages.items() if version))
    lines.append("")
    lines.append(
        "**Build warning retained:** liboqs was compiled with MSVC 19.29. The build emitted a "
        "warning that liboqs cannot guarantee its optimization barrier on a non-GNUC/Clang "
        "toolchain and that generated assembly should be verified. E6 therefore reports "
        "functional performance only; it is not a constant-time or side-channel evaluation."
    )
    lines.append("")
    lines.append("## 3. Protocol descriptor")
    lines.append("")
    lines.append(
        "The signed message is a canonical JSON protocol descriptor with a domain separator "
        "(`QPZTA/v1/descriptor\\x00`). It contains the server identity, ML-KEM public-key hash, "
        "key ID, algorithm identifier, protocol version, validity interval, session ID and "
        "challenge ID. The exact definition is in `src/qpriv_zta/canonical.py`."
    )
    lines.append("")
    if not descriptors.empty:
        desc_rows = []
        for _, row in descriptors.iterrows():
            desc_rows.append(
                (
                    row.get("parameter_set"),
                    row.get("key_id"),
                    row.get("descriptor_sha256"),
                    row.get("descriptor_bytes"),
                    row.get("public_key_bytes"),
                    row.get("signature_bytes"),
                    row.get("initial_verification"),
                )
            )
        lines.append(
            markdown_table(
                [
                    "Parameter set",
                    "Key ID",
                    "Descriptor SHA-256",
                    "Descriptor bytes",
                    "Public key bytes",
                    "Signature bytes",
                    "Initial verify",
                ],
                desc_rows,
            )
        )
    else:
        lines.append("No descriptor records were available.")
    lines.append("")
    lines.append("The full descriptor field values are retained in `results/raw/E6_descriptors.csv`. No private key, KEM secret key or raw signature is written to the report.")
    lines.append("")
    lines.append("## 4. Algorithm availability and object sizes")
    lines.append("")
    if not availability.empty:
        avail_rows = []
        for _, row in availability.iterrows():
            avail_rows.append(
                (
                    row.get("parameter_set"),
                    row.get("status"),
                    row.get("claimed_nist_level"),
                    row.get("actual_public_key_bytes"),
                    row.get("expected_public_key_bytes"),
                    row.get("actual_secret_key_bytes"),
                    row.get("expected_secret_key_bytes"),
                    row.get("actual_signature_bytes"),
                    row.get("expected_signature_bytes"),
                    row.get("sizes_match"),
                    row.get("reason"),
                )
            )
        lines.append(
            markdown_table(
                [
                    "Parameter set",
                    "Status",
                    "NIST level",
                    "PK bytes",
                    "Expected PK",
                    "SK bytes",
                    "Expected SK",
                    "Sig bytes",
                    "Expected sig",
                    "Sizes match",
                    "Reason",
                ],
                avail_rows,
            )
        )
    else:
        lines.append("No availability table was available.")
    lines.append("")
    lines.append(
        "Expected sizes are the FIPS 204 / configured values. A size mismatch is treated as a "
        "failed preflight, not as a successful benchmark of a different algorithm."
    )
    lines.append("")
    if not size_summary.empty:
        size_rows = []
        for _, row in size_summary.iterrows():
            size_rows.append(
                (
                    row.get("parameter_set"),
                    row.get("message_bytes"),
                    row.get("public_key_bytes"),
                    row.get("secret_key_bytes"),
                    row.get("signature_bytes"),
                    row.get("match_public_key"),
                    row.get("match_secret_key"),
                    row.get("match_signature"),
                )
            )
        lines.append(
            markdown_table(
                [
                    "Parameter set",
                    "Message bytes",
                    "Public key bytes",
                    "Secret key bytes",
                    "Signature bytes",
                    "PK match",
                    "SK match",
                    "Sig match",
                ],
                size_rows,
            )
        )
    lines.append("")
    lines.append("## 5. Latency results")
    lines.append("")
    lines.append(
        "Warm-up operations were excluded from the statistics. The configured run used "
        f"**{manifest.get('warmup_iterations')}** warm-up and **{manifest.get('iterations')}** "
        f"measured iterations per operation and parameter set, in batches of "
        f"**{manifest.get('batch_size')}**. The timer was `{manifest.get('timer', 'time.perf_counter_ns')}`. "
        "P95 uses linear interpolation and standard deviation is the sample standard deviation "
        "(ddof=1). Latency statistics use successful measured calls; failures remain in the raw data."
    )
    lines.append("")
    if not summary.empty:
        latency_rows = []
        for _, row in summary.iterrows():
            latency_rows.append(
                (
                    row.get("parameter_set"),
                    row.get("operation"),
                    row.get("n_total"),
                    row.get("n_success"),
                    row.get("n_failure"),
                    row.get("median_ms"),
                    row.get("p95_ms"),
                    row.get("min_ms"),
                    row.get("max_ms"),
                    row.get("mean_ms"),
                    row.get("std_ms"),
                )
            )
        lines.append(
            markdown_table(
                [
                    "Parameter set",
                    "Operation",
                    "n total",
                    "n success",
                    "n failure",
                    "Median (ms)",
                    "P95 (ms)",
                    "Min (ms)",
                    "Max (ms)",
                    "Mean (ms)",
                    "Std (ms)",
                ],
                latency_rows,
            )
        )
    else:
        lines.append("No measured latency summary was available.")
    lines.append("")
    lines.append(_describe_metric(summary, "keygen", "Key generation"))
    lines.append("")
    lines.append(_describe_metric(summary, "sign", "Signing"))
    lines.append("")
    lines.append(_describe_metric(summary, "verify", "Verification"))
    lines.append("")
    if not batch_summary.empty:
        lines.append("**Batch medians (ms).** This table shows run-to-run stability inside the measurement run.")
        lines.append("")
        pivot = batch_summary.pivot_table(
            index=["parameter_set", "operation"],
            columns="batch",
            values="median_ms",
            aggfunc="first",
        ).reset_index()
        batch_headers = ["Parameter set", "Operation"] + [
            f"Batch {int(batch)}" for batch in pivot.columns[2:]
        ]
        batch_rows = []
        for _, row in pivot.iterrows():
            batch_rows.append(
                [row["parameter_set"], row["operation"]]
                + [row.get(column) for column in pivot.columns[2:]]
            )
        lines.append(markdown_table(batch_headers, batch_rows))
        lines.append("")
    lines.append("### Figures")
    lines.append("")
    if "latency_median" in figures:
        lines.append(f"![Median ML-DSA latency]({figures['latency_median'].as_posix()})")
        lines.append("")
    if "latency_distribution" in figures:
        lines.append(f"![ML-DSA latency distributions]({figures['latency_distribution'].as_posix()})")
        lines.append("")
    if "sizes" in figures:
        lines.append(f"![ML-DSA object sizes]({figures['sizes'].as_posix()})")
        lines.append("")
    lines.append("### Repeatability across retained runs")
    lines.append("")
    lines.append(
        f"The raw CSV retains **{len(retained_run_ids)}** complete run(s). The primary tables "
        f"and figures above use `{run_id}` only; runs are not pooled. Each run's manifest records "
        "the code revision, backend and environment used for that run."
    )
    lines.append("")
    if run_manifests:
        manifest_rows = []
        for item in run_manifests:
            item_environment = item.get("environment", {})
            commit = str(item_environment.get("git_commit") or "")
            manifest_rows.append(
                (
                    item.get("run_id", ""),
                    item.get("started_at_utc", ""),
                    item.get("status", ""),
                    commit[:12],
                    item.get("backend", {}).get("native_liboqs_version", ""),
                    item.get("iterations", ""),
                )
            )
        lines.append(
            markdown_table(
                ["Run", "Started (UTC)", "Status", "Commit", "liboqs", "Iterations"],
                manifest_rows,
            )
        )
        lines.append("")
    if not all_run_summary.empty:
        headers = ["Parameter set", "Operation"]
        for retained_run in retained_run_ids:
            label = _run_label(retained_run)
            headers.extend([f"{label} median (ms)", f"{label} P95 (ms)"])
        repeat_rows = []
        for parameter_set in _parameter_order(all_run_summary["parameter_set"]):
            for operation in _operation_order(all_run_summary["operation"]):
                subset = all_run_summary[
                    (all_run_summary["parameter_set"].astype(str) == parameter_set)
                    & (all_run_summary["operation"].astype(str) == operation)
                ]
                row: list[Any] = [parameter_set, operation]
                for retained_run in retained_run_ids:
                    item = subset[subset["run_id"].astype(str) == retained_run]
                    row.extend(
                        [
                            item.iloc[0]["median_ms"] if not item.empty else None,
                            item.iloc[0]["p95_ms"] if not item.empty else None,
                        ]
                    )
                repeat_rows.append(row)
        lines.append(markdown_table(headers, repeat_rows))
        lines.append("")
        if len(retained_run_ids) > 1:
            lines.append(
                "Differences between retained runs are shown as measured. They reflect machine "
                "state and scheduler variability; no run was discarded or replaced on the basis "
                "of its timings."
            )
            lines.append("")
    lines.append("## 6. Signature verification tests")
    lines.append("")
    lines.append(
        "Each case was executed for the configured number of trials. A positive case must be "
        "accepted; every negative case must be rejected. Length-check exceptions are recorded as "
        "rejections with the exception type. A failed test remains in the raw log."
    )
    lines.append("")
    if not verification_summary.empty:
        aggregate = verification_summary.groupby("parameter_set", sort=False).agg(
            trials=("trials", "sum"),
            passed=("passed_count", "sum"),
            failed=("failed_count", "sum"),
            all_passed=("all_passed", "all"),
        ).reset_index()
        lines.append(
            markdown_table(
                ["Parameter set", "Trials", "Passed", "Failed", "All cases passed"],
                [
                    (
                        row["parameter_set"],
                        int(row["trials"]),
                        int(row["passed"]),
                        int(row["failed"]),
                        bool(row["all_passed"]),
                    )
                    for _, row in aggregate.iterrows()
                ],
            )
        )
    else:
        lines.append("No verification tests were recorded.")
    lines.append("")
    lines.append("### Per-case results")
    lines.append("")
    if not verification_summary.empty:
        case_rows = []
        for _, row in verification_summary.iterrows():
            case_rows.append(
                (
                    row.get("parameter_set"),
                    row.get("case_id"),
                    row.get("case_description"),
                    row.get("trials"),
                    row.get("accepted_count"),
                    row.get("rejected_count"),
                    row.get("error_count"),
                    row.get("passed_count"),
                    row.get("failed_count"),
                    row.get("all_passed"),
                    row.get("median_ms"),
                    row.get("p95_ms"),
                )
            )
        lines.append(
            markdown_table(
                [
                    "Parameter set",
                    "Case",
                    "Description",
                    "Trials",
                    "Accepted",
                    "Rejected",
                    "Errors",
                    "Passed",
                    "Failed",
                    "All passed",
                    "Median (ms)",
                    "P95 (ms)",
                ],
                case_rows,
            )
        )
    lines.append("")
    lines.append("## 7. Failures and integrity checks")
    lines.append("")
    failed_benchmark = raw_df[
        (raw_df.get("phase", "") == "measured") & (~raw_df["success"].astype(bool))
    ] if "success" in raw_df else pd.DataFrame()
    failed_tests = verification_df[~verification_df["passed"].astype(bool)] if not verification_df.empty else pd.DataFrame()
    if failed_benchmark.empty and failed_tests.empty:
        lines.append("No failed measured benchmark trials and no failed verification tests were recorded in this run.")
    else:
        lines.append(f"- Failed measured benchmark trials: **{len(failed_benchmark)}**")
        lines.append(f"- Failed verification tests: **{len(failed_tests)}**")
        lines.append("")
        if not failed_benchmark.empty:
            lines.append("Failed benchmark rows are retained in `results/raw/E6_mldsa.csv` and summarised below.")
            lines.append("")
            fail_rows = []
            for _, row in failed_benchmark.head(20).iterrows():
                fail_rows.append(
                    (
                        row.get("parameter_set"),
                        row.get("operation"),
                        row.get("iteration"),
                        row.get("duration_ms"),
                        row.get("error_type"),
                        row.get("error_message"),
                    )
                )
            lines.append(
                markdown_table(
                    ["Parameter set", "Operation", "Iteration", "Duration (ms)", "Error type", "Error message"],
                    fail_rows,
                )
            )
        if not failed_tests.empty:
            lines.append("")
            lines.append("Failed verification tests are retained in `results/raw/E6_verification_tests.csv` and summarised below.")
            lines.append("")
            test_rows = []
            for _, row in failed_tests.head(20).iterrows():
                test_rows.append(
                    (
                        row.get("parameter_set"),
                        row.get("case_id"),
                        row.get("trial"),
                        row.get("expected_accept"),
                        row.get("observed_accept"),
                        row.get("error_type"),
                        row.get("error_message"),
                    )
                )
            lines.append(
                markdown_table(
                    ["Parameter set", "Case", "Trial", "Expected", "Observed", "Error type", "Error message"],
                    test_rows,
                )
            )
    lines.append("")
    lines.append("## 8. Interpretation")
    lines.append("")
    if sizes_all_match:
        lines.append(
            "For every executed parameter set, the measured public-key, secret-key and "
            "signature sizes matched the configured FIPS 204 sizes."
        )
    else:
        lines.append(
            "At least one measured object size did not match the configured FIPS 204 size; "
            "see section 4 before using the corresponding latency results."
        )
    if verification_all_passed:
        lines.append(
            "All recorded positive and negative verification trials matched their expected "
            "outcome: valid descriptors were accepted, and modified descriptors, modified "
            "signatures and unrelated keys were rejected."
        )
    else:
        lines.append(
            "At least one verification trial did not match its expected outcome; the failed "
            "trials are retained in section 7 and in the raw verification log."
        )
    if unavailable:
        lines.append(
            "The availability preflight did not report every configured parameter set as "
            "AVAILABLE with matching sizes; unavailable or mismatched parameter sets were "
            "not benchmarked and are listed in section 4."
        )
    lines.append(
        "These are functional and performance checks on one software implementation, not a "
        "proof of implementation security."
    )
    lines.append("")
    lines.append(
        "The latency ranking in this run should be read as a property of this Windows machine, "
        "this liboqs build and the Python-visible call boundary. It is not a universal ranking of "
        "ML-DSA parameter sets, and it is not an end-to-end authentication latency. E6 does not "
        "measure TLS, ML-KEM encapsulation, ZKP proving, policy evaluation or device I/O."
    )
    lines.append("")
    lines.append(
        "The result also does not establish side-channel resistance. The liboqs build warned that "
        "its optimization barrier is not guaranteed on MSVC. A constant-time or leakage assessment "
        "would require a separate, appropriately controlled experiment."
    )
    lines.append("")
    lines.append("## 9. Limitations and deviations")
    lines.append("")
    lines.append(
        f"- Single machine, single operating-system family; {len(retained_run_ids)} complete "
        "run(s) are retained and the primary tables use the latest. No CPU pinning, isolated "
        "core or real-time scheduling."
    )
    lines.append("- Python-visible timing includes ctypes and object allocation; it is not a pure C-call cycle count.")
    lines.append("- Garbage collection was disabled during timed loops as configured; this is recorded in the manifest and raw rows.")
    lines.append("- CPU frequency scaling, background processes and thermal state were not controlled beyond closing other work.")
    lines.append(
        "- Parameter sets were measured sequentially in the fixed order ML-DSA-44, ML-DSA-65, "
        "ML-DSA-87; raw rows were appended between parameter-set blocks, outside the timed "
        "calls. Measurement order, cache state and thermal history were not randomized."
    )
    lines.append("- The descriptor uses a real ML-KEM-768 public-key hash, but E6 does not benchmark ML-KEM or establish an integrated handshake.")
    lines.append("- liboqs was built locally from tag 0.16.0 with a minimal algorithm set; the exact source commit and build flags are in the manifest.")
    lines.append("- The prototype uses software-held keys. No hardware-backed key storage or attestation is evaluated.")
    lines.append("- E6 does not compare against the manuscript's unverified performance figures; no prior ML-DSA benchmark exists in this repository.")
    lines.append("")
    lines.append("## 10. Reproducibility")
    lines.append("")
    lines.append("```text")
    lines.append("scripts/build_liboqs.bat")
    lines.append(".venv\\Scripts\\python.exe scripts\\run_e6.py --config configs\\e6_config.yaml")
    lines.append("```")
    lines.append("")
    lines.append("Raw and processed artefacts:")
    lines.append("")
    lines.append("- `results/raw/E6_mldsa.csv` — measured trials")
    lines.append("- `results/raw/E6_warmup.csv` — warm-up trials, `reportable=false`")
    lines.append("- `results/raw/E6_descriptors.csv` — descriptors, hashes and initial verification")
    lines.append("- `results/raw/E6_verification_tests.csv` — positive and negative verification trials")
    lines.append("- `results/raw/E6_availability.csv` — parameter-set availability and size checks")
    lines.append("- `results/raw/manifests/E6_run_<run_id>.json` — run manifest")
    lines.append("- `results/processed/E6_summary.csv` — latency summary for the reported run")
    lines.append("- `results/processed/E6_summary_all_runs.csv` — latency summaries for every retained run")
    lines.append("- `results/processed/E6_summary_by_batch.csv` — per-batch stability")
    lines.append("- `results/processed/E6_sizes.csv` — object sizes")
    lines.append("- `results/processed/E6_verification_summary.csv` — verification-case summary")
    lines.append("- `figures/E6_latency_median.png`, `figures/E6_latency_distribution.png`, `figures/E6_sizes.png`")
    lines.append("")
    lines.append("The run manifest records the config hash, code hashes, library versions, compiler, hardware, OS and raw-data paths. Re-running the harness appends a new `run_id` block to the raw CSVs; it does not edit earlier raw rows.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("_Generated from measured CSV data by `src/qpriv_zta/experiments/e6_analysis.py`._")
    lines.append("")

    report_path = Path(report_path)
    ensure_directory(report_path.parent)
    report_path.write_text("\n".join(lines), encoding="utf-8")


def analyze_run(
    *,
    repo_root: Path,
    raw_path: Path,
    verification_path: Path,
    descriptors_path: Path,
    manifest_path: Path,
    processed_dir: Path,
    figures_dir: Path,
    report_path: Path,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Load a run, write processed summaries and figures, and render the report."""
    run_id, raw_df = load_run(raw_path, run_id)
    all_raw_df = load_all_runs(raw_path)
    verification_df = load_verification(verification_path, run_id)
    descriptors_df = load_descriptors(descriptors_path, run_id)
    manifest = load_manifest(manifest_path)

    summary = compute_latency_summary(raw_df)
    batch_summary = compute_batch_summary(raw_df)
    all_run_summary = compute_all_run_summary(all_raw_df)
    retained_run_ids = sorted(
        str(value) for value in all_raw_df["run_id"].dropna().unique()
    )
    run_manifests: list[dict[str, Any]] = []
    for retained_run in retained_run_ids:
        candidate = Path(manifest_path).parent / f"E6_run_{retained_run}.json"
        run_manifests.append(
            load_manifest(candidate) if candidate.exists() else {"run_id": retained_run}
        )
    if not any(item.get("run_id") == run_id for item in run_manifests):
        primary = dict(manifest)
        primary.setdefault("run_id", run_id)
        run_manifests.append(primary)
        run_manifests.sort(key=lambda item: str(item.get("run_id", "")))
    expected_sizes = (
        manifest.get("config_snapshot", {}).get("signature", {}).get("expected_sizes", {})
    )
    size_summary = compute_size_summary(raw_df, descriptors_df, expected_sizes)
    verification_summary = compute_verification_summary(verification_df)

    for frame in (summary, batch_summary, size_summary, verification_summary):
        if not frame.empty:
            frame.insert(0, "run_id", run_id)

    processed_dir = ensure_directory(processed_dir)
    figures_dir = ensure_directory(figures_dir)

    summary_path = processed_dir / "E6_summary.csv"
    all_runs_path = processed_dir / "E6_summary_all_runs.csv"
    batch_path = processed_dir / "E6_summary_by_batch.csv"
    sizes_path = processed_dir / "E6_sizes.csv"
    verification_summary_path = processed_dir / "E6_verification_summary.csv"
    availability_path = processed_dir / "E6_availability.csv"

    summary.to_csv(summary_path, index=False)
    all_run_summary.to_csv(all_runs_path, index=False)
    batch_summary.to_csv(batch_path, index=False)
    size_summary.to_csv(sizes_path, index=False)
    verification_summary.to_csv(verification_summary_path, index=False)

    availability = pd.DataFrame(manifest.get("availability", []))
    availability.to_csv(availability_path, index=False)

    figure_paths = {
        "latency_median": figures_dir / "E6_latency_median.png",
        "latency_distribution": figures_dir / "E6_latency_distribution.png",
        "sizes": figures_dir / "E6_sizes.png",
    }
    plot_latency_median(summary, figure_paths["latency_median"], run_id)
    plot_latency_distribution(raw_df, figure_paths["latency_distribution"], run_id)
    plot_sizes(size_summary, figure_paths["sizes"], run_id)

    render_report(
        run_id=run_id,
        manifest=manifest,
        summary=summary,
        batch_summary=batch_summary,
        all_run_summary=all_run_summary,
        run_manifests=run_manifests,
        size_summary=size_summary,
        verification_summary=verification_summary,
        descriptors=descriptors_df,
        availability=availability,
        raw_df=raw_df,
        verification_df=verification_df,
        figures={
            "latency_median": figure_paths["latency_median"].relative_to(repo_root),
            "latency_distribution": figure_paths["latency_distribution"].relative_to(repo_root),
            "sizes": figure_paths["sizes"].relative_to(repo_root),
        },
        report_path=report_path,
        repo_root=repo_root,
    )
    return {
        "run_id": run_id,
        "summary_csv": summary_path,
        "all_runs_csv": all_runs_path,
        "batch_csv": batch_path,
        "sizes_csv": sizes_path,
        "verification_summary_csv": verification_summary_path,
        "availability_csv": availability_path,
        "figures": figure_paths,
        "report": report_path,
        "measured_rows": int(len(raw_df)),
        "verification_rows": int(len(verification_df)),
    }
