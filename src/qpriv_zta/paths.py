"""Repository paths shared by the QPriv-ZTA experiment harness."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
CONFIG_DIR = REPO_ROOT / "configs"
RESULTS_RAW_DIR = REPO_ROOT / "results" / "raw"
RESULTS_PROCESSED_DIR = REPO_ROOT / "results" / "processed"
FIGURES_DIR = REPO_ROOT / "figures"
LOGS_DIR = REPO_ROOT / "logs"
VENDOR_DIR = REPO_ROOT / "vendor"
LIBOQS_SRC_DIR = VENDOR_DIR / "liboqs"
LIBOQS_BUILD_DIR = VENDOR_DIR / "liboqs-build"
LIBOQS_INSTALL_DIR = VENDOR_DIR / "liboqs-install"


def repo_path(*parts: str) -> Path:
    """Return an absolute path inside the repository."""
    return REPO_ROOT.joinpath(*parts)


def ensure_directory(path: Path) -> Path:
    """Create a directory (including parents) and return it."""
    path.mkdir(parents=True, exist_ok=True)
    return path
