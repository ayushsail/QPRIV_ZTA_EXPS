"""Record the P0 environment for the E11 experiment.

Writes ``environment.json`` next to this script. The record contains no secret
key material: only versions, platform metadata and source-file hashes.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

EXPERIMENT_DIR = Path(__file__).resolve().parent
REPO_ROOT = EXPERIMENT_DIR.parents[1]
SRC_DIR = REPO_ROOT / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from qpriv_zta.crypto import (  # noqa: E402
    KEM_ALGORITHM,
    KEM_CIPHERTEXT_BYTES,
    KEM_PUBLIC_KEY_BYTES,
    KEM_SECRET_KEY_SEED_BYTES,
    SHARED_SECRET_BYTES,
    SIGNATURE_BYTES,
    SIG_ALGORITHM,
    SIG_PUBLIC_KEY_BYTES,
    SIG_SECRET_KEY_SEED_BYTES,
)

OUTPUT_PATH = EXPERIMENT_DIR / "environment.json"


def _total_ram_bytes() -> int | None:
    if os.name == "nt":
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.ullTotalPhys)
        return None

    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return None


def _git_commit() -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    commit = result.stdout.strip()
    return commit if result.returncode == 0 and commit else None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _source_hashes() -> dict[str, str]:
    paths = sorted((SRC_DIR / "qpriv_zta").glob("*.py"))
    paths += sorted((REPO_ROOT / "tests").glob("*.py"))
    paths += sorted(EXPERIMENT_DIR.glob("*.py"))
    paths += sorted((REPO_ROOT / "configs").glob("*.json"))
    paths += [
        REPO_ROOT / "requirements.txt",
        REPO_ROOT / "pytest.ini",
    ]
    return {
        path.relative_to(REPO_ROOT).as_posix(): _sha256_file(path)
        for path in paths
        if path.exists()
    }


def main() -> None:
    from cryptography.hazmat.backends.openssl.backend import backend

    try:
        pytest_version = metadata.version("pytest")
    except metadata.PackageNotFoundError:
        pytest_version = None

    record = {
        "experiment": "E11",
        "phase": "P0",
        "refreshed_at_phase": "P5",
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository": str(REPO_ROOT),
        "git_commit": _git_commit(),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "platform": platform.platform(),
            "cpu_count_logical": os.cpu_count(),
            "ram_bytes": _total_ram_bytes(),
        },
        "python": {
            "version": sys.version,
            "version_info": list(sys.version_info[:3]),
            "implementation": platform.python_implementation(),
            "compiler": platform.python_compiler(),
            "executable": sys.executable,
        },
        "libraries": {
            "cryptography": metadata.version("cryptography"),
            "openssl": backend.openssl_version_text(),
            "pytest": pytest_version,
        },
        "suite": {
            "kem": KEM_ALGORITHM,
            "signature": SIG_ALGORITHM,
            "kem_public_key_bytes": KEM_PUBLIC_KEY_BYTES,
            "kem_secret_seed_bytes": KEM_SECRET_KEY_SEED_BYTES,
            "kem_ciphertext_bytes": KEM_CIPHERTEXT_BYTES,
            "shared_secret_bytes": SHARED_SECRET_BYTES,
            "signature_public_key_bytes": SIG_PUBLIC_KEY_BYTES,
            "signature_secret_seed_bytes": SIG_SECRET_KEY_SEED_BYTES,
            "signature_bytes": SIGNATURE_BYTES,
        },
        "source_sha256": _source_hashes(),
        "notes": [
            "Isolated E11 key-establishment reference protocol; not the full "
            "QPriv-ZTA framework.",
            "Environment was captured at P0 and refreshed at P5; source "
            "hashes cover the P0-P5 reference modules, tests, attack harness, "
            "naive controls, P5 trial harness, evidence generators and "
            "configs.",
            "Private key seeds are test-only and never written to this file.",
            "ML-KEM-512 is not exposed by the installed backend; P3/P4/P5 use "
            "it only as an unsupported suite identifier.",
        ],
    }

    OUTPUT_PATH.write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"Wrote {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
