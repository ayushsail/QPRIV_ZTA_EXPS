"""Environment capture for reproducible experiment manifests."""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from qpriv_zta.paths import (
    LIBOQS_BUILD_DIR,
    LIBOQS_SRC_DIR,
    REPO_ROOT,
)

try:  # Windows-only; guarded so the module remains importable elsewhere.
    import winreg
except ImportError:  # pragma: no cover - non-Windows
    winreg = None  # type: ignore[assignment]


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string with microseconds."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _windows_registry_value(root: Any, key_path: str, value_name: str) -> str | None:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, key_path) as key:
            value, _ = winreg.QueryValueEx(key, value_name)
            return str(value)
    except OSError:
        return None


def cpu_name() -> str:
    """Return a human-readable CPU model name."""
    if winreg is not None:
        value = _windows_registry_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        )
        if value:
            return " ".join(value.split())
    return platform.processor() or platform.machine() or "unknown"


def os_description() -> str:
    """Return an operating-system description suitable for a paper table."""
    if winreg is not None:
        product = _windows_registry_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "ProductName",
        )
        display = _windows_registry_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "DisplayVersion",
        )
        build = _windows_registry_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuild",
        )
        if product:
            suffix = " ".join(part for part in (display, f"build {build}" if build else "") if part)
            return f"{product} {suffix}".strip()
    return platform.platform()


def git_state(path: Path) -> dict[str, Any]:
    """Return the Git commit and dirty state for a directory, if available."""
    git = shutil.which("git")
    if not git or not (path / ".git").exists():
        return {"commit": None, "dirty": None, "status_porcelain": None}
    try:
        commit = subprocess.run(
            [git, "-C", str(path), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        status = subprocess.run(
            [git, "-C", str(path), "status", "--porcelain"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
        return {
            "commit": commit,
            "dirty": bool(status.strip()),
            "status_porcelain": status.splitlines(),
        }
    except (OSError, subprocess.SubprocessError):
        return {"commit": None, "dirty": None, "status_porcelain": None}


def _first_existing(*candidates: str | None) -> str | None:
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    return None


def tool_versions() -> dict[str, Any]:
    """Return versions of the build and runtime tools used by the project."""
    venv_scripts = REPO_ROOT / ".venv" / "Scripts"
    cmake = _first_existing(str(venv_scripts / "cmake.exe"), shutil.which("cmake"))
    ninja = _first_existing(str(venv_scripts / "ninja.exe"), shutil.which("ninja"))
    git = shutil.which("git")

    def _run(command: list[str]) -> str | None:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            output = (result.stdout or "") + (result.stderr or "")
            return output.strip().splitlines()[0] if output.strip() else None
        except (OSError, subprocess.SubprocessError):
            return None

    return {
        "cmake": _run([cmake, "--version"]) if cmake else None,
        "ninja": _run([ninja, "--version"]) if ninja else None,
        "git": _run([git, "--version"]) if git else None,
        "python_executable": sys.executable,
    }


def compiler_info() -> dict[str, Any]:
    """Read the C compiler recorded by the liboqs CMake build."""
    compiler: str | None = None
    version: str | None = None
    candidates = sorted(LIBOQS_BUILD_DIR.glob("CMakeFiles/*/CMakeCCompiler.cmake"))
    if candidates:
        text = candidates[0].read_text(encoding="utf-8", errors="replace")
        compiler_match = re.search(r'set\(CMAKE_C_COMPILER "([^"]+)"\)', text)
        version_match = re.search(r'set\(CMAKE_C_COMPILER_VERSION "([^"]+)"\)', text)
        compiler = compiler_match.group(1) if compiler_match else None
        version = version_match.group(1) if version_match else None
    return {"path": compiler, "version": version}


def liboqs_build_info() -> dict[str, Any]:
    """Summarise the pinned liboqs source and build configuration."""
    info: dict[str, Any] = {
        "source_directory": str(LIBOQS_SRC_DIR),
        "commit": None,
        "describe": None,
        "build_type": None,
        "shared_library": None,
        "openssl": None,
        "minimal_build": None,
        "compiler": compiler_info(),
    }
    if (LIBOQS_SRC_DIR / ".git").exists():
        state = git_state(LIBOQS_SRC_DIR)
        info["commit"] = state["commit"]
        git = shutil.which("git")
        if git:
            try:
                info["describe"] = subprocess.run(
                    [git, "-C", str(LIBOQS_SRC_DIR), "describe", "--tags", "--always"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=10,
                ).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                pass
    cache = LIBOQS_BUILD_DIR / "CMakeCache.txt"
    if cache.exists():
        text = cache.read_text(encoding="utf-8", errors="replace")
        patterns = {
            "build_type": r"^CMAKE_BUILD_TYPE:[A-Z]+=(.*)$",
            "shared_library": r"^BUILD_SHARED_LIBS:[A-Z]+=(.*)$",
            "openssl": r"^OQS_USE_OPENSSL:[A-Z]+=(.*)$",
            "minimal_build": r"^OQS_MINIMAL_BUILD:[A-Z]+=(.*)$",
        }
        for key, pattern in patterns.items():
            match = re.search(pattern, text, flags=re.MULTILINE)
            if match:
                info[key] = match.group(1).strip()
    return info


def python_packages() -> dict[str, str | None]:
    """Return versions of the packages that directly affect E6 results."""
    packages = [
        "liboqs-python",
        "numpy",
        "pandas",
        "matplotlib",
        "psutil",
        "PyYAML",
        "pytest",
    ]
    versions: dict[str, str | None] = {}
    for package in packages:
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    return versions


def collect_environment() -> dict[str, Any]:
    """Collect a complete environment manifest for one run."""
    memory = psutil.virtual_memory()
    disk = shutil.disk_usage(REPO_ROOT)
    frequencies = psutil.cpu_freq()
    repository = git_state(REPO_ROOT)
    return {
        "timestamp_utc": utc_now_iso(),
        "hostname": socket.gethostname(),
        "operator": os.environ.get("USERNAME") or os.environ.get("USER") or "unknown",
        "os": os_description(),
        "platform": platform.platform(),
        "kernel_version": platform.version(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "python_executable": sys.executable,
        "cpu": cpu_name(),
        "cpu_physical_cores": psutil.cpu_count(logical=False),
        "cpu_logical_cores": psutil.cpu_count(logical=True),
        "cpu_frequency_mhz_current": round(frequencies.current, 1) if frequencies else None,
        "cpu_frequency_mhz_max": round(frequencies.max, 1) if frequencies and frequencies.max else None,
        "ram_total_gb": round(memory.total / (1024**3), 2),
        "disk_total_gb": round(disk.total / (1024**3), 2),
        "disk_free_gb": round(disk.free / (1024**3), 2),
        "repository": str(REPO_ROOT),
        "git_commit": repository["commit"],
        "git_dirty": repository["dirty"],
        "git_status_porcelain": repository["status_porcelain"],
        "tools": tool_versions(),
        "python_packages": python_packages(),
        "liboqs_build": liboqs_build_info(),
        "environment_variables": {
            "OQS_INSTALL_PATH": os.environ.get("OQS_INSTALL_PATH"),
            "PYTHONPATH": os.environ.get("PYTHONPATH"),
            "PATH_contains_liboqs": "liboqs" in os.environ.get("PATH", "").lower(),
        },
    }
