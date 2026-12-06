"""Adapter for Open Quantum Safe liboqs and its Python bindings.

Only standardized ML-DSA algorithms are accepted by the E6 harness. The module
never falls back to another signature scheme. It also configures the locally
built liboqs shared library before importing the ``oqs`` package, because the
Python binding otherwise attempts a network build into ``$HOME/_oqs``.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from qpriv_zta.paths import LIBOQS_INSTALL_DIR

ML_DSA_PARAMETER_SETS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
DEFAULT_KEM_PARAMETER_SET = "ML-KEM-768"


class LibOqsUnavailableError(RuntimeError):
    """Raised when the local liboqs build or required algorithm is unavailable."""


@dataclass(frozen=True)
class SignatureDetails:
    """Algorithm metadata and FIPS 204 object sizes reported by liboqs."""

    name: str
    version: str
    claimed_nist_level: int
    is_euf_cma: bool
    is_suf_cma: bool
    supports_context_signing: bool
    public_key_bytes: int
    secret_key_bytes: int
    signature_bytes: int

    @classmethod
    def from_oqs(cls, details: dict[str, Any]) -> "SignatureDetails":
        return cls(
            name=str(details["name"]),
            version=str(details["version"]),
            claimed_nist_level=int(details["claimed_nist_level"]),
            is_euf_cma=bool(details["is_euf_cma"]),
            is_suf_cma=bool(details["is_suf_cma"]),
            supports_context_signing=bool(
                details.get("supports_context_signing", details.get("sig_with_ctx_support", False))
            ),
            public_key_bytes=int(details["length_public_key"]),
            secret_key_bytes=int(details["length_secret_key"]),
            signature_bytes=int(details["length_signature"]),
        )


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of a signature verification call."""

    accepted: bool
    error_type: str | None = None
    error_message: str | None = None


_DLL_DIRECTORY_HANDLES: list[Any] = []


def configure_liboqs(install_path: str | Path | None = None) -> Path:
    """Configure environment variables so ``import oqs`` finds the local build.

    Raises ``LibOqsUnavailableError`` with build instructions rather than
    allowing liboqs-python to download or build a different library.
    """
    explicit = install_path or os.environ.get("OQS_INSTALL_PATH")
    prefix = Path(explicit).expanduser().resolve() if explicit else LIBOQS_INSTALL_DIR
    if os.name == "nt":
        candidates = [prefix / "bin" / "oqs.dll", prefix / "bin" / "liboqs.dll"]
    else:  # pragma: no cover - E6 was executed on Windows
        candidates = [
            prefix / "lib" / "liboqs.so",
            prefix / "lib64" / "liboqs.so",
            prefix / "lib" / "liboqs.dylib",
        ]
    library = next((candidate for candidate in candidates if candidate.exists()), None)
    if library is None:
        raise LibOqsUnavailableError(
            "No local liboqs shared library found. Expected one of: "
            + ", ".join(str(candidate) for candidate in candidates)
            + ". Build it with scripts/build_liboqs.bat or set OQS_INSTALL_PATH "
            "to a valid liboqs install prefix. The harness will not substitute a "
            "different signature algorithm."
        )

    os.environ.setdefault("OQS_INSTALL_PATH", str(prefix))
    if os.name == "nt":
        bin_dir = str(library.parent)
        path_entries = os.environ.get("PATH", "").split(os.pathsep)
        if bin_dir not in path_entries:
            os.environ["PATH"] = bin_dir + os.pathsep + os.environ.get("PATH", "")
        try:
            _DLL_DIRECTORY_HANDLES.append(os.add_dll_directory(bin_dir))
        except (AttributeError, OSError):
            pass
    return prefix


def _import_oqs() -> Any:
    configure_liboqs()
    try:
        import oqs  # type: ignore[import-not-found]
    except Exception as exc:  # pragma: no cover - depends on local native build
        raise LibOqsUnavailableError(f"Failed to import the oqs Python binding: {exc}") from exc
    return oqs


def liboqs_version() -> str:
    """Return the native liboqs version string."""
    return str(_import_oqs().oqs_version())


def liboqs_python_version() -> str | None:
    """Return the installed liboqs-python package version."""
    try:
        return importlib.metadata.version("liboqs-python")
    except importlib.metadata.PackageNotFoundError:
        return None


def enabled_signature_algorithms() -> tuple[str, ...]:
    """Return the signature mechanisms enabled in the native library."""
    return tuple(_import_oqs().get_enabled_sig_mechanisms())


def enabled_kem_algorithms() -> tuple[str, ...]:
    """Return the KEM mechanisms enabled in the native library."""
    return tuple(_import_oqs().get_enabled_kem_mechanisms())


def is_available() -> bool:
    """Return True if the local liboqs binding can be loaded."""
    try:
        _import_oqs()
    except LibOqsUnavailableError:
        return False
    return True


def require_algorithms(
    signature_parameter_sets: tuple[str, ...] | list[str] = ML_DSA_PARAMETER_SETS,
    kem_parameter_set: str = DEFAULT_KEM_PARAMETER_SET,
) -> None:
    """Raise if any required standardized algorithm is unavailable."""
    oqs = _import_oqs()
    available_sigs = set(oqs.get_enabled_sig_mechanisms())
    available_kems = set(oqs.get_enabled_kem_mechanisms())
    missing_sigs = [name for name in signature_parameter_sets if name not in available_sigs]
    if missing_sigs:
        raise LibOqsUnavailableError(
            "Required ML-DSA parameter set(s) unavailable: "
            + ", ".join(missing_sigs)
            + ". Enabled signature mechanisms: "
            + ", ".join(sorted(available_sigs))
        )
    if kem_parameter_set not in available_kems:
        raise LibOqsUnavailableError(
            f"Required KEM {kem_parameter_set} is unavailable. Enabled KEM mechanisms: "
            + ", ".join(sorted(available_kems))
        )


def get_signature_details(parameter_set: str) -> SignatureDetails:
    """Return liboqs metadata for one ML-DSA parameter set."""
    oqs = _import_oqs()
    try:
        with oqs.Signature(parameter_set) as sig:
            return SignatureDetails.from_oqs(sig.details)
    except Exception as exc:
        raise LibOqsUnavailableError(
            f"ML-DSA parameter set {parameter_set!r} is unavailable: {exc}"
        ) from exc


class MlDsaSigner(AbstractContextManager["MlDsaSigner"]):
    """Thin wrapper around ``oqs.Signature`` used for key generation and signing.

    The native object holds the secret key. The wrapper deliberately does not
    expose an export method and never logs key material.
    """

    def __init__(self, parameter_set: str):
        if parameter_set not in ML_DSA_PARAMETER_SETS:
            raise ValueError(
                f"{parameter_set!r} is not one of the standardized ML-DSA parameter sets"
            )
        oqs = _import_oqs()
        self._oqs = oqs
        self.parameter_set = parameter_set
        self._signature = oqs.Signature(parameter_set)
        self.details = SignatureDetails.from_oqs(self._signature.details)
        self._closed = False

    def generate_keypair(self) -> bytes:
        """Generate a fresh key pair and return the public key."""
        return self._signature.generate_keypair()

    def sign(self, message: bytes) -> bytes:
        """Sign a message with the key pair currently held by the object."""
        return self._signature.sign(message)

    def close(self) -> None:
        if not self._closed:
            self._signature.free()
            self._closed = True

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None:
        self.close()


class MlDsaVerifier(AbstractContextManager["MlDsaVerifier"]):
    """Wrapper around liboqs verification that records length-check rejections."""

    def __init__(self, parameter_set: str):
        if parameter_set not in ML_DSA_PARAMETER_SETS:
            raise ValueError(
                f"{parameter_set!r} is not one of the standardized ML-DSA parameter sets"
            )
        oqs = _import_oqs()
        self._signature = oqs.Signature(parameter_set)
        self.parameter_set = parameter_set
        self.details = SignatureDetails.from_oqs(self._signature.details)
        self._closed = False

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> VerificationResult:
        """Verify a signature and turn input-length errors into rejections."""
        try:
            accepted = bool(self._signature.verify(message, signature, public_key))
            return VerificationResult(accepted=accepted)
        except (TypeError, ValueError) as exc:
            return VerificationResult(
                accepted=False,
                error_type=type(exc).__name__,
                error_message=str(exc),
            )

    def close(self) -> None:
        if not self._closed:
            self._signature.free()
            self._closed = True

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None:
        self.close()


class MlKem(AbstractContextManager["MlKem"]):
    """Minimal ML-KEM wrapper used to create a real KEM public-key hash."""

    def __init__(self, parameter_set: str = DEFAULT_KEM_PARAMETER_SET):
        oqs = _import_oqs()
        self._kem = oqs.KeyEncapsulation(parameter_set)
        self.parameter_set = parameter_set
        self._closed = False

    def generate_keypair(self) -> bytes:
        """Generate a key pair and return the public key."""
        return self._kem.generate_keypair()

    def close(self) -> None:
        if not self._closed:
            self._kem.free()
            self._closed = True

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None:
        self.close()


def _sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _shared_library_path() -> Path | None:
    prefix = Path(os.environ.get("OQS_INSTALL_PATH", LIBOQS_INSTALL_DIR))
    if os.name == "nt":
        candidates = [prefix / "bin" / "oqs.dll", prefix / "bin" / "liboqs.dll"]
    else:  # pragma: no cover - E6 was executed on Windows
        candidates = [
            prefix / "lib" / "liboqs.so",
            prefix / "lib64" / "liboqs.so",
            prefix / "lib" / "liboqs.dylib",
        ]
    return next((candidate for candidate in candidates if candidate.exists()), None)


def backend_info() -> dict[str, Any]:
    """Return backend provenance for the run manifest and report."""
    oqs = _import_oqs()
    details = {}
    for parameter_set in ML_DSA_PARAMETER_SETS:
        if parameter_set in oqs.get_enabled_sig_mechanisms():
            item = get_signature_details(parameter_set)
            details[parameter_set] = {
                "version": item.version,
                "claimed_nist_level": item.claimed_nist_level,
                "is_euf_cma": item.is_euf_cma,
                "is_suf_cma": item.is_suf_cma,
                "supports_context_signing": item.supports_context_signing,
                "public_key_bytes": item.public_key_bytes,
                "secret_key_bytes": item.secret_key_bytes,
                "signature_bytes": item.signature_bytes,
            }
    library = _shared_library_path()
    return {
        "name": "liboqs-python",
        "python_binding_version": liboqs_python_version(),
        "native_liboqs_version": str(oqs.oqs_version()),
        "install_prefix": str(Path(os.environ.get("OQS_INSTALL_PATH", LIBOQS_INSTALL_DIR))),
        "shared_library": str(library) if library else None,
        "shared_library_sha256": _sha256_file(library) if library else None,
        "enabled_signature_algorithms": list(oqs.get_enabled_sig_mechanisms()),
        "enabled_kem_algorithms": list(oqs.get_enabled_kem_mechanisms()),
        "signature_details": details,
    }
