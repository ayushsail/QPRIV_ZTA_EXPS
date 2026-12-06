"""Stateful replay verifier used by the E8 evaluation.

The repository had no nonce store or policy layer, so this module supplies the
minimum verifier needed to test replay defenses around the frozen E7 proof:

* a SQLite challenge/nonce store with an atomic consume operation;
* an in-order proof-verification service backed by snarkjs;
* ordered policy checks for challenge existence, expiry, packet freshness
  metadata, public-signal binding, principal/session/resource binding, proof
  validity, and nonce consumption.

Every rejection is produced by a real check. No case-specific result is
hardcoded.
"""

from __future__ import annotations

import json
import queue
import sqlite3
import subprocess
import threading
import time
from collections import deque
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from qpriv_zta.protocol.packet import (
    PUBLIC_SIGNAL_NAMES,
    AuthPacket,
    Challenge,
    RequestContext,
)

STAGE_ACCEPTED = "accepted"
STAGE_MISSING_CHALLENGE_ID = "missing_challenge_id"
STAGE_INVALID_PACKET = "invalid_packet"
STAGE_UNKNOWN_CHALLENGE = "unknown_challenge"
STAGE_EXPIRED = "challenge_expired"
STAGE_CONSUMED = "challenge_consumed"
STAGE_PACKET_EPOCH = "packet_epoch_mismatch"
STAGE_PACKET_COUNTER = "packet_counter_mismatch"
STAGE_PUBLIC_SIGNAL = "public_signal_mismatch"
STAGE_PRINCIPAL = "principal_mismatch"
STAGE_REQUEST_SESSION = "request_session_mismatch"
STAGE_REQUEST_RESOURCE = "request_resource_mismatch"
STAGE_REQUEST_EPOCH = "request_epoch_mismatch"
STAGE_PROOF_INVALID = "proof_invalid"
STAGE_PROOF_BACKEND = "proof_backend_error"
STAGE_STATE_ERROR = "state_error"


@dataclass(frozen=True)
class ProofResult:
    """Outcome of one Groth16 verification call.

    ``service_ok`` is False only when the verifier backend itself failed. A
    malformed or invalid proof returns ``service_ok=True`` and
    ``verified=False`` because the crypto check ran and rejected it.
    """

    service_ok: bool
    verified: bool
    error: str = ""


@dataclass(frozen=True)
class VerificationResult:
    accepted: bool
    stage: str
    detail: str
    duration_ms: float
    proof_verified: bool = False
    state_error: bool = False


class ProofVerifier:
    """Persistent snarkjs Groth16 verification service.

    One Node process loads the verification key and handles requests
    sequentially. A lock serializes access from concurrent Python threads; the
    nonce-store race tested by E8 occurs after this proof check.
    """

    def __init__(
        self,
        node_script: Path,
        vk_path: Path,
        *,
        cwd: Path,
        timeout: float = 120.0,
    ) -> None:
        self.node_script = Path(node_script)
        self.vk_path = Path(vk_path)
        self.cwd = Path(cwd)
        self.timeout = float(timeout)
        self._lock = threading.Lock()
        self._process: subprocess.Popen[str] | None = None
        self._queue: queue.Queue[str | None] | None = None
        self._threads: list[threading.Thread] = []
        self._stderr_tail: deque[str] = deque(maxlen=20)
        self._closed = False
        self._next_id = 0
        self._start()

    def _start(self) -> None:
        if self._closed:
            raise RuntimeError("proof verifier is closed")
        if not self.node_script.is_file():
            raise FileNotFoundError(f"verifier script not found: {self.node_script}")
        if not self.vk_path.is_file():
            raise FileNotFoundError(f"verification key not found: {self.vk_path}")

        process = subprocess.Popen(
            ["node", str(self.node_script), str(self.vk_path)],
            cwd=str(self.cwd),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        response_queue: queue.Queue[str | None] = queue.Queue()
        stderr_tail: deque[str] = deque(maxlen=20)

        def pump_stdout() -> None:
            try:
                assert process.stdout is not None
                for line in process.stdout:
                    response_queue.put(line)
            finally:
                response_queue.put(None)

        def pump_stderr() -> None:
            try:
                assert process.stderr is not None
                for line in process.stderr:
                    stderr_tail.append(line.rstrip())
            except Exception:
                pass

        threads = [
            threading.Thread(target=pump_stdout, daemon=True),
            threading.Thread(target=pump_stderr, daemon=True),
        ]
        for thread in threads:
            thread.start()

        try:
            ready_line = response_queue.get(timeout=60.0)
        except queue.Empty as exc:
            process.kill()
            raise RuntimeError("proof verifier did not become ready") from exc
        if ready_line is None:
            process.kill()
            raise RuntimeError(
                "proof verifier exited during startup: " + "; ".join(stderr_tail)
            )
        try:
            ready = json.loads(ready_line)
        except json.JSONDecodeError as exc:
            process.kill()
            raise RuntimeError(f"invalid verifier ready line: {ready_line!r}") from exc
        if not ready.get("ready"):
            process.kill()
            raise RuntimeError(f"verifier startup failed: {ready!r}")

        self._process = process
        self._queue = response_queue
        self._threads = threads
        self._stderr_tail = stderr_tail

    def _stop_process(self) -> None:
        process = self._process
        self._process = None
        self._queue = None
        if process is None:
            return
        try:
            if process.stdin is not None:
                process.stdin.close()
        except Exception:
            pass
        try:
            process.wait(timeout=3.0)
        except Exception:
            try:
                process.terminate()
                process.wait(timeout=3.0)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass

    def verify(
        self, proof: Mapping[str, Any], public_signals: Sequence[str]
    ) -> ProofResult:
        with self._lock:
            if self._closed:
                return ProofResult(False, False, "proof verifier is closed")
            if self._process is None or self._process.poll() is not None:
                try:
                    self._start()
                except Exception as exc:
                    return ProofResult(False, False, f"restart failed: {exc}")

            self._next_id += 1
            request_id = self._next_id
            payload = {
                "id": request_id,
                "proof": dict(proof),
                "public_signals": [str(value) for value in public_signals],
            }
            assert self._process is not None and self._process.stdin is not None
            try:
                self._process.stdin.write(
                    json.dumps(payload, separators=(",", ":")) + "\n"
                )
                self._process.stdin.flush()
            except Exception as exc:
                self._stop_process()
                return ProofResult(False, False, f"request write failed: {exc}")

            assert self._queue is not None
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._stop_process()
                    return ProofResult(False, False, "verification timed out")
                try:
                    line = self._queue.get(timeout=remaining)
                except queue.Empty:
                    self._stop_process()
                    return ProofResult(False, False, "verification timed out")
                if line is None:
                    tail = "; ".join(self._stderr_tail)
                    self._stop_process()
                    return ProofResult(
                        False,
                        False,
                        "verification service exited"
                        + (f": {tail}" if tail else ""),
                    )
                try:
                    response = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if response.get("id") != request_id:
                    # Responses are sequential; an unexpected id means the
                    # service is out of sync.
                    self._stop_process()
                    return ProofResult(False, False, "verifier response id mismatch")
                if not response.get("ok"):
                    return ProofResult(True, False, str(response.get("error", "")))
                return ProofResult(True, bool(response.get("verified")), "")

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_process()

    def __enter__(self) -> "ProofVerifier":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class ChallengeStore:
    """SQLite challenge records and atomic nonce consumption.

    Each operation opens its own connection so the store can be shared by
    threads. Consumption is a single ``INSERT`` into a table whose primary key
    is the nonce; SQLite guarantees that exactly one concurrent insert wins.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_id TEXT PRIMARY KEY,
                    nonce TEXT NOT NULL UNIQUE,
                    principal_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    counter INTEGER NOT NULL,
                    public_signals TEXT NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS consumed (
                    nonce TEXT PRIMARY KEY,
                    challenge_id TEXT NOT NULL,
                    consumed_at REAL NOT NULL,
                    packet_sha256 TEXT NOT NULL
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            str(self.path), timeout=30.0, isolation_level=None
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        return connection

    def add_challenge(self, challenge: Challenge) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO challenges (
                    challenge_id, nonce, principal_id, session_id, resource_id,
                    epoch, counter, public_signals, issued_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    challenge.challenge_id,
                    challenge.nonce,
                    challenge.principal_id,
                    challenge.session_id,
                    challenge.resource_id,
                    challenge.epoch,
                    challenge.counter,
                    json.dumps(list(challenge.public_signals)),
                    challenge.issued_at,
                    challenge.expires_at,
                ),
            )

    def get_challenge(self, challenge_id: str) -> Challenge | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM challenges WHERE challenge_id = ?",
                (challenge_id,),
            ).fetchone()
        if row is None:
            return None
        return Challenge(
            challenge_id=str(row["challenge_id"]),
            principal_id=str(row["principal_id"]),
            epoch=int(row["epoch"]),
            counter=int(row["counter"]),
            public_signals=tuple(json.loads(row["public_signals"])),
            issued_at=float(row["issued_at"]),
            expires_at=float(row["expires_at"]),
        )

    def is_consumed(self, nonce: str) -> bool:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT 1 FROM consumed WHERE nonce = ?", (nonce,)
            ).fetchone()
        return row is not None

    def consume(self, nonce: str, challenge_id: str, packet_sha256: str) -> bool:
        try:
            with closing(self._connect()) as connection:
                connection.execute(
                    """
                    INSERT INTO consumed (nonce, challenge_id, consumed_at, packet_sha256)
                    VALUES (?, ?, ?, ?)
                    """,
                    (nonce, challenge_id, time.time(), packet_sha256),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def consumed_count(self, nonce: str) -> int:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM consumed WHERE nonce = ?", (nonce,)
            ).fetchone()
        return int(row["count"]) if row is not None else 0


class ReplayVerifier:
    """Policy-ordered verifier for replay tests."""

    def __init__(
        self,
        store: ChallengeStore,
        proof_verifier: ProofVerifier,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.store = store
        self.proof_verifier = proof_verifier
        self.clock = clock

    @staticmethod
    def _finish(
        started: int,
        *,
        accepted: bool,
        stage: str,
        detail: str = "",
        proof_verified: bool = False,
        state_error: bool = False,
    ) -> VerificationResult:
        duration_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        return VerificationResult(
            accepted=accepted,
            stage=stage,
            detail=detail,
            duration_ms=duration_ms,
            proof_verified=proof_verified,
            state_error=state_error,
        )

    def verify(
        self, packet: AuthPacket, request: RequestContext
    ) -> VerificationResult:
        started = time.perf_counter_ns()
        try:
            if not isinstance(packet, AuthPacket):
                return self._finish(
                    started, accepted=False, stage=STAGE_INVALID_PACKET,
                    detail="not an AuthPacket",
                )
            if not isinstance(packet.challenge_id, str) or not packet.challenge_id.strip():
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_MISSING_CHALLENGE_ID,
                    detail="packet has no challenge identifier",
                )
            try:
                packet.validate()
            except ValueError as exc:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_INVALID_PACKET,
                    detail=str(exc),
                )

            challenge = self.store.get_challenge(packet.challenge_id)
            if challenge is None:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_UNKNOWN_CHALLENGE,
                    detail="challenge identifier is not registered",
                )

            now = request.now if request.now is not None else self.clock()
            if now > challenge.expires_at:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_EXPIRED,
                    detail="challenge expired before verification",
                )
            if self.store.is_consumed(challenge.nonce):
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_CONSUMED,
                    detail="nonce was already consumed",
                )

            if packet.epoch != challenge.epoch:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_PACKET_EPOCH,
                    detail=f"packet epoch {packet.epoch} != challenge epoch {challenge.epoch}",
                )
            if packet.counter != challenge.counter:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_PACKET_COUNTER,
                    detail=(
                        f"packet counter {packet.counter} != "
                        f"challenge counter {challenge.counter}"
                    ),
                )

            if tuple(packet.public_signals) != tuple(challenge.public_signals):
                mismatch = "public signal"
                for index, (expected, actual) in enumerate(
                    zip(challenge.public_signals, packet.public_signals)
                ):
                    if expected != actual:
                        mismatch = PUBLIC_SIGNAL_NAMES[index]
                        break
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_PUBLIC_SIGNAL,
                    detail=f"{mismatch} differs from the challenge record",
                )

            if request.principal_id != challenge.principal_id:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_PRINCIPAL,
                    detail="request principal does not own this challenge",
                )
            if request.session_id != challenge.session_id:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_REQUEST_SESSION,
                    detail="request session does not match the challenge",
                )
            if request.resource_id != challenge.resource_id:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_REQUEST_RESOURCE,
                    detail="request resource does not match the challenge",
                )
            if request.epoch != challenge.epoch:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_REQUEST_EPOCH,
                    detail="request epoch is not the challenge epoch",
                )

            proof = self.proof_verifier.verify(packet.proof, packet.public_signals)
            if not proof.service_ok:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_PROOF_BACKEND,
                    detail=proof.error,
                    state_error=True,
                )
            if not proof.verified:
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_PROOF_INVALID,
                    detail=proof.error or "Groth16 verification returned false",
                )

            if not self.store.consume(
                challenge.nonce, challenge.challenge_id, packet.sha256()
            ):
                return self._finish(
                    started,
                    accepted=False,
                    stage=STAGE_CONSUMED,
                    detail="atomic nonce consume lost the race",
                )
            return self._finish(
                started,
                accepted=True,
                stage=STAGE_ACCEPTED,
                detail="proof verified and nonce consumed",
                proof_verified=True,
            )
        except Exception as exc:
            return self._finish(
                started,
                accepted=False,
                stage=STAGE_STATE_ERROR,
                detail=f"{type(exc).__name__}: {exc}",
                state_error=True,
            )
