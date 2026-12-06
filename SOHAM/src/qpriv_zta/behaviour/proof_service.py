"""Persistent snarkjs prover/verifier client for E9."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ProveResult:
    ok: bool
    backend_error: bool
    phase: str
    error: str
    public_signals: tuple[str, ...]
    duration_ms: float


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    verified: bool
    backend_error: bool
    error: str
    duration_ms: float


class ProofService:
    """One warm Node process for witness, prove and verify operations."""

    def __init__(
        self,
        script: Path,
        *,
        wasm: Path,
        zkey: Path,
        vk: Path,
        cwd: Path,
        timeout: float = 300.0,
    ) -> None:
        self.script = Path(script)
        self.wasm = Path(wasm)
        self.zkey = Path(zkey)
        self.vk = Path(vk)
        self.cwd = Path(cwd)
        self.timeout = float(timeout)
        self._lock = threading.Lock()
        self._process: subprocess.Popen[str] | None = None
        self._queue: queue.Queue[str | None] | None = None
        self._stderr_tail: deque[str] = deque(maxlen=30)
        self._closed = False
        self._next_id = 0
        self._start()

    def _start(self) -> None:
        if self._closed:
            raise RuntimeError("proof service is closed")
        for path, label in (
            (self.script, "prover script"),
            (self.wasm, "circuit wasm"),
            (self.zkey, "proving key"),
            (self.vk, "verification key"),
        ):
            if not path.is_file():
                raise FileNotFoundError(f"{label} not found: {path}")
        process = subprocess.Popen(
            ["node", str(self.script), str(self.wasm), str(self.zkey), str(self.vk)],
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
        stderr_tail: deque[str] = deque(maxlen=30)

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
            raise RuntimeError("proof service did not become ready") from exc
        if ready_line is None:
            process.kill()
            raise RuntimeError(
                "proof service exited during startup: " + "; ".join(stderr_tail)
            )
        try:
            ready = json.loads(ready_line)
        except json.JSONDecodeError as exc:
            process.kill()
            raise RuntimeError(
                f"invalid proof service ready line: {ready_line!r}"
            ) from exc
        if not ready.get("ok") or not ready.get("ready"):
            process.kill()
            raise RuntimeError(f"proof service startup failed: {ready!r}")
        self._process = process
        self._queue = response_queue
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
            process.wait(timeout=5.0)
        except Exception:
            try:
                process.terminate()
                process.wait(timeout=5.0)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass

    def _request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            return {"ok": False, "phase": "service", "error": "service is closed"}
        if self._process is None or self._process.poll() is not None:
            try:
                self._start()
            except Exception as exc:
                return {
                    "ok": False,
                    "phase": "service",
                    "error": f"restart failed: {exc}",
                }
        self._next_id += 1
        request_id = self._next_id
        request = dict(payload)
        request["id"] = request_id
        assert self._process is not None and self._process.stdin is not None
        try:
            self._process.stdin.write(
                json.dumps(request, separators=(",", ":")) + "\n"
            )
            self._process.stdin.flush()
        except Exception as exc:
            self._stop_process()
            return {
                "ok": False,
                "phase": "service",
                "error": f"request write failed: {exc}",
            }
        assert self._queue is not None
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._stop_process()
                return {
                    "ok": False,
                    "phase": "service",
                    "error": "proof service timed out",
                }
            try:
                line = self._queue.get(timeout=remaining)
            except queue.Empty:
                self._stop_process()
                return {
                    "ok": False,
                    "phase": "service",
                    "error": "proof service timed out",
                }
            if line is None:
                tail = "; ".join(self._stderr_tail)
                self._stop_process()
                return {
                    "ok": False,
                    "phase": "service",
                    "error": "proof service exited"
                    + (f": {tail}" if tail else ""),
                }
            try:
                response = json.loads(line)
            except json.JSONDecodeError:
                continue
            if response.get("id") != request_id:
                self._stop_process()
                return {
                    "ok": False,
                    "phase": "service",
                    "error": "proof service response id mismatch",
                }
            return response

    def prove(
        self,
        *,
        input_path: Path,
        witness_path: Path,
        proof_path: Path,
        public_path: Path,
    ) -> ProveResult:
        started = time.perf_counter_ns()
        with self._lock:
            response = self._request(
                {
                    "mode": "prove",
                    "input": str(input_path),
                    "wtns": str(witness_path),
                    "proof": str(proof_path),
                    "public": str(public_path),
                }
            )
        duration_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        ok = bool(response.get("ok"))
        phase = str(response.get("phase", ""))
        public_signals = tuple(
            str(value) for value in response.get("public_signals", [])
        )
        return ProveResult(
            ok=ok,
            backend_error=not ok and phase == "service",
            phase=phase,
            error=str(response.get("error", "")),
            public_signals=public_signals,
            duration_ms=duration_ms,
        )

    def verify(self, *, proof_path: Path, public_path: Path) -> VerifyResult:
        started = time.perf_counter_ns()
        with self._lock:
            response = self._request(
                {
                    "mode": "verify",
                    "proof": str(proof_path),
                    "public": str(public_path),
                }
            )
        duration_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        ok = bool(response.get("ok"))
        phase = str(response.get("phase", ""))
        return VerifyResult(
            ok=ok,
            verified=bool(ok and response.get("verified")),
            backend_error=not ok and phase == "service",
            error=str(response.get("error", "")),
            duration_ms=duration_ms,
        )

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_process()

    def __enter__(self) -> "ProofService":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
