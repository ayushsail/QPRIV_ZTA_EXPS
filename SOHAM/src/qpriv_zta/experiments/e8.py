"""Experiment E8: replay attack evaluation for QPriv-ZTA.

The repository had no stateful authentication verifier, nonce store or replay
policy layer. E8 therefore builds a minimal test verifier around the frozen E7
Groth16 proof backend, generates one legitimate public packet from the
committed E7 evidence, and runs replay cases against real verifier code.

Only public packet data is written to the results tree. Private E7 witnesses and
device secrets are never loaded or saved by this experiment.
"""

from __future__ import annotations

import json
import platform
import secrets
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

from qpriv_zta.environment import (
    collect_environment,
    sha256_file,
    utc_now_iso,
)
from qpriv_zta.experiments.e8_schema import append_csv
from qpriv_zta.paths import REPO_ROOT, ensure_directory
from qpriv_zta.protocol.packet import (
    PUBLIC_SIGNAL_NAMES,
    AuthPacket,
    Challenge,
    RequestContext,
    packet_contains_private_material,
)
from qpriv_zta.protocol.verifier import (
    STAGE_ACCEPTED,
    STAGE_CONSUMED,
    STAGE_EXPIRED,
    STAGE_MISSING_CHALLENGE_ID,
    STAGE_PACKET_COUNTER,
    STAGE_PACKET_EPOCH,
    STAGE_PRINCIPAL,
    STAGE_PROOF_INVALID,
    STAGE_PUBLIC_SIGNAL,
    STAGE_REQUEST_EPOCH,
    STAGE_REQUEST_RESOURCE,
    STAGE_REQUEST_SESSION,
    ChallengeStore,
    ProofVerifier,
    ReplayVerifier,
    VerificationResult,
)

EXPERIMENT_ID = "E8"
DEFAULT_CONFIG = REPO_ROOT / "configs" / "e8_config.yaml"
DEFAULT_USER_B = "user-b"


@dataclass(frozen=True)
class CaseSpec:
    case_id: str
    description: str
    kind: str
    expected_accepts: int
    expected_stage: str
    packet_mutation: str = ""
    request_mutation: str = ""
    expired: bool = False


CASE_SPECS: tuple[CaseSpec, ...] = (
    CaseSpec(
        "valid_control",
        "Valid fresh challenge and packet",
        "accept",
        1,
        STAGE_ACCEPTED,
    ),
    CaseSpec(
        "duplicate_same_challenge",
        "Same packet submitted twice under the same challenge",
        "duplicate",
        1,
        STAGE_CONSUMED,
    ),
    CaseSpec(
        "cross_epoch",
        "Old packet presented under a different current epoch",
        "reject",
        0,
        STAGE_REQUEST_EPOCH,
        request_mutation="epoch",
    ),
    CaseSpec(
        "cross_session",
        "Old packet presented under a different session",
        "reject",
        0,
        STAGE_REQUEST_SESSION,
        request_mutation="session_id",
    ),
    CaseSpec(
        "cross_resource",
        "Old packet presented for a different resource",
        "reject",
        0,
        STAGE_REQUEST_RESOURCE,
        request_mutation="resource_id",
    ),
    CaseSpec(
        "modified_nonce",
        "Packet nonce modified",
        "reject",
        0,
        STAGE_PUBLIC_SIGNAL,
        packet_mutation="nonce",
    ),
    CaseSpec(
        "modified_session",
        "Packet session ID modified",
        "reject",
        0,
        STAGE_PUBLIC_SIGNAL,
        packet_mutation="session_id",
    ),
    CaseSpec(
        "modified_resource",
        "Packet resource ID modified",
        "reject",
        0,
        STAGE_PUBLIC_SIGNAL,
        packet_mutation="resource_id",
    ),
    CaseSpec(
        "modified_epoch",
        "Packet epoch modified",
        "reject",
        0,
        STAGE_PACKET_EPOCH,
        packet_mutation="epoch",
    ),
    CaseSpec(
        "modified_counter",
        "Packet counter modified",
        "reject",
        0,
        STAGE_PACKET_COUNTER,
        packet_mutation="counter",
    ),
    CaseSpec(
        "modified_transcript",
        "Packet transcript digest modified",
        "reject",
        0,
        STAGE_PUBLIC_SIGNAL,
        packet_mutation="transcript_hi",
    ),
    CaseSpec(
        "expired_challenge",
        "Expired challenge replay",
        "reject",
        0,
        STAGE_EXPIRED,
        expired=True,
    ),
    CaseSpec(
        "concurrent_duplicate",
        "Concurrent duplicate submissions",
        "concurrent",
        1,
        STAGE_CONSUMED,
    ),
    CaseSpec(
        "duplicate_after_restart",
        "Duplicate after verifier restart",
        "restart",
        1,
        STAGE_CONSUMED,
    ),
    CaseSpec(
        "cross_user",
        "User A packet submitted for user B",
        "reject",
        0,
        STAGE_PRINCIPAL,
        request_mutation="principal_id",
    ),
    CaseSpec(
        "corrupted_proof",
        "Corrupted proof bytes",
        "reject",
        0,
        STAGE_PROOF_INVALID,
        packet_mutation="proof",
    ),
    CaseSpec(
        "missing_challenge_id",
        "Missing challenge ID",
        "reject",
        0,
        STAGE_MISSING_CHALLENGE_ID,
        packet_mutation="challenge_id",
    ),
)

CASE_BY_ID = {spec.case_id: spec for spec in CASE_SPECS}


def make_run_id(now: datetime | None = None) -> str:
    moment = now or datetime.now(timezone.utc)
    return f"{EXPERIMENT_ID}-{moment.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def load_config(path: Path = DEFAULT_CONFIG) -> dict[str, Any]:
    path = Path(path)
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError(f"E8 config must be a mapping: {path}")
    experiment = config.get("experiment")
    packet = config.get("packet")
    paths = config.get("paths")
    if not all(isinstance(section, dict) for section in (experiment, packet, paths)):
        raise ValueError("E8 config must contain experiment, packet and paths")
    trials = int(experiment.get("trials_per_case", 0))
    if trials < 1:
        raise ValueError("experiment.trials_per_case must be >= 1")
    threads = int(experiment.get("concurrency_threads", 0))
    if threads < 2:
        raise ValueError("experiment.concurrency_threads must be >= 2")
    for key in (
        "proof",
        "public_signals",
        "vk",
        "verifier_script",
        "challenge_id",
        "principal_id",
    ):
        if not packet.get(key):
            raise ValueError(f"packet.{key} must be set")
    for key in ("results_raw", "results_processed", "figures", "artifacts"):
        if not paths.get(key):
            raise ValueError(f"paths.{key} must be set")
    return config


def _path(value: str | Path, repo_root: Path = REPO_ROOT) -> Path:
    path = Path(value)
    return path if path.is_absolute() else repo_root / path


def _relative(path: Path, repo_root: Path = REPO_ROOT) -> str:
    try:
        return Path(path).resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return Path(path).resolve().as_posix()


def load_packet(config: dict[str, Any], repo_root: Path = REPO_ROOT) -> AuthPacket:
    packet_config = config["packet"]
    proof_path = _path(packet_config["proof"], repo_root)
    public_path = _path(packet_config["public_signals"], repo_root)
    if not proof_path.is_file():
        raise FileNotFoundError(
            "E8 reuses the committed E7 proof evidence; missing "
            f"{proof_path}. Run E7 or restore results/raw/E7_proofs/."
        )
    if not public_path.is_file():
        raise FileNotFoundError(f"missing E7 public signals: {public_path}")
    proof = json.loads(proof_path.read_text(encoding="utf-8"))
    public = json.loads(public_path.read_text(encoding="utf-8"))
    if not isinstance(proof, dict):
        raise ValueError("E7 proof is not a JSON object")
    if not isinstance(public, list) or len(public) != len(PUBLIC_SIGNAL_NAMES):
        raise ValueError(
            f"E7 public signals must contain {len(PUBLIC_SIGNAL_NAMES)} values"
        )
    packet = AuthPacket(
        challenge_id=str(packet_config["challenge_id"]),
        epoch=int(packet_config["epoch"]),
        counter=int(packet_config["counter"]),
        public_signals=tuple(str(value) for value in public),
        proof=proof,
    )
    packet.validate()
    return packet


def build_challenge(
    packet: AuthPacket,
    config: dict[str, Any],
    *,
    expired: bool = False,
    issued_at: float | None = None,
) -> Challenge:
    issued = time.time() if issued_at is None else float(issued_at)
    lifetime = float(config["packet"]["expires_in_seconds"])
    expires = issued - 1.0 if expired else issued + lifetime
    return Challenge.from_packet(
        packet,
        principal_id=str(config["packet"]["principal_id"]),
        issued_at=issued,
        expires_at=expires,
    )


def base_request(packet: AuthPacket, config: dict[str, Any]) -> RequestContext:
    return RequestContext(
        principal_id=str(config["packet"]["principal_id"]),
        session_id=packet.signal("session_id"),
        resource_id=packet.signal("resource_id"),
        epoch=packet.epoch,
    )


def mutate_packet(packet: AuthPacket, field: str) -> AuthPacket:
    if not field:
        return packet
    if field in PUBLIC_SIGNAL_NAMES:
        value = str(int(packet.signal(field)) + 1)
        return packet.with_public_signal(field, value)
    if field == "epoch":
        return replace(packet, epoch=packet.epoch + 1)
    if field == "counter":
        return replace(packet, counter=packet.counter + 1)
    if field == "challenge_id":
        return replace(packet, challenge_id="")
    if field == "proof":
        proof = json.loads(json.dumps(packet.proof))
        proof["pi_a"][0] = str(int(proof["pi_a"][0]) + 1)
        return replace(packet, proof=proof)
    raise ValueError(f"unknown packet mutation: {field}")


def mutate_request(request: RequestContext, field: str) -> RequestContext:
    if not field:
        return request
    if field in ("session_id", "resource_id"):
        current = request.session_id if field == "session_id" else request.resource_id
        return replace(request, **{field: str(int(current) + 1)})
    if field == "epoch":
        return replace(request, epoch=request.epoch + 1)
    if field == "principal_id":
        return replace(request, principal_id=DEFAULT_USER_B)
    raise ValueError(f"unknown request mutation: {field}")


def _median(values: Iterable[float]) -> float | str:
    materialised = [float(value) for value in values]
    if not materialised:
        return ""
    return round(statistics.median(materialised), 4)


def _relations(
    packet: AuthPacket,
    challenge: Challenge,
    request: RequestContext,
    now: float,
) -> dict[str, str]:
    if packet.signal("nonce") != challenge.nonce:
        nonce_relation = "modified"
    else:
        nonce_relation = "same"

    if packet.signal("session_id") != challenge.session_id:
        session_relation = "packet_modified"
    elif request.session_id != challenge.session_id:
        session_relation = "request_mismatch"
    else:
        session_relation = "same"

    if packet.signal("resource_id") != challenge.resource_id:
        resource_relation = "packet_modified"
    elif request.resource_id != challenge.resource_id:
        resource_relation = "request_mismatch"
    else:
        resource_relation = "same"

    if packet.epoch != challenge.epoch:
        epoch_relation = "packet_modified"
    elif request.epoch != challenge.epoch:
        epoch_relation = "request_mismatch"
    else:
        epoch_relation = "same"

    return {
        "nonce_relation": nonce_relation,
        "session_relation": session_relation,
        "resource_relation": resource_relation,
        "epoch_relation": epoch_relation,
        "expiry_status": "expired" if now > challenge.expires_at else "fresh",
    }


def _build_row(
    *,
    run_id: str,
    trial_id: str,
    spec: CaseSpec,
    packet: AuthPacket,
    challenge: Challenge,
    request: RequestContext,
    results: list[VerificationResult],
    consumed_after: int,
    seed: int,
    os_description: str,
    notes: str,
) -> dict[str, Any]:
    accepted = sum(1 for result in results if result.accepted)
    rejected = len(results) - accepted
    if spec.kind == "reject":
        legitimate_attempts = 0
        legitimate_accepted = 0
        replay_attempts = len(results)
        replay_accepted = accepted
    elif spec.kind == "concurrent":
        legitimate_attempts = 1
        legitimate_accepted = 1 if accepted > 0 else 0
        replay_attempts = max(0, len(results) - 1)
        replay_accepted = max(0, accepted - 1)
    else:
        legitimate_attempts = 1
        legitimate_accepted = 1 if results and results[0].accepted else 0
        replay_attempts = max(0, len(results) - 1)
        replay_accepted = sum(1 for result in results[1:] if result.accepted)
    rejected_results = [result for result in results if not result.accepted]
    accepted_results = [result for result in results if result.accepted]
    expected_consumed = 1 if spec.expected_accepts > 0 else 0
    relations = _relations(packet, challenge, request, time.time())
    stages = []
    for result in rejected_results:
        if result.stage not in stages:
            stages.append(result.stage)

    return {
        "run_id": run_id,
        "timestamp": utc_now_iso(),
        "experiment_id": EXPERIMENT_ID,
        "trial_id": trial_id,
        "case_id": spec.case_id,
        "case_description": spec.description,
        "original_challenge_id": challenge.challenge_id,
        "current_challenge_id": packet.challenge_id,
        "nonce_relation": relations["nonce_relation"],
        "session_relation": relations["session_relation"],
        "resource_relation": relations["resource_relation"],
        "epoch_relation": relations["epoch_relation"],
        "expiry_status": relations["expiry_status"],
        "attempts": len(results),
        "accepted": accepted,
        "rejected": rejected,
        "legitimate_attempts": legitimate_attempts,
        "legitimate_accepted": legitimate_accepted,
        "replay_attempts": replay_attempts,
        "replay_accepted": replay_accepted,
        "replay_success_rate": (
            round(replay_accepted / replay_attempts, 6) if replay_attempts else ""
        ),
        "rejection_stage": "|".join(stages),
        "time_to_reject_ms": _median(
            result.duration_ms for result in rejected_results
        ),
        "time_to_reject_max_ms": (
            round(max(result.duration_ms for result in rejected_results), 4)
            if rejected_results
            else ""
        ),
        "time_to_accept_ms": _median(
            result.duration_ms for result in accepted_results
        ),
        "verifier_state_error": any(result.state_error for result in results),
        "consumed_after": consumed_after,
        "state_consistent": consumed_after == expected_consumed
        and not any(result.state_error for result in results),
        "expected_accepts": spec.expected_accepts,
        "proof_verified_count": sum(1 for result in results if result.proof_verified),
        "seed": seed,
        "os": os_description,
        "notes": notes,
    }


def _concurrent_results(
    verifier: ReplayVerifier,
    packet: AuthPacket,
    request: RequestContext,
    threads: int,
) -> list[VerificationResult]:
    barrier = threading.Barrier(threads)

    def submit() -> VerificationResult:
        barrier.wait()
        return verifier.verify(packet, request)

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(submit) for _ in range(threads)]
        return [future.result() for future in futures]


def run_trial(
    *,
    spec: CaseSpec,
    trial_index: int,
    run_id: str,
    packet: AuthPacket,
    config: dict[str, Any],
    proof_verifier: ProofVerifier,
    tmp_root: Path,
    repo_root: Path,
    seed: int,
    os_description: str,
) -> dict[str, Any]:
    trial_id = f"{run_id}-{spec.case_id}-{trial_index:04d}"
    threads = int(config["experiment"]["concurrency_threads"])
    with tempfile.TemporaryDirectory(
        dir=str(tmp_root), prefix=f"e8_{spec.case_id}_"
    ) as temporary:
        store = ChallengeStore(Path(temporary) / "verifier_state.sqlite3")
        challenge = build_challenge(packet, config, expired=spec.expired)
        store.add_challenge(challenge)
        verifier = ReplayVerifier(store, proof_verifier)
        request = base_request(packet, config)
        packet_for_row = packet

        if spec.kind == "accept":
            results = [verifier.verify(packet, request)]
            notes = "positive control: one legitimate packet must be accepted"
        elif spec.kind == "duplicate":
            results = [
                verifier.verify(packet, request),
                verifier.verify(packet, request),
            ]
            notes = (
                "first submission is the legitimate control; the second is the "
                "replay and must be rejected"
            )
        elif spec.kind == "concurrent":
            results = _concurrent_results(verifier, packet, request, threads)
            notes = (
                f"{threads} simultaneous submissions of the same packet; exactly "
                "one accept is required"
            )
        elif spec.kind == "restart":
            results = [verifier.verify(packet, request)]
            restarted_store = ChallengeStore(store.path)
            restarted = ReplayVerifier(restarted_store, proof_verifier)
            results.append(restarted.verify(packet, request))
            notes = (
                "first submission is accepted; a fresh verifier instance reading "
                "the same SQLite state must reject the duplicate"
            )
        else:
            packet_for_row = mutate_packet(packet, spec.packet_mutation)
            request = mutate_request(request, spec.request_mutation)
            results = [verifier.verify(packet_for_row, request)]
            notes = f"expected rejection stage: {spec.expected_stage}"

        consumed_after = store.consumed_count(challenge.nonce)

    return _build_row(
        run_id=run_id,
        trial_id=trial_id,
        spec=spec,
        packet=packet_for_row,
        challenge=challenge,
        request=request,
        results=results,
        consumed_after=consumed_after,
        seed=seed,
        os_description=os_description,
        notes=notes,
    )


def _tool_versions(repo_root: Path) -> dict[str, str]:
    node_version = ""
    try:
        result = subprocess.run(
            ["node", "--version"], capture_output=True, text=True, timeout=10
        )
        node_version = result.stdout.strip().lstrip("v")
    except (OSError, subprocess.SubprocessError):
        pass
    snarkjs_version = ""
    package = repo_root / "circuits" / "node_modules" / "snarkjs" / "package.json"
    if package.is_file():
        snarkjs_version = str(
            json.loads(package.read_text(encoding="utf-8")).get("version", "")
        )
    return {"node": node_version, "snarkjs": snarkjs_version}


def _code_hashes(repo_root: Path) -> dict[str, str]:
    files = (
        "configs/e8_config.yaml",
        "scripts/e8_verifier.js",
        "scripts/run_e8.py",
        "scripts/summarize_e8.py",
        "src/qpriv_zta/protocol/__init__.py",
        "src/qpriv_zta/protocol/packet.py",
        "src/qpriv_zta/protocol/verifier.py",
        "src/qpriv_zta/experiments/e8.py",
        "src/qpriv_zta/experiments/e8_analysis.py",
        "src/qpriv_zta/experiments/e8_schema.py",
        "tests/E8_replay_tests.py",
    )
    return {
        relative: sha256_file(repo_root / relative)
        for relative in files
        if (repo_root / relative).is_file()
    }


def write_manifest(manifest: dict[str, Any], repo_root: Path) -> tuple[Path, Path]:
    manifest_dir = ensure_directory(repo_root / "results" / "raw" / "manifests")
    run_path = manifest_dir / f"E8_run_{manifest['run_id']}.json"
    run_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    latest_path = repo_root / "results" / "raw" / "E8_run_manifest.json"
    latest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return run_path, latest_path


def _security_checks(
    rows: list[dict[str, Any]], *, trials: int, packet: AuthPacket
) -> dict[str, bool]:
    valid_rows = [row for row in rows if row["case_id"] == "valid_control"]
    concurrent_rows = [
        row for row in rows if row["case_id"] == "concurrent_duplicate"
    ]
    restart_rows = [
        row for row in rows if row["case_id"] == "duplicate_after_restart"
    ]
    return {
        "positive_control_passed": bool(valid_rows)
        and all(
            row["legitimate_accepted"] == 1
            and row["proof_verified_count"] == 1
            for row in valid_rows
        ),
        "zero_accepted_replays": all(
            row["replay_accepted"] == 0 for row in rows
        ),
        "concurrent_single_accept": bool(concurrent_rows)
        and all(
            row["accepted"] == 1 and row["replay_accepted"] == 0
            for row in concurrent_rows
        ),
        "duplicate_rejection_survives_restart": bool(restart_rows)
        and all(
            row["legitimate_accepted"] == 1
            and row["replay_accepted"] == 0
            for row in restart_rows
        ),
        "atomic_nonce_consumption": all(
            row["state_consistent"] for row in rows
        ),
        "no_verifier_state_errors": all(
            not row["verifier_state_error"] for row in rows
        ),
        "no_private_material_in_packet": not packet_contains_private_material(packet),
        "all_trials_completed": len(rows) == len(CASE_SPECS) * trials,
    }


def run_e8(
    config_path: Path = DEFAULT_CONFIG,
    *,
    trials: int | None = None,
    repo_root: Path = REPO_ROOT,
    append: bool = False,
) -> dict[str, Any]:
    config_path = Path(config_path)
    config = load_config(config_path)
    trial_count = int(
        trials if trials is not None else config["experiment"]["trials_per_case"]
    )
    if trial_count < 1:
        raise ValueError("trials must be >= 1")
    seed = int(config["experiment"].get("random_seed", 20261205))
    run_started = utc_now_iso()
    start_clock = time.perf_counter()
    run_id = make_run_id()
    environment = collect_environment()
    os_description = str(environment.get("os", platform.platform()))

    raw_path = ensure_directory(
        repo_root / config["paths"]["results_raw"]
    ) / "E8_replay.csv"
    if not append and raw_path.exists():
        raw_path.unlink()

    packet = load_packet(config, repo_root)
    challenge_template = build_challenge(packet, config)
    packet_path = repo_root / config["paths"]["results_raw"] / "E8_packet.json"
    challenge_path = repo_root / config["paths"]["results_raw"] / "E8_challenge.json"
    ensure_directory(packet_path.parent)
    packet_path.write_text(packet.to_json(), encoding="utf-8")
    challenge_path.write_text(
        json.dumps(challenge_template.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    tmp_root = ensure_directory(repo_root / config["paths"]["artifacts"])
    proof_verifier = ProofVerifier(
        _path(config["packet"]["verifier_script"], repo_root),
        _path(config["packet"]["vk"], repo_root),
        cwd=repo_root,
        timeout=float(config["packet"].get("proof_backend_timeout_seconds", 120)),
    )
    rows: list[dict[str, Any]] = []
    status = "COMPLETED"
    failure = ""
    try:
        control = proof_verifier.verify(packet.proof, packet.public_signals)
        if not control.service_ok or not control.verified:
            raise RuntimeError(
                "legitimate E7 packet did not verify: "
                f"service_ok={control.service_ok}, error={control.error!r}"
            )
        for spec in CASE_SPECS:
            case_rows: list[dict[str, Any]] = []
            for index in range(trial_count):
                case_rows.append(
                    run_trial(
                        spec=spec,
                        trial_index=index,
                        run_id=run_id,
                        packet=packet,
                        config=config,
                        proof_verifier=proof_verifier,
                        tmp_root=tmp_root,
                        repo_root=repo_root,
                        seed=seed,
                        os_description=os_description,
                    )
                )
            append_csv(raw_path, case_rows)
            rows.extend(case_rows)
    except Exception as exc:
        status = "FAILED"
        failure = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        proof_verifier.close()

    security_checks = _security_checks(rows, trials=trial_count, packet=packet)
    if not security_checks["zero_accepted_replays"] or not security_checks[
        "concurrent_single_accept"
    ] or not security_checks["duplicate_rejection_survives_restart"]:
        status = "SECURITY_DEFECT"
    elif not all(security_checks.values()):
        status = "FAILED"

    finished_at = utc_now_iso()
    duration_seconds = time.perf_counter() - start_clock
    counts = {
        "cases": len(CASE_SPECS),
        "trials_per_case": trial_count,
        "total_trials": len(rows),
        "attempts": sum(int(row["attempts"]) for row in rows),
        "accepted": sum(int(row["accepted"]) for row in rows),
        "rejected": sum(int(row["rejected"]) for row in rows),
        "legitimate_accepted": sum(
            int(row["legitimate_accepted"]) for row in rows
        ),
        "replay_attempts": sum(int(row["replay_attempts"]) for row in rows),
        "replay_accepted": sum(int(row["replay_accepted"]) for row in rows),
        "verifier_state_errors": sum(
            1 for row in rows if row["verifier_state_error"]
        ),
    }
    proof_config = config["packet"]
    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "experiment_id": EXPERIMENT_ID,
        "run_id": run_id,
        "status": status,
        "started_at_utc": run_started,
        "finished_at_utc": finished_at,
        "duration_seconds": round(duration_seconds, 3),
        "environment": environment,
        "tool_versions": _tool_versions(repo_root),
        "config_path": _relative(config_path, repo_root),
        "config_sha256": sha256_file(config_path),
        "config_snapshot": config,
        "packet": {
            "path": _relative(packet_path, repo_root),
            "sha256": packet.sha256(),
            "challenge_id": packet.challenge_id,
            "epoch": packet.epoch,
            "counter": packet.counter,
            "public_signal_names": list(PUBLIC_SIGNAL_NAMES),
            "public_signals": list(packet.public_signals),
            "proof_path": _relative(
                _path(proof_config["proof"], repo_root), repo_root
            ),
            "proof_sha256": sha256_file(
                _path(proof_config["proof"], repo_root)
            ),
            "public_signals_path": _relative(
                _path(proof_config["public_signals"], repo_root), repo_root
            ),
            "public_signals_sha256": sha256_file(
                _path(proof_config["public_signals"], repo_root)
            ),
            "vk_path": _relative(_path(proof_config["vk"], repo_root), repo_root),
            "vk_sha256": sha256_file(_path(proof_config["vk"], repo_root)),
            "contains_private_material": packet_contains_private_material(packet),
        },
        "challenge_template": challenge_template.to_dict(),
        "proof_backend_control": {
            "service_ok": bool(control.service_ok),
            "verified": bool(control.verified),
            "error": control.error,
        },
        "trials_per_case": trial_count,
        "concurrency_threads": int(
            config["experiment"]["concurrency_threads"]
        ),
        "counts": counts,
        "security_checks": security_checks,
        "failure": failure,
        "outputs": {
            "raw": _relative(raw_path, repo_root),
            "summary": _relative(
                repo_root
                / config["paths"]["results_processed"]
                / "E8_summary.csv",
                repo_root,
            ),
            "report": _relative(repo_root / "E8_REPORT.md", repo_root),
            "figure": _relative(
                repo_root / config["paths"]["figures"] / "E8_reject_latency.png",
                repo_root,
            ),
            "packet": _relative(packet_path, repo_root),
            "challenge": _relative(challenge_path, repo_root),
        },
        "code_sha256": _code_hashes(repo_root),
        "notes": (
            "Synthetic replay evaluation of a test verifier layered on the E7 "
            "Groth16 proof backend. Only public packet data is stored. Epoch and "
            "counter are verifier-envelope fields, not inputs to the frozen E7 "
            "circuit. The terminal/verifier was implemented for E8 because the "
            "repository had no stateful authentication verifier."
        ),
    }
    manifest_path, latest_manifest = write_manifest(manifest, repo_root)

    from qpriv_zta.experiments.e8_analysis import generate_report

    summary_path = (
        repo_root / config["paths"]["results_processed"] / "E8_summary.csv"
    )
    report_path = repo_root / "E8_REPORT.md"
    figure_path = repo_root / config["paths"]["figures"] / "E8_reject_latency.png"
    generate_report(
        raw_path=raw_path,
        summary_path=summary_path,
        report_path=report_path,
        figure_path=figure_path,
        manifest_path=latest_manifest,
        run_id=run_id,
    )
    return {
        "run_id": run_id,
        "status": status,
        "raw_path": raw_path,
        "summary_path": summary_path,
        "report_path": report_path,
        "figure_path": figure_path,
        "manifest_path": manifest_path,
        "latest_manifest": latest_manifest,
        "counts": counts,
        "security_checks": security_checks,
    }
