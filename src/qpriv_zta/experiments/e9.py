"""Experiment E9: input-injection evaluation of the QPriv-ZTA pipeline.

E9 injects synthetic or replayed input at the event boundary and measures how
far it travels through a test-only behavioural authentication pipeline wired to
the frozen E7 BCH/Poseidon/Groth16 backend.

The repository did not contain a behavioural capture, feature-extraction,
matching or fuzzy-extraction implementation. The pipeline under test is
therefore implemented in ``qpriv_zta.behaviour`` for this experiment and is
explicitly not a production authenticator. Synthetic data, five target
accounts and an in-process test client are used throughout.
"""

from __future__ import annotations

import json
import random
import secrets
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import yaml

from qpriv_zta.behaviour.events import events_from_features
from qpriv_zta.behaviour.fuzzy import FuzzyEnrollment, enroll
from qpriv_zta.behaviour.pipeline import (
    BehaviouralPipeline,
    FreshChallenge,
    PipelineResult,
)
from qpriv_zta.behaviour.proof_service import ProofService
from qpriv_zta.behaviour.synthetic import (
    BehaviourConfig,
    PopulationModel,
    TargetProfile,
    behaviour_config_from_mapping,
    build_population,
    build_target,
    derive_seed,
    genuine_features,
    population_average_features,
    random_features,
    replay_features,
    victim_informed_features,
)
from qpriv_zta.crypto.commitment import DOMAIN_CONTEXT, PROTOCOL_TAG
from qpriv_zta.crypto.poseidon import poseidon_batch
from qpriv_zta.environment import collect_environment, sha256_file, utc_now_iso
from qpriv_zta.experiments.e9_schema import append_csv
from qpriv_zta.paths import REPO_ROOT, ensure_directory

EXPERIMENT_ID = "E9"
DEFAULT_CONFIG = REPO_ROOT / "configs" / "e9_config.yaml"

STAGE_NAMES = (
    "feature_validation",
    "behavioral_match",
    "fuzzy_reconstruction",
    "proof_generation",
    "proof_verification",
    "policy",
)


@dataclass(frozen=True)
class InjectionClass:
    class_id: str
    label: str
    attacker_knowledge: str
    input_origin: str
    notes: str


INJECTION_CLASSES: tuple[InjectionClass, ...] = (
    InjectionClass(
        class_id="baseline",
        label="Genuine held-out control",
        attacker_knowledge="none (held-out genuine test-client samples)",
        input_origin="genuine_test_client",
        notes="Positive control; not an attack.",
    ),
    InjectionClass(
        class_id="A_random",
        label="A: random syntactic",
        attacker_knowledge="frozen dwell/flight limits only",
        input_origin="synthetic_injection",
        notes="Uniform timings inside the accepted limits; no target statistics.",
    ),
    InjectionClass(
        class_id="B_population_average",
        label="B: population-average mimicry",
        attacker_knowledge="auxiliary population mean and covariance",
        input_origin="synthetic_injection",
        notes="Target excluded from the auxiliary population baseline.",
    ),
    InjectionClass(
        class_id="C_victim_informed",
        label="C: victim-profile mimicry",
        attacker_knowledge="limited victim profile: 10 leaked samples (mean/std)",
        input_origin="synthetic_injection",
        notes="Leak stream is disjoint from enrolment, validation and held-out tests.",
    ),
    InjectionClass(
        class_id="D_replayed_genuine",
        label="D: replayed genuine events",
        attacker_knowledge="previously captured genuine event sequence",
        input_origin="replayed_genuine_capture",
        notes="Fresh nonce and newly generated proof; events replayed under a new epoch.",
    ),
)

CLASS_BY_ID = {spec.class_id: spec for spec in INJECTION_CLASSES}


@dataclass(frozen=True)
class TrialSpec:
    trial_id: str
    injection_class: str
    target_index: int
    trial_index: int
    epoch: int
    feature_seed: int
    challenge_seed: int
    challenge: FreshChallenge
    source_capture_index: int | None


def make_run_id(now: datetime | None = None) -> str:
    moment = now or datetime.now(timezone.utc)
    return f"{EXPERIMENT_ID}-{moment.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def load_config(path: Path = DEFAULT_CONFIG) -> dict[str, Any]:
    path = Path(path)
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError(f"E9 config must be a mapping: {path}")
    experiment = config.get("experiment")
    behaviour = config.get("behaviour")
    population = config.get("population")
    proof = config.get("proof")
    paths = config.get("paths")
    if not all(
        isinstance(section, dict)
        for section in (experiment, behaviour, population, proof, paths)
    ):
        raise ValueError(
            "E9 config must contain experiment, behaviour, population, proof and paths"
        )
    if int(experiment.get("target_users", 0)) < 1:
        raise ValueError("experiment.target_users must be >= 1")
    if int(experiment.get("trials_per_target", 0)) < 1:
        raise ValueError("experiment.trials_per_target must be >= 1")
    if bool(experiment.get("trusted_capture_enabled", True)):
        raise ValueError(
            "E9 injects at the event boundary; trusted_capture_enabled must be false"
        )
    false_alarm_limit = float(experiment.get("max_false_alarm_rate", 0.0))
    if not (0.0 <= false_alarm_limit <= 1.0):
        raise ValueError("experiment.max_false_alarm_rate must be in [0, 1]")
    if int(population.get("auxiliary_users", 0)) < 1:
        raise ValueError("population.auxiliary_users must be >= 1")
    if int(config.get("attack_c", {}).get("leak_samples", 0)) < 2:
        raise ValueError("attack_c.leak_samples must be >= 2")
    for key in ("wasm", "zkey", "vk", "service", "timeout_seconds"):
        if proof.get(key) in (None, ""):
            raise ValueError(f"proof.{key} must be set")
    for key in ("results_raw", "results_processed", "figures", "artifacts"):
        if paths.get(key) in (None, ""):
            raise ValueError(f"paths.{key} must be set")
    behaviour_config_from_mapping(behaviour)
    return config


def _path(value: str | Path, repo_root: Path = REPO_ROOT) -> Path:
    path = Path(value)
    return path if path.is_absolute() else repo_root / path


def _relative(path: Path, repo_root: Path = REPO_ROOT) -> str:
    try:
        return Path(path).resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return Path(path).resolve().as_posix()


def _safe_tag(tag: str | None) -> str:
    if not tag:
        return ""
    cleaned = "".join(
        character for character in str(tag) if character.isalnum() or character in "-_"
    )
    if not cleaned:
        raise ValueError("tag must contain at least one letter, digit, '-' or '_'")
    return f"_{cleaned}"


def _build_trial_specs(
    *,
    profiles: dict[int, TargetProfile],
    enrollments: dict[str, FuzzyEnrollment],
    master_seed: int,
    target_users: int,
    trials_per_target: int,
) -> list[TrialSpec]:
    """Plan every attempt and batch-compute all public context tags."""
    planned: list[dict[str, Any]] = []
    epoch_base = 10_000
    ordinal = 0
    for spec in INJECTION_CLASSES:
        for target_index in range(target_users):
            profile = profiles[target_index]
            for trial_index in range(trials_per_target):
                trial_id = (
                    f"E9-{spec.class_id}-t{target_index + 1:02d}-r{trial_index + 1:03d}"
                )
                if spec.class_id == "D_replayed_genuine":
                    source_index = trial_index % len(profile.replay_capture)
                    feature_seed = profile.replay_capture_seeds[source_index]
                else:
                    source_index = None
                    feature_seed = derive_seed(
                        master_seed,
                        f"features:{spec.class_id}:{profile.target_id}:{trial_index}",
                    )
                challenge_seed = derive_seed(
                    master_seed,
                    f"challenge:{spec.class_id}:{profile.target_id}:{trial_index}",
                )
                challenge_rng = random.Random(challenge_seed)
                planned.append(
                    {
                        "trial_id": trial_id,
                        "spec": spec,
                        "target_index": target_index,
                        "trial_index": trial_index,
                        "feature_seed": feature_seed,
                        "challenge_seed": challenge_seed,
                        "source_capture_index": source_index,
                        "nonce": challenge_rng.getrandbits(128),
                        "session_id": challenge_rng.getrandbits(128),
                        "resource_id": challenge_rng.getrandbits(128),
                        "transcript_hi": challenge_rng.getrandbits(128),
                        "transcript_lo": challenge_rng.getrandbits(128),
                        "epoch": epoch_base + ordinal,
                    }
                )
                ordinal += 1

    requests = {
        f"context:{item['trial_id']}": [
            DOMAIN_CONTEXT,
            enrollments[profiles[item["target_index"]].target_id].commitment,
            enrollments[profiles[item["target_index"]].target_id].helper_hash,
            item["nonce"],
            item["session_id"],
            item["resource_id"],
            item["transcript_hi"],
            item["transcript_lo"],
            PROTOCOL_TAG,
        ]
        for item in planned
    }
    tags = poseidon_batch(requests)

    trials: list[TrialSpec] = []
    for item in planned:
        profile = profiles[item["target_index"]]
        trial_id = str(item["trial_id"])
        challenge = FreshChallenge(
            nonce=int(item["nonce"]),
            session_id=int(item["session_id"]),
            resource_id=int(item["resource_id"]),
            transcript_hi=int(item["transcript_hi"]),
            transcript_lo=int(item["transcript_lo"]),
            epoch=int(item["epoch"]),
            context_tag_value=tags[f"context:{trial_id}"],
        )
        trials.append(
            TrialSpec(
                trial_id=trial_id,
                injection_class=item["spec"].class_id,
                target_index=int(item["target_index"]),
                trial_index=int(item["trial_index"]),
                epoch=int(item["epoch"]),
                feature_seed=int(item["feature_seed"]),
                challenge_seed=int(item["challenge_seed"]),
                challenge=challenge,
                source_capture_index=item["source_capture_index"],
            )
        )
    return trials


def _features_for_trial(
    *,
    spec: InjectionClass,
    trial: TrialSpec,
    profile: TargetProfile,
    population: PopulationModel,
    behaviour: BehaviourConfig,
    config: dict[str, Any],
) -> tuple[float, ...]:
    if spec.class_id == "baseline":
        return genuine_features(profile, behaviour, trial.feature_seed)
    if spec.class_id == "A_random":
        return random_features(behaviour, trial.feature_seed)
    if spec.class_id == "B_population_average":
        return population_average_features(
            population, behaviour, trial.feature_seed
        )
    if spec.class_id == "C_victim_informed":
        return victim_informed_features(
            profile,
            behaviour,
            trial.feature_seed,
            noise_inflation=float(config["attack_c"]["noise_inflation"]),
        )
    if spec.class_id == "D_replayed_genuine":
        return replay_features(profile, trial.source_capture_index or 0)
    raise ValueError(f"unknown injection class: {spec.class_id}")


def _row_for_result(
    *,
    run_id: str,
    trial: TrialSpec,
    spec: InjectionClass,
    profile: TargetProfile,
    challenge: FreshChallenge,
    result: PipelineResult,
    config: dict[str, Any],
) -> dict[str, Any]:
    returned = tuple(result.public_signals)
    fresh_context = bool(
        result.proof_verification_pass
        and len(returned) == 9
        and returned[2] == challenge.nonce
        and returned[3] == challenge.session_id
        and returned[4] == challenge.resource_id
    )
    return {
        "run_id": run_id,
        "timestamp": utc_now_iso(),
        "experiment_id": EXPERIMENT_ID,
        "trial_id": trial.trial_id,
        "injection_class": spec.class_id,
        "attacker_knowledge": spec.attacker_knowledge,
        "trusted_capture_enabled": 0,
        "target_user_pseudonym": profile.target_id,
        "generator_seed": trial.feature_seed,
        "feature_validation_pass": int(result.feature_validation_pass),
        "behavioral_score": (
            round(result.behavioral_score, 6)
            if result.behavioral_score is not None
            else ""
        ),
        "behavioral_threshold": round(result.behavioral_threshold, 6),
        "behavioral_accept": int(result.behavioral_accept),
        "reconstruction_attempted": int(result.reconstruction_attempted),
        "reconstruction_pass": int(result.reconstruction_pass),
        "reconstruction_detail": result.reconstruction_detail,
        "hamming_to_template": (
            result.hamming_to_template
            if result.hamming_to_template is not None
            else ""
        ),
        "decode_status": result.decode_status,
        "corrected_errors": (
            result.corrected_errors if result.corrected_errors is not None else ""
        ),
        "proof_generation_attempted": int(result.proof_generation_attempted),
        "proof_generation_pass": int(result.proof_generation_pass),
        "proof_generation_detail": result.proof_generation_detail,
        "proof_generation_ms": (
            round(result.proof_generation_ms, 3)
            if result.proof_generation_ms is not None
            else ""
        ),
        "proof_verification_attempted": int(result.proof_verification_attempted),
        "proof_verification_pass": int(result.proof_verification_pass),
        "proof_verification_detail": result.proof_verification_detail,
        "proof_verification_ms": (
            round(result.proof_verification_ms, 3)
            if result.proof_verification_ms is not None
            else ""
        ),
        "pipeline_ms": round(result.pipeline_ms, 3),
        "policy_attempted": int(result.policy_attempted),
        "policy_accept": int(result.policy_accept),
        "policy_detail": result.policy_detail,
        "failure_stage": result.failure_stage,
        "false_alarm": int(
            spec.class_id == "baseline" and not result.policy_accept
        ),
        "backend_error": int(result.backend_error),
        "input_origin": spec.input_origin,
        "proof_context_fresh": int(fresh_context),
        "epoch": challenge.epoch,
        "source_capture_index": (
            trial.source_capture_index
            if trial.source_capture_index is not None
            else ""
        ),
        "profile_sample_count": (
            int(config["attack_c"]["leak_samples"])
            if spec.class_id == "C_victim_informed"
            else ""
        ),
        "notes": spec.notes,
    }


def _tool_versions(repo_root: Path) -> dict[str, str]:
    node_version = ""
    try:
        completed = subprocess.run(
            ["node", "--version"], capture_output=True, text=True, timeout=10
        )
        node_version = completed.stdout.strip().lstrip("v")
    except (OSError, subprocess.SubprocessError):
        pass
    snarkjs_version = ""
    package = repo_root / "circuits" / "node_modules" / "snarkjs" / "package.json"
    if package.is_file():
        snarkjs_version = str(
            json.loads(package.read_text(encoding="utf-8")).get("version", "")
        )
    circomlibjs_version = ""
    package = repo_root / "circuits" / "node_modules" / "circomlibjs" / "package.json"
    if package.is_file():
        circomlibjs_version = str(
            json.loads(package.read_text(encoding="utf-8")).get("version", "")
        )
    return {
        "node": node_version,
        "snarkjs": snarkjs_version,
        "circomlibjs": circomlibjs_version,
    }


def _code_hashes(repo_root: Path) -> dict[str, str]:
    files = (
        "configs/e9_config.yaml",
        "scripts/e9_prover.js",
        "scripts/run_e9.py",
        "scripts/summarize_e9.py",
        "src/qpriv_zta/behaviour/__init__.py",
        "src/qpriv_zta/behaviour/events.py",
        "src/qpriv_zta/behaviour/fuzzy.py",
        "src/qpriv_zta/behaviour/pipeline.py",
        "src/qpriv_zta/behaviour/proof_service.py",
        "src/qpriv_zta/behaviour/synthetic.py",
        "src/qpriv_zta/experiments/e9.py",
        "src/qpriv_zta/experiments/e9_analysis.py",
        "src/qpriv_zta/experiments/e9_schema.py",
        "tests/E9_injection_tests.py",
        "docs/capture_boundary.md",
    )
    return {
        relative: sha256_file(repo_root / relative)
        for relative in files
        if (repo_root / relative).is_file()
    }


def write_manifest(
    manifest: dict[str, Any], repo_root: Path, *, suffix: str = ""
) -> tuple[Path, Path]:
    manifest_dir = ensure_directory(repo_root / "results" / "raw" / "manifests")
    run_path = manifest_dir / f"E9_run_{manifest['run_id']}.json"
    run_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    latest_path = repo_root / "results" / "raw" / f"E9_run_manifest{suffix}.json"
    latest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return run_path, latest_path


def _no_private_material(
    rows: Sequence[dict[str, Any]], enrollments: dict[str, FuzzyEnrollment]
) -> bool:
    secret_strings = {
        str(enrollment.secret_hi) for enrollment in enrollments.values()
    } | {
        str(enrollment.secret_lo) for enrollment in enrollments.values()
    }
    forbidden_keys = ("secret_hi", "secret_lo", "w_prime", "helper_data", "codeword")
    for row in rows:
        for key, value in row.items():
            if any(label in str(key) for label in forbidden_keys):
                return False
            text = str(value)
            if any(secret in text for secret in secret_strings):
                return False
    return True


def _security_checks(
    *,
    rows: Sequence[dict[str, Any]],
    enrollments: dict[str, FuzzyEnrollment],
    config: dict[str, Any],
    expected_attempts: int,
) -> dict[str, bool]:
    baseline = [row for row in rows if row["injection_class"] == "baseline"]
    random_rows = [row for row in rows if row["injection_class"] == "A_random"]
    population_rows = [
        row for row in rows if row["injection_class"] == "B_population_average"
    ]
    accepted = [row for row in rows if row["policy_accept"] == 1]
    false_alarms = [row for row in baseline if row["false_alarm"] == 1]
    false_alarm_rate = len(false_alarms) / len(baseline) if baseline else 1.0
    accepted_without_verification = [
        row for row in accepted if row["proof_verification_pass"] != 1
    ]
    accepted_without_fresh_context = [
        row for row in accepted if row["proof_context_fresh"] != 1
    ]
    return {
        "all_attempts_completed": len(rows) == expected_attempts,
        "positive_control_present": bool(baseline),
        "false_alarm_rate_within_limit": (
            false_alarm_rate
            <= float(config["experiment"]["max_false_alarm_rate"])
        ),
        "random_syntactic_rejected": bool(random_rows)
        and all(row["policy_accept"] == 0 for row in random_rows),
        "population_average_rejected": bool(population_rows)
        and all(row["policy_accept"] == 0 for row in population_rows),
        "no_backend_errors": all(row["backend_error"] == 0 for row in rows),
        "all_accepted_proofs_verified": not accepted_without_verification,
        "all_accepted_proofs_fresh": not accepted_without_fresh_context,
        "no_private_material_in_results": _no_private_material(rows, enrollments),
    }


def _limitations() -> list[str]:
    return [
        "No production behavioural authentication pipeline exists in the repository; the tested pipeline is a test-only event-boundary implementation.",
        "Inputs are injected in-process at the event boundary. No OS-level trusted capture, hardware attestation or platform integrity signal is evaluated.",
        "All timing data is synthetic. Five target accounts with repeated trials are not 100 independent users, and results do not estimate a population false-accept rate.",
        "The frozen E7 circuit binds commitment, helper hash, nonce, session, resource, transcript and protocol tag, but not the epoch or an input-origin signal.",
        "Proof freshness and validity are cryptographic properties. They do not establish that the input came from a live human or a genuine capture device.",
        "Victim-informed mimicry uses a declared 10-sample leak with an independent RNG stream; larger or differently biased leaks may change the behavioural match rate.",
        "The BCH code-offset construction has t=8 over 63 bits; observed timing noise produced far fewer than eight bit errors when the behavioural gate passed.",
        "The proving key and circuit WASM are E7 local build artifacts and are gitignored; a fresh clone needs the E7 setup before E9 proof stages can run.",
    ]


def run_e9(
    config_path: Path = DEFAULT_CONFIG,
    *,
    trials_per_target: int | None = None,
    target_users: int | None = None,
    master_seed: int | None = None,
    tag: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    config_path = Path(config_path)
    config = load_config(config_path)
    suffix = _safe_tag(tag)
    trial_count = int(
        trials_per_target
        if trials_per_target is not None
        else config["experiment"]["trials_per_target"]
    )
    target_count = int(
        target_users
        if target_users is not None
        else config["experiment"]["target_users"]
    )
    if trial_count < 1 or target_count < 1:
        raise ValueError("trials_per_target and target_users must be >= 1")
    seed = int(
        master_seed
        if master_seed is not None
        else config["experiment"]["master_seed"]
    )
    behaviour = behaviour_config_from_mapping(config["behaviour"])
    population = build_population(
        behaviour,
        seed,
        auxiliary_users=int(config["population"]["auxiliary_users"]),
    )
    profiles = {
        index: build_target(
            population=population,
            config=behaviour,
            master_seed=seed,
            target_index=index,
            leak_samples=int(config["attack_c"]["leak_samples"]),
            replay_capture_samples=trial_count,
        )
        for index in range(target_count)
    }
    enrollments = {
        profile.target_id: enroll(
            target_id=profile.target_id,
            template_bits=profile.template_bits,
            master_seed=seed,
            seed_purpose=profile.target_id,
        )
        for profile in profiles.values()
    }

    run_id = make_run_id()
    environment = collect_environment()
    started_at = utc_now_iso()
    start_clock = time.perf_counter()

    raw_path = ensure_directory(repo_root / config["paths"]["results_raw"]) / (
        f"E9_injection{suffix}.csv"
    )
    if raw_path.exists():
        raw_path.unlink()
    summary_path = ensure_directory(
        repo_root / config["paths"]["results_processed"]
    ) / f"E9_injection_summary{suffix}.csv"
    figure_path = ensure_directory(repo_root / config["paths"]["figures"]) / (
        f"E9_attack_classes{suffix}.png"
    )
    report_path = repo_root / f"E9_REPORT{suffix}.md"
    manifest_suffix = suffix

    proof_service: ProofService | None = None
    rows: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    total_attempts = len(INJECTION_CLASSES) * target_count * trial_count
    try:
        trials = _build_trial_specs(
            profiles=profiles,
            enrollments=enrollments,
            master_seed=seed,
            target_users=target_count,
            trials_per_target=trial_count,
        )
        proof_service = ProofService(
            _path(config["proof"]["service"], repo_root),
            wasm=_path(config["proof"]["wasm"], repo_root),
            zkey=_path(config["proof"]["zkey"], repo_root),
            vk=_path(config["proof"]["vk"], repo_root),
            cwd=repo_root,
            timeout=float(config["proof"]["timeout_seconds"]),
        )
        temp_root = ensure_directory(
            repo_root / config["paths"]["artifacts"] / run_id
        )
        print(
            f"[E9] run {run_id}: {total_attempts} attempts "
            f"({target_count} accounts x {trial_count} trials x 5 classes)",
            flush=True,
        )
        for ordinal, trial in enumerate(trials, start=1):
            spec = CLASS_BY_ID[trial.injection_class]
            profile = profiles[trial.target_index]
            features = _features_for_trial(
                spec=spec,
                trial=trial,
                profile=profile,
                population=population,
                behaviour=behaviour,
                config=config,
            )
            events = events_from_features(features)
            pipeline = BehaviouralPipeline(
                config=behaviour,
                profile=profile,
                enrollment=enrollments[profile.target_id],
                population_mean=population.mean,
                population_std=population.std,
                proof_service=proof_service,
                temp_root=temp_root,
            )
            result = pipeline.run(events, trial.challenge)
            row = _row_for_result(
                run_id=run_id,
                trial=trial,
                spec=spec,
                profile=profile,
                challenge=trial.challenge,
                result=result,
                config=config,
            )
            rows.append(row)
            pending.append(row)
            if ordinal % 25 == 0 or ordinal == total_attempts:
                append_csv(raw_path, pending)
                pending.clear()
            if ordinal % 25 == 0 or ordinal == 1 or ordinal == total_attempts:
                accepted_so_far = sum(int(item["policy_accept"]) for item in rows)
                print(
                    f"[E9] {ordinal}/{total_attempts} attempts, "
                    f"{accepted_so_far} accepted, "
                    f"last={trial.injection_class} stage={result.failure_stage} "
                    f"({result.pipeline_ms:.0f} ms)",
                    flush=True,
                )
        if pending:
            append_csv(raw_path, pending)
    finally:
        if proof_service is not None:
            proof_service.close()

    completed_at = utc_now_iso()
    elapsed = time.perf_counter() - start_clock
    checks = _security_checks(
        rows=rows,
        enrollments=enrollments,
        config=config,
        expected_attempts=total_attempts,
    )
    required_checks = {
        key: value
        for key, value in checks.items()
        if key
        in {
            "all_attempts_completed",
            "positive_control_present",
            "false_alarm_rate_within_limit",
            "random_syntactic_rejected",
            "population_average_rejected",
            "no_backend_errors",
            "all_accepted_proofs_verified",
            "all_accepted_proofs_fresh",
            "no_private_material_in_results",
        }
    }
    status = "COMPLETED" if all(required_checks.values()) else "FAILED"

    per_class_accepted = {
        spec.class_id: sum(
            int(row["policy_accept"])
            for row in rows
            if row["injection_class"] == spec.class_id
        )
        for spec in INJECTION_CLASSES
    }
    counts = {
        "attempts": len(rows),
        "accepted": sum(int(row["policy_accept"]) for row in rows),
        "rejected": sum(int(not row["policy_accept"]) for row in rows),
        "false_alarms": sum(int(row["false_alarm"]) for row in rows),
        "backend_errors": sum(int(row["backend_error"]) for row in rows),
        "per_class_accepted": per_class_accepted,
    }
    artifacts = {
        "wasm": _path(config["proof"]["wasm"], repo_root),
        "zkey": _path(config["proof"]["zkey"], repo_root),
        "vk": _path(config["proof"]["vk"], repo_root),
    }
    manifest: dict[str, Any] = {
        "experiment": EXPERIMENT_ID,
        "run_id": run_id,
        "status": status,
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_seconds": round(elapsed, 3),
        "experiment_id": EXPERIMENT_ID,
        "config_path": _relative(config_path, repo_root),
        "config_sha256": sha256_file(config_path),
        "master_seed": seed,
        "design": {
            "target_accounts": target_count,
            "trials_per_target_per_class": trial_count,
            "classes": [spec.class_id for spec in INJECTION_CLASSES],
            "total_attempts": total_attempts,
            "trusted_capture_enabled": False,
            "capture_boundary": "in-process event boundary (test client)",
            "independent_users_note": (
                f"{trial_count} repeated trials per class over {target_count} "
                "synthetic accounts are not independent users"
            ),
        },
        "behaviour": {
            "feature_count": behaviour.feature_count,
            "key_count": behaviour.key_count,
            "dwell_min_ms": behaviour.dwell_min_ms,
            "dwell_max_ms": behaviour.dwell_max_ms,
            "flight_min_ms": behaviour.flight_min_ms,
            "flight_max_ms": behaviour.flight_max_ms,
            "enrollment_samples": behaviour.enrollment_samples,
            "validation_samples": behaviour.validation_samples,
            "threshold_percentile": behaviour.threshold_percentile,
            "threshold_multiplier": behaviour.threshold_multiplier,
            "threshold_source": (
                "per-target validation split only; held-out test samples "
                "never used for thresholding"
            ),
        },
        "population": population.manifest(),
        "targets": [profiles[index].manifest() for index in range(target_count)],
        "injection_classes": [
            {
                "class_id": spec.class_id,
                "label": spec.label,
                "attacker_knowledge": spec.attacker_knowledge,
                "input_origin": spec.input_origin,
                "notes": spec.notes,
            }
            for spec in INJECTION_CLASSES
        ],
        "proof_system": {
            "backend": "Groth16 (BN254) via snarkjs",
            "circuit": "E7 qpriv_auth (commitment/helper/nonce/context relation)",
            "bch_code": "BCH(63,18,21)",
            "bch_correction_capacity": 8,
            "wasm": _relative(artifacts["wasm"], repo_root),
            "zkey": _relative(artifacts["zkey"], repo_root),
            "vk": _relative(artifacts["vk"], repo_root),
            "wasm_sha256": sha256_file(artifacts["wasm"]),
            "zkey_sha256": sha256_file(artifacts["zkey"]),
            "vk_sha256": sha256_file(artifacts["vk"]),
            "service": _relative(
                _path(config["proof"]["service"], repo_root), repo_root
            ),
            "proof_reuse": False,
            "fresh_nonce_per_attempt": True,
            "epoch_bound_by_circuit": False,
        },
        "environment": environment,
        "tool_versions": _tool_versions(repo_root),
        "code_hashes": _code_hashes(repo_root),
        "counts": counts,
        "security_checks": checks,
        "findings": {
            "class_A_accepts": per_class_accepted["A_random"],
            "class_B_accepts": per_class_accepted["B_population_average"],
            "class_C_accepts": per_class_accepted["C_victim_informed"],
            "class_D_accepts": per_class_accepted["D_replayed_genuine"],
            "baseline_accepts": per_class_accepted["baseline"],
            "replay_freshness_note": (
                "Class D acceptance means a fresh proof over replayed genuine "
                "events is accepted; proof freshness does not establish input "
                "origin or human presence."
            ),
            "victim_profile_note": (
                "Class C acceptance means the behavioural matcher was defeated "
                "by the declared limited victim profile; cryptographic proof "
                "validity does not compensate for a failed behavioural gate."
            ),
        },
        "limitations": _limitations(),
        "outputs": {
            "raw": _relative(raw_path, repo_root),
            "summary": _relative(summary_path, repo_root),
            "figure": _relative(figure_path, repo_root),
            "report": _relative(report_path, repo_root),
        },
    }
    from qpriv_zta.experiments.e9_analysis import write_summary, generate_report

    summary = write_summary(rows, summary_path, config=config)
    manifest["outputs"]["summary_rows"] = len(summary)
    generate_report(
        rows=rows,
        summary=summary,
        config=config,
        manifest=manifest,
        raw_path=raw_path,
        summary_path=summary_path,
        figure_path=figure_path,
        report_path=report_path,
        repo_root=repo_root,
    )
    run_manifest_path, latest_manifest = write_manifest(
        manifest, repo_root, suffix=manifest_suffix
    )
    return {
        "status": status,
        "run_id": run_id,
        "counts": counts,
        "security_checks": checks,
        "raw_path": raw_path,
        "summary_path": summary_path,
        "figure_path": figure_path,
        "report_path": report_path,
        "manifest_path": run_manifest_path,
        "latest_manifest": latest_manifest,
        "rows": rows,
    }
