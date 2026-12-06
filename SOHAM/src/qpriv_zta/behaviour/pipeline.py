"""Stage-ordered behavioural authentication pipeline for E9.

The pipeline is a test-only instantiation of the stages named in the E9 plan.
It is deliberately explicit so each stage can pass or fail independently:

    raw events -> capture validation -> feature extraction/validation
    -> behavioural match -> BCH fuzzy reconstruction -> Groth16 proof
    -> proof verification -> policy decision

Only the public outcome of each stage is retained by the experiment.
"""

from __future__ import annotations

import json
import random
import shutil
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from qpriv_zta.behaviour.events import (
    CaptureValidation,
    RawEvent,
    features_from_events,
    validate_capture,
    validate_feature_ranges,
)
from qpriv_zta.behaviour.fuzzy import FuzzyAuthentication, FuzzyEnrollment, authenticate
from qpriv_zta.behaviour.proof_service import ProofService
from qpriv_zta.behaviour.synthetic import (
    BehaviourConfig,
    TargetProfile,
    behavioral_distance,
    quantize_bits,
)
from qpriv_zta.crypto.commitment import PROTOCOL_TAG

FAILURE_NONE = "none"
FAILURE_FEATURE = "feature_validation"
FAILURE_BEHAVIOURAL = "behavioral_match"
FAILURE_RECONSTRUCTION = "fuzzy_reconstruction"
FAILURE_PROOF_GENERATION = "proof_generation"
FAILURE_PROOF_VERIFICATION = "proof_verification"
FAILURE_POLICY = "policy"


@dataclass(frozen=True)
class FreshChallenge:
    """Fresh server values for one authentication attempt.

    The nonce, session, resource and transcript are bound by the E7 circuit.
    ``epoch`` is freshness metadata not bound by the frozen circuit; the report
    records this residual gap.
    """

    nonce: int
    session_id: int
    resource_id: int
    transcript_hi: int
    transcript_lo: int
    epoch: int
    context_tag_value: int
    protocol_tag: int = PROTOCOL_TAG

    def expected_public(
        self,
        *,
        commitment_value: int,
        helper_hash_value: int,
    ) -> list[int]:
        return [
            commitment_value,
            helper_hash_value,
            self.nonce,
            self.session_id,
            self.resource_id,
            self.transcript_hi,
            self.transcript_lo,
            self.protocol_tag,
            self.context_tag_value,
        ]


@dataclass(frozen=True)
class PipelineResult:
    feature_validation_pass: bool
    feature_validation_detail: str
    behavioral_score: float | None
    behavioral_threshold: float
    behavioral_accept: bool
    reconstruction_attempted: bool
    reconstruction_pass: bool
    reconstruction_detail: str
    hamming_to_template: int | None
    decode_status: str
    corrected_errors: int | None
    proof_generation_attempted: bool
    proof_generation_pass: bool
    proof_generation_detail: str
    proof_generation_ms: float | None
    proof_verification_attempted: bool
    proof_verification_pass: bool
    proof_verification_detail: str
    proof_verification_ms: float | None
    policy_attempted: bool
    policy_accept: bool
    policy_detail: str
    failure_stage: str
    backend_error: bool
    pipeline_ms: float
    public_signals: tuple[int, ...] = field(default_factory=tuple)


def fresh_challenge(seed: int, epoch: int, context_tag_value: int) -> FreshChallenge:
    """Generate a fresh challenge from an independent context seed.

    ``context_tag_value`` is supplied by the caller so the experiment can
    compute all Poseidon context tags in one batch instead of launching a
    Node process per attempt.
    """
    rng = random.Random(seed)
    return FreshChallenge(
        nonce=rng.getrandbits(128),
        session_id=rng.getrandbits(128),
        resource_id=rng.getrandbits(128),
        transcript_hi=rng.getrandbits(128),
        transcript_lo=rng.getrandbits(128),
        epoch=int(epoch),
        context_tag_value=int(context_tag_value),
    )


def _witness(
    *,
    bits: tuple[int, ...],
    enrollment: FuzzyEnrollment,
    fuzzy: FuzzyAuthentication,
    challenge: FreshChallenge,
    expected_public: Sequence[int],
) -> dict[str, object]:
    if fuzzy.decoded_codeword is None:
        raise ValueError("cannot build a witness without a decoded codeword")
    return {
        "commitment": str(expected_public[0]),
        "helper_hash": str(expected_public[1]),
        "nonce": str(challenge.nonce),
        "session_id": str(challenge.session_id),
        "resource_id": str(challenge.resource_id),
        "transcript_hi": str(challenge.transcript_hi),
        "transcript_lo": str(challenge.transcript_lo),
        "protocol_tag": str(challenge.protocol_tag),
        "context_tag": str(expected_public[8]),
        "w_prime": [int(bit) for bit in bits],
        "helper_data": [int(bit) for bit in enrollment.helper_data],
        "codeword": [int(bit) for bit in fuzzy.decoded_codeword],
        "secret_hi": str(enrollment.secret_hi),
        "secret_lo": str(enrollment.secret_lo),
    }


class BehaviouralPipeline:
    """Run one attempt through the frozen test pipeline."""

    def __init__(
        self,
        *,
        config: BehaviourConfig,
        profile: TargetProfile,
        enrollment: FuzzyEnrollment,
        population_mean,
        population_std,
        proof_service: ProofService | None,
        temp_root: Path,
    ) -> None:
        self.config = config
        self.profile = profile
        self.enrollment = enrollment
        self.population_mean = population_mean
        self.population_std = population_std
        self.proof_service = proof_service
        self.temp_root = Path(temp_root)

    def _feature_stage(
        self, events: Sequence[RawEvent]
    ) -> tuple[bool, str, tuple[float, ...] | None, CaptureValidation]:
        capture = validate_capture(
            events, max_duration_ms=self.config.max_duration_ms
        )
        if not capture.valid:
            return False, capture.detail, None, capture
        try:
            features = features_from_events(events)
        except ValueError as exc:
            return False, str(exc), None, capture
        valid, detail = validate_feature_ranges(
            features,
            dwell_min_ms=self.config.dwell_min_ms,
            dwell_max_ms=self.config.dwell_max_ms,
            flight_min_ms=self.config.flight_min_ms,
            flight_max_ms=self.config.flight_max_ms,
        )
        return valid, detail, features, capture

    def run(
        self,
        events: Sequence[RawEvent],
        challenge: FreshChallenge,
    ) -> PipelineResult:
        started = time.perf_counter_ns()
        feature_pass, feature_detail, features, _capture = self._feature_stage(events)
        if not feature_pass or features is None:
            return self._finish(
                started,
                feature_pass=False,
                feature_detail=feature_detail,
                behavioral_score=None,
                behavioral_accept=False,
                fuzzy=None,
                reconstruction_attempted=False,
                proof_generation_attempted=False,
                proof_verification_attempted=False,
                policy_attempted=False,
                policy_accept=False,
                policy_detail="not reached",
                failure_stage=FAILURE_FEATURE,
            )

        score = behavioral_distance(
            features, self.profile.enrollment_mean, self.population_std
        )
        behavioral_accept = score <= self.profile.behavioral_threshold
        if not behavioral_accept:
            return self._finish(
                started,
                feature_pass=True,
                feature_detail=feature_detail,
                behavioral_score=score,
                behavioral_accept=False,
                fuzzy=None,
                reconstruction_attempted=False,
                proof_generation_attempted=False,
                proof_verification_attempted=False,
                policy_attempted=False,
                policy_accept=False,
                policy_detail="not reached",
                failure_stage=FAILURE_BEHAVIOURAL,
            )

        bits = quantize_bits(features, self.population_mean)
        fuzzy = authenticate(
            bits=bits,
            enrollment=self.enrollment,
            template_bits=self.profile.template_bits,
        )
        if not fuzzy.reconstruction_pass:
            return self._finish(
                started,
                feature_pass=True,
                feature_detail=feature_detail,
                behavioral_score=score,
                behavioral_accept=True,
                fuzzy=fuzzy,
                reconstruction_attempted=True,
                proof_generation_attempted=False,
                proof_verification_attempted=False,
                policy_attempted=False,
                policy_accept=False,
                policy_detail="not reached",
                failure_stage=FAILURE_RECONSTRUCTION,
            )

        if self.proof_service is None:
            return self._finish(
                started,
                feature_pass=True,
                feature_detail=feature_detail,
                behavioral_score=score,
                behavioral_accept=True,
                fuzzy=fuzzy,
                reconstruction_attempted=True,
                proof_generation_attempted=True,
                proof_generation_pass=False,
                proof_generation_detail="proof service is unavailable",
                proof_generation_ms=None,
                proof_verification_attempted=False,
                policy_attempted=False,
                policy_accept=False,
                policy_detail="not reached",
                failure_stage=FAILURE_PROOF_GENERATION,
                backend_error=True,
            )

        expected = challenge.expected_public(
            commitment_value=int(fuzzy.commitment),
            helper_hash_value=int(fuzzy.helper_hash),
        )
        witness = _witness(
            bits=bits,
            enrollment=self.enrollment,
            fuzzy=fuzzy,
            challenge=challenge,
            expected_public=expected,
        )

        attempt_dir = self.temp_root / f"e9-{uuid.uuid4().hex}"
        attempt_dir.mkdir(parents=True, exist_ok=False)
        input_path = attempt_dir / "witness.input.json"
        witness_path = attempt_dir / "witness.wtns"
        proof_path = attempt_dir / "proof.json"
        public_path = attempt_dir / "public.json"
        input_path.write_text(
            json.dumps(witness, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        try:
            prove = self.proof_service.prove(
                input_path=input_path,
                witness_path=witness_path,
                proof_path=proof_path,
                public_path=public_path,
            )
            if not prove.ok:
                return self._finish(
                    started,
                    feature_pass=True,
                    feature_detail=feature_detail,
                    behavioral_score=score,
                    behavioral_accept=True,
                    fuzzy=fuzzy,
                    reconstruction_attempted=True,
                    proof_generation_attempted=True,
                    proof_generation_pass=False,
                    proof_generation_detail=(
                        f"{prove.phase}: {prove.error}" if prove.phase else prove.error
                    ),
                    proof_generation_ms=prove.duration_ms,
                    proof_verification_attempted=False,
                    policy_attempted=False,
                    policy_accept=False,
                    policy_detail="not reached",
                    failure_stage=FAILURE_PROOF_GENERATION,
                    backend_error=prove.backend_error,
                )
            returned_public = tuple(int(value) for value in prove.public_signals)
            public_match = returned_public == tuple(expected)
            if not public_match:
                return self._finish(
                    started,
                    feature_pass=True,
                    feature_detail=feature_detail,
                    behavioral_score=score,
                    behavioral_accept=True,
                    fuzzy=fuzzy,
                    reconstruction_attempted=True,
                    proof_generation_attempted=True,
                    proof_generation_pass=False,
                    proof_generation_detail=(
                        "proof output public signals differ from the witness"
                    ),
                    proof_generation_ms=prove.duration_ms,
                    proof_verification_attempted=False,
                    policy_attempted=False,
                    policy_accept=False,
                    policy_detail="not reached",
                    failure_stage=FAILURE_PROOF_GENERATION,
                )

            verify = self.proof_service.verify(
                proof_path=proof_path, public_path=public_path
            )
            if not verify.ok or not verify.verified:
                return self._finish(
                    started,
                    feature_pass=True,
                    feature_detail=feature_detail,
                    behavioral_score=score,
                    behavioral_accept=True,
                    fuzzy=fuzzy,
                    reconstruction_attempted=True,
                    proof_generation_attempted=True,
                    proof_generation_pass=True,
                    proof_generation_detail="Groth16 proof generated",
                    proof_generation_ms=prove.duration_ms,
                    proof_verification_attempted=True,
                    proof_verification_pass=False,
                    proof_verification_detail=(
                        verify.error or "Groth16 verification returned false"
                    ),
                    proof_verification_ms=verify.duration_ms,
                    policy_attempted=False,
                    policy_accept=False,
                    policy_detail="not reached",
                    failure_stage=FAILURE_PROOF_VERIFICATION,
                    backend_error=verify.backend_error,
                    public_signals=returned_public,
                )

            policy_accept, policy_detail = self._policy(
                returned_public=returned_public,
                expected=expected,
                challenge=challenge,
            )
            return self._finish(
                started,
                feature_pass=True,
                feature_detail=feature_detail,
                behavioral_score=score,
                behavioral_accept=True,
                fuzzy=fuzzy,
                reconstruction_attempted=True,
                proof_generation_attempted=True,
                proof_generation_pass=True,
                proof_generation_detail="Groth16 proof generated",
                proof_generation_ms=prove.duration_ms,
                proof_verification_attempted=True,
                proof_verification_pass=True,
                proof_verification_detail="Groth16 proof verified",
                proof_verification_ms=verify.duration_ms,
                policy_attempted=True,
                policy_accept=policy_accept,
                policy_detail=policy_detail,
                failure_stage=FAILURE_NONE if policy_accept else FAILURE_POLICY,
                public_signals=returned_public,
            )
        finally:
            shutil.rmtree(attempt_dir, ignore_errors=True)

    def _policy(
        self,
        *,
        returned_public: Sequence[int],
        expected: Sequence[int],
        challenge: FreshChallenge,
    ) -> tuple[bool, str]:
        if tuple(returned_public) != tuple(expected):
            return False, "public signal vector differs from the expected context"
        if returned_public[0] != self.enrollment.commitment:
            return False, "commitment is not the enrolled commitment"
        if returned_public[1] != self.enrollment.helper_hash:
            return False, "helper hash is not the enrolled helper hash"
        if (
            returned_public[2] != challenge.nonce
            or returned_public[3] != challenge.session_id
            or returned_public[4] != challenge.resource_id
            or returned_public[5] != challenge.transcript_hi
            or returned_public[6] != challenge.transcript_lo
            or returned_public[7] != challenge.protocol_tag
        ):
            return False, "proof context does not match the fresh challenge"
        return (
            True,
            "proof verified for the enrolled account and fresh challenge",
        )

    def _finish(
        self,
        started: int,
        *,
        feature_pass: bool,
        feature_detail: str,
        behavioral_score: float | None,
        behavioral_accept: bool,
        fuzzy: FuzzyAuthentication | None,
        reconstruction_attempted: bool,
        proof_generation_attempted: bool,
        proof_generation_pass: bool = False,
        proof_generation_detail: str = "not reached",
        proof_generation_ms: float | None = None,
        proof_verification_attempted: bool,
        proof_verification_pass: bool = False,
        proof_verification_detail: str = "not reached",
        proof_verification_ms: float | None = None,
        policy_attempted: bool,
        policy_accept: bool,
        policy_detail: str,
        failure_stage: str,
        backend_error: bool = False,
        public_signals: tuple[int, ...] = (),
    ) -> PipelineResult:
        return PipelineResult(
            feature_validation_pass=feature_pass,
            feature_validation_detail=feature_detail,
            behavioral_score=behavioral_score,
            behavioral_threshold=float(self.profile.behavioral_threshold),
            behavioral_accept=behavioral_accept,
            reconstruction_attempted=reconstruction_attempted,
            reconstruction_pass=bool(
                reconstruction_attempted and fuzzy and fuzzy.reconstruction_pass
            ),
            reconstruction_detail=(
                fuzzy.detail if fuzzy is not None else "not reached"
            ),
            hamming_to_template=(
                fuzzy.hamming_to_template if fuzzy is not None else None
            ),
            decode_status=fuzzy.decode_status if fuzzy is not None else "not reached",
            corrected_errors=(
                fuzzy.corrected_errors if fuzzy is not None else None
            ),
            proof_generation_attempted=proof_generation_attempted,
            proof_generation_pass=proof_generation_pass,
            proof_generation_detail=proof_generation_detail,
            proof_generation_ms=proof_generation_ms,
            proof_verification_attempted=proof_verification_attempted,
            proof_verification_pass=proof_verification_pass,
            proof_verification_detail=proof_verification_detail,
            proof_verification_ms=proof_verification_ms,
            policy_attempted=policy_attempted,
            policy_accept=policy_accept,
            policy_detail=policy_detail,
            failure_stage=failure_stage,
            backend_error=backend_error,
            pipeline_ms=(time.perf_counter_ns() - started) / 1_000_000.0,
            public_signals=public_signals,
        )
