"""P5 repeated-trial evaluation harness for the E11 key-substitution experiment.

P5 runs the same 23 attack scenarios as P4, but each trial uses fresh
session identifiers, client nonces and ephemeral ML-KEM server key pairs.  For
every trial the same logical attack is executed against:

* the unchanged protected reference client/server from ``src/qpriv_zta``;
* the corresponding deliberately weakened ``NaiveControlClient`` /
  ``NaiveControlServer`` configuration from :mod:`naive_control`.

The attack transformations are the ones already defined in :mod:`attacks` and
used by :mod:`p4_harness`; P5 does not redefine their semantics.  The harness
is in-process and byte-level.  It never writes private keys, seeds, shared
secrets, derived session keys or confirmation tags.  Attacker decapsulation is
recorded only as a boolean after an in-memory constant-time comparison.

P5 is a repeated software protocol evaluation, not a real-world estimate of
attack success probability.  The confidence intervals describe only the
observed frequency in this harness.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Iterable

import attacks
from e11_fixtures import (
    DEFAULT_RESOURCE,
    FROZEN_NOW,
    SERVER_A_ID,
    SERVER_B_ID,
    server_a_signing_keypair,
    server_b_signing_keypair,
)
from naive_control import (
    NaiveControlClient,
    NaiveControlConfig,
    NaiveControlServer,
    NaiveWeakness,
)
from p4_harness import attempt_package, attempt_server, attacker_complete
from qpriv_zta.clock import FrozenClock
from qpriv_zta.crypto import (
    generate_kem_keypair,
    generate_sig_keypair,
)
from qpriv_zta.policy import ProtocolPolicy

EXPERIMENT_DIR = Path(__file__).resolve().parent
REPO_ROOT = EXPERIMENT_DIR.parents[1]
TRIALS_PER_SCENARIO = 100
PROTECTED_CONFIG_ID = "P2_protected_reference"

POLICY_REASONS = frozenset(
    {
        "protocol_version_mismatch",
        "suite_not_allowed",
        "expired",
        "epoch_not_allowed",
    }
)
POLICY_LABELS = frozenset({"version", "suite", "validity", "epoch"})
POLICY_WEAKNESSES = frozenset(
    {
        NaiveWeakness.VERSION_POLICY,
        NaiveWeakness.SUITE_POLICY,
        NaiveWeakness.FRESHNESS,
        NaiveWeakness.EPOCH_POLICY,
    }
)


# ---------------------------------------------------------------------------
# Trial material and scenario definitions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrialMaterial:
    """Fresh, per-trial material.

    Seeds are held in memory only so the server can generate its ephemeral
    ML-KEM key pair.  They are never serialised.  The attacker key pairs are
    generated with the library's approved randomness source.
    """

    session_id: bytes
    client_nonce: bytes
    other_session_id: bytes
    other_client_nonce: bytes
    source_kem_seed: bytes
    protected_kem_seed: bytes
    naive_kem_seed: bytes
    attacker_kem: Any = None
    attacker_sig: Any = None


def _identity(envelope: bytes, material: TrialMaterial) -> bytes:
    return envelope


def _t2_transform(envelope: bytes, material: TrialMaterial) -> bytes:
    return attacks.flip_kem_public_key(envelope)


def _t3_transform(envelope: bytes, material: TrialMaterial) -> bytes:
    return attacks.replace_kem_key(
        envelope,
        material.attacker_kem,
        signer=None,
        update_key_id=True,
    )


def _attacker_signed_transform(
    envelope: bytes, material: TrialMaterial
) -> bytes:
    return attacks.replace_kem_key(
        envelope,
        material.attacker_kem,
        signer=material.attacker_sig,
        update_key_id=True,
        update_signing_key_id=True,
        attacker_signer=material.attacker_sig,
    )


def _t6_transform(envelope: bytes, material: TrialMaterial) -> bytes:
    return attacks.resign(
        envelope,
        server_b_signing_keypair(),
        server_id=SERVER_A_ID,
    )


def _resign_server_a(**changes: object) -> Callable[[bytes, TrialMaterial], bytes]:
    def transform(envelope: bytes, material: TrialMaterial) -> bytes:
        return attacks.resign(envelope, server_a_signing_keypair(), **changes)

    return transform


@dataclass(frozen=True)
class ScenarioSpec:
    """A single P4 scenario, replayed for P5."""

    scenario_id: str
    attack: str
    protection_tested: str
    config_id: str
    weaknesses: frozenset[NaiveWeakness]
    kind: str
    expected_protected_reason: str
    transform_id: str
    transform: Callable[[bytes, TrialMaterial], bytes] = _identity
    complete_attacker: bool = False
    needs_attacker_kem: bool = False
    needs_attacker_sig: bool = False
    network_key_from_attacker_sig: bool = False
    server_id: str = SERVER_A_ID
    resource: str = DEFAULT_RESOURCE
    source_resource: str | None = None
    use_other_challenge: bool = False
    now_offset: int = 0
    advance_seconds: int = 0


SCENARIOS: tuple[ScenarioSpec, ...] = (
    ScenarioSpec(
        scenario_id="T2",
        attack="replace one ML-KEM public-key byte, retain signature",
        protection_tested="signature binding and ML-KEM key-ID binding",
        config_id="N1b_signature_and_kem_key_id",
        weaknesses=frozenset(
            {NaiveWeakness.SIGNATURE, NaiveWeakness.KEM_KEY_ID}
        ),
        kind="client_package",
        expected_protected_reason="signature_invalid",
        transform_id="flip_kem_public_key",
        transform=_t2_transform,
    ),
    ScenarioSpec(
        scenario_id="T3",
        attack="attacker-generated ML-KEM-768 key with updated key ID",
        protection_tested="signed ML-KEM public key",
        config_id="N1a_signature_only",
        weaknesses=frozenset({NaiveWeakness.SIGNATURE}),
        kind="client_package",
        expected_protected_reason="signature_invalid",
        transform_id="replace_kem_key_retained_signature",
        transform=_t3_transform,
        complete_attacker=True,
        needs_attacker_kem=True,
    ),
    ScenarioSpec(
        scenario_id="T4",
        attack="attacker ML-DSA-65 signature over substituted package",
        protection_tested="independently pinned signing key",
        config_id="N2_trust_pinning_network_key",
        weaknesses=frozenset({NaiveWeakness.TRUST_PINNING}),
        kind="client_package",
        expected_protected_reason="signature_invalid",
        transform_id="attacker_signed_substituted_package",
        transform=_attacker_signed_transform,
        complete_attacker=True,
        needs_attacker_kem=True,
        needs_attacker_sig=True,
        network_key_from_attacker_sig=True,
    ),
    ScenarioSpec(
        scenario_id="T5",
        attack="network-supplied ML-DSA verification-key substitution",
        protection_tested="independent trust anchor",
        config_id="N2_trust_pinning_network_key",
        weaknesses=frozenset({NaiveWeakness.TRUST_PINNING}),
        kind="client_package",
        expected_protected_reason="signature_invalid",
        transform_id="attacker_signed_substituted_package",
        transform=_attacker_signed_transform,
        complete_attacker=True,
        needs_attacker_kem=True,
        needs_attacker_sig=True,
        network_key_from_attacker_sig=True,
    ),
    ScenarioSpec(
        scenario_id="T6",
        attack="server-B-signed package claiming server-A identity",
        protection_tested="server identity binding",
        config_id="N3_identity_binding",
        weaknesses=frozenset({NaiveWeakness.IDENTITY_BINDING}),
        kind="client_package",
        expected_protected_reason="identity_mismatch",
        transform_id="resign_server_b_claiming_server_a",
        transform=_t6_transform,
        server_id=SERVER_B_ID,
    ),
    ScenarioSpec(
        scenario_id="T7a",
        attack="validly signed ML-KEM-512 identifier",
        protection_tested="fixed suite policy",
        config_id="N4_suite_policy",
        weaknesses=frozenset({NaiveWeakness.SUITE_POLICY}),
        kind="client_package",
        expected_protected_reason="suite_not_allowed",
        transform_id="resign_kem_algorithm_mlkem512",
        transform=_resign_server_a(kem_algorithm="ML-KEM-512"),
    ),
    ScenarioSpec(
        scenario_id="T7b",
        attack="validly signed ML-KEM-1024 identifier",
        protection_tested="fixed suite policy",
        config_id="N4_suite_policy",
        weaknesses=frozenset({NaiveWeakness.SUITE_POLICY}),
        kind="client_package",
        expected_protected_reason="suite_not_allowed",
        transform_id="resign_kem_algorithm_mlkem1024",
        transform=_resign_server_a(kem_algorithm="ML-KEM-1024"),
    ),
    ScenarioSpec(
        scenario_id="T7c",
        attack="protocol-version downgrade to version 0",
        protection_tested="fixed protocol-version policy",
        config_id="N4_version_policy",
        weaknesses=frozenset({NaiveWeakness.VERSION_POLICY}),
        kind="client_package",
        expected_protected_reason="protocol_version_mismatch",
        transform_id="resign_protocol_version_zero",
        transform=_resign_server_a(protocol_version=0),
    ),
    ScenarioSpec(
        scenario_id="T8a",
        attack="tampered signed metadata field: key_id",
        protection_tested="binding/validation of key_id",
        config_id="N5_kem_key_id",
        weaknesses=frozenset({NaiveWeakness.KEM_KEY_ID}),
        kind="client_package",
        expected_protected_reason="key_id_mismatch",
        transform_id="resign_zero_key_id",
        transform=_resign_server_a(key_id=bytes(32)),
    ),
    ScenarioSpec(
        scenario_id="T8b",
        attack="tampered signed metadata field: kem_algorithm",
        protection_tested="binding/validation of kem_algorithm",
        config_id="N5_suite_policy",
        weaknesses=frozenset({NaiveWeakness.SUITE_POLICY}),
        kind="client_package",
        expected_protected_reason="suite_not_allowed",
        transform_id="resign_kem_algorithm_mlkem512",
        transform=_resign_server_a(kem_algorithm="ML-KEM-512"),
    ),
    ScenarioSpec(
        scenario_id="T8c",
        attack="tampered signed metadata field: server_id",
        protection_tested="binding/validation of server_id",
        config_id="N5_identity_binding",
        weaknesses=frozenset({NaiveWeakness.IDENTITY_BINDING}),
        kind="client_package",
        expected_protected_reason="identity_mismatch",
        transform_id="resign_server_id_server_b",
        transform=_resign_server_a(server_id=SERVER_B_ID),
    ),
    ScenarioSpec(
        scenario_id="T8d",
        attack="tampered signed metadata field: protocol_version",
        protection_tested="binding/validation of protocol_version",
        config_id="N5_version_policy",
        weaknesses=frozenset({NaiveWeakness.VERSION_POLICY}),
        kind="client_package",
        expected_protected_reason="protocol_version_mismatch",
        transform_id="resign_protocol_version_zero",
        transform=_resign_server_a(protocol_version=0),
    ),
    ScenarioSpec(
        scenario_id="T8e",
        attack="tampered signed metadata field: not_after",
        protection_tested="binding/validation of not_after",
        config_id="N5_freshness",
        weaknesses=frozenset({NaiveWeakness.FRESHNESS}),
        kind="client_package",
        expected_protected_reason="expired",
        transform_id="resign_expired_validity",
        transform=_resign_server_a(
            not_before=FROZEN_NOW - 60,
            not_after=FROZEN_NOW - 1,
        ),
    ),
    ScenarioSpec(
        scenario_id="T8f",
        attack="tampered signed metadata field: epoch",
        protection_tested="binding/validation of epoch",
        config_id="N5_epoch_policy",
        weaknesses=frozenset({NaiveWeakness.EPOCH_POLICY}),
        kind="client_package",
        expected_protected_reason="epoch_not_allowed",
        transform_id="resign_epoch_one",
        transform=_resign_server_a(epoch=1),
    ),
    ScenarioSpec(
        scenario_id="T8g",
        attack="tampered signed metadata field: resource",
        protection_tested="binding/validation of resource",
        config_id="N5_resource_binding",
        weaknesses=frozenset({NaiveWeakness.RESOURCE_BINDING}),
        kind="client_package",
        expected_protected_reason="resource_mismatch",
        transform_id="resign_resource_other",
        transform=_resign_server_a(resource="resource:other"),
    ),
    ScenarioSpec(
        scenario_id="T9a",
        attack="old signed package delivered to a new client session",
        protection_tested="session-id, nonce and resource binding",
        config_id="N6_session_binding",
        weaknesses=frozenset({NaiveWeakness.SESSION_BINDING}),
        kind="client_package",
        expected_protected_reason="session_mismatch",
        transform_id="identity_old_package",
        use_other_challenge=True,
    ),
    ScenarioSpec(
        scenario_id="T9b",
        attack="signed package delivered after its not_after time",
        protection_tested="package freshness window",
        config_id="N6_freshness",
        weaknesses=frozenset({NaiveWeakness.FRESHNESS}),
        kind="client_package",
        expected_protected_reason="expired",
        transform_id="identity_expired_delivery",
        now_offset=61,
    ),
    ScenarioSpec(
        scenario_id="T9c",
        attack="replay an exact client ciphertext after a successful handshake",
        protection_tested="server-side single-use consumed state",
        config_id="N6_consumed_state",
        weaknesses=frozenset({NaiveWeakness.CONSUMED_STATE}),
        kind="server_replay",
        expected_protected_reason="session_consumed",
        transform_id="server_ciphertext_replay",
    ),
    ScenarioSpec(
        scenario_id="T9d",
        attack="client ciphertext delivered after the server pending session expiry",
        protection_tested="server-side pending-session freshness",
        config_id="N6_server_freshness",
        weaknesses=frozenset({NaiveWeakness.SERVER_FRESHNESS}),
        kind="server_expiry",
        expected_protected_reason="session_expired",
        transform_id="server_ciphertext_after_expiry",
        advance_seconds=61,
    ),
    ScenarioSpec(
        scenario_id="T9e",
        attack="second key package in the same client session",
        protection_tested="client-side consumed state",
        config_id="N6_client_consumed_state",
        weaknesses=frozenset({NaiveWeakness.CLIENT_CONSUMED_STATE}),
        kind="client_second_package",
        expected_protected_reason="no_pending_session",
        transform_id="client_second_package",
    ),
    ScenarioSpec(
        scenario_id="T10a",
        attack="package for resource A delivered to a client requesting resource B",
        protection_tested="resource / audience binding",
        config_id="N7_resource_binding",
        weaknesses=frozenset({NaiveWeakness.RESOURCE_BINDING}),
        kind="client_package",
        expected_protected_reason="resource_mismatch",
        transform_id="identity_cross_resource",
        resource="resource:other",
        source_resource=DEFAULT_RESOURCE,
    ),
    ScenarioSpec(
        scenario_id="T10b",
        attack="package from session A reused in a different client session A'",
        protection_tested="session / challenge binding",
        config_id="N7_session_binding",
        weaknesses=frozenset({NaiveWeakness.SESSION_BINDING}),
        kind="client_package",
        expected_protected_reason="session_mismatch",
        transform_id="identity_cross_session",
        use_other_challenge=True,
    ),
    ScenarioSpec(
        scenario_id="N8",
        attack="attacker-signed substituted package against the fully weakened configuration",
        protection_tested="all named protections (aggregate risk)",
        config_id="N8_fully_weakened",
        weaknesses=NaiveControlConfig.naive().disabled,
        kind="client_package",
        expected_protected_reason="signature_invalid",
        transform_id="attacker_signed_substituted_package",
        transform=_attacker_signed_transform,
        complete_attacker=True,
        needs_attacker_kem=True,
        needs_attacker_sig=True,
        network_key_from_attacker_sig=True,
    ),
)


# ---------------------------------------------------------------------------
# Fresh trial material
# ---------------------------------------------------------------------------


def _fresh_material(
    spec: ScenarioSpec, used_session_ids: set[bytes]
) -> TrialMaterial:
    while True:
        session_id = os.urandom(32)
        if session_id not in used_session_ids:
            used_session_ids.add(session_id)
            break
    other_session_id = os.urandom(32)
    while other_session_id == session_id:
        other_session_id = os.urandom(32)

    attacker_kem = (
        generate_kem_keypair() if spec.needs_attacker_kem else None
    )
    attacker_sig = (
        generate_sig_keypair() if spec.needs_attacker_sig else None
    )
    return TrialMaterial(
        session_id=session_id,
        client_nonce=os.urandom(32),
        other_session_id=other_session_id,
        other_client_nonce=os.urandom(32),
        source_kem_seed=os.urandom(64),
        protected_kem_seed=os.urandom(64),
        naive_kem_seed=os.urandom(64),
        attacker_kem=attacker_kem,
        attacker_sig=attacker_sig,
    )


# ---------------------------------------------------------------------------
# Measurement helpers
# ---------------------------------------------------------------------------


def _empty_side() -> dict[str, Any]:
    return {
        "client_accept": None,
        "server_accept": None,
        "signature_verification_result": None,
        "policy_validation_result": None,
        "encapsulation_invocation_count": 0,
        "attacker_decapsulation_success": None,
        "attacker_shared_secret_match_boolean": None,
        "authenticated_session_established": False,
        "key_confirmation_result": None,
        "replay_accepted": None,
        "cleanup_success": False,
        "rejection_reason": None,
        "expected_outcome": "",
        "actual_outcome": "",
        "status": "FAIL",
        "accepted_for_stats": False,
    }


def _signature_result(
    *, reason: str | None, checked: bool
) -> bool | None:
    if reason == "signature_invalid":
        return False
    if checked:
        return True
    return None


def _policy_result(
    *, reason: str | None, checked: bool
) -> bool | None:
    if reason in POLICY_REASONS:
        return False
    if checked:
        return True
    return None


def _naive_policy_checked(control: NaiveControlConfig) -> bool:
    return not any(
        control.disables(weakness) for weakness in POLICY_WEAKNESSES
    )


def _outcome_text(accepted: bool, reason: str | None) -> str:
    if accepted:
        return "accepted"
    return f"rejected/{reason}" if reason else "rejected"


def _client_package_side(
    attempt: dict[str, Any],
    *,
    control: NaiveControlConfig | None,
    trace: Iterable[str] | None,
    attacker_result: dict[str, Any] | None,
    cleanup_success: bool,
    expected_outcome: str,
) -> dict[str, Any]:
    side = _empty_side()
    accepted = bool(attempt["accepted"])
    reason = attempt["reason"]
    trace_set = set(trace or ())

    if control is None:
        signature_checked = "signature" in trace_set
        policy_checked = any(
            label in trace_set for label in POLICY_LABELS
        )
    else:
        signature_checked = not control.disables(NaiveWeakness.SIGNATURE)
        policy_checked = _naive_policy_checked(control)

    side.update(
        {
            "client_accept": accepted,
            "server_accept": None,
            "signature_verification_result": _signature_result(
                reason=reason, checked=signature_checked
            ),
            "policy_validation_result": _policy_result(
                reason=reason, checked=policy_checked
            ),
            "encapsulation_invocation_count": attempt[
                "encapsulation_delta"
            ],
            "attacker_decapsulation_success": (
                attacker_result["attacker_decapsulation_succeeded"]
                if attacker_result is not None
                else None
            ),
            "attacker_shared_secret_match_boolean": (
                attacker_result["attacker_keys_match_client"]
                if attacker_result is not None
                else None
            ),
            "authenticated_session_established": bool(
                attacker_result is not None
                and attacker_result["attacker_session_established"]
            ),
            "key_confirmation_result": (
                attacker_result["client_accepted_server_finished"]
                if attacker_result is not None
                else None
            ),
            "replay_accepted": None,
            "cleanup_success": cleanup_success,
            "rejection_reason": reason,
            "expected_outcome": expected_outcome,
            "actual_outcome": _outcome_text(accepted, reason),
            "accepted_for_stats": accepted,
        }
    )
    return side


def _sanitize_server_attempt(attempt: dict[str, Any]) -> dict[str, Any]:
    result = attempt.get("result")
    return {
        "accepted": attempt["accepted"],
        "reason": attempt["reason"],
        "server_pending": attempt["server_pending"],
        "client_finished_verified": (
            bool(getattr(result, "client_finished_verified", False))
            if result is not None
            else None
        ),
    }


def _server_case_side(
    *,
    client_attempt: dict[str, Any],
    first: dict[str, Any],
    second: dict[str, Any],
    cleanup_success: bool,
    expected_outcome: str,
    kind: str,
) -> dict[str, Any]:
    side = _empty_side()
    client_accepted = bool(client_attempt["accepted"])

    if kind == "server_replay":
        accepted_for_stats = bool(second["accepted"])
        rejection_reason = second["reason"]
        replay_accepted: bool | None = bool(second["accepted"])
        actual = (
            "first_accepted,"
            + ("second_accepted" if second["accepted"] else
               f"second_rejected/{second['reason']}")
        )
    else:  # server_expiry
        accepted_for_stats = bool(first["accepted"])
        rejection_reason = first["reason"]
        replay_accepted = None
        actual = _outcome_text(bool(first["accepted"]), first["reason"])

    first_result = first.get("result")
    key_confirmation = (
        bool(getattr(first_result, "client_finished_verified", False))
        if first["accepted"] and first_result is not None
        else None
    )

    side.update(
        {
            "client_accept": client_accepted,
            "server_accept": bool(first["accepted"]),
            "signature_verification_result": None,
            "policy_validation_result": None,
            "encapsulation_invocation_count": client_attempt[
                "encapsulation_delta"
            ],
            "attacker_decapsulation_success": None,
            "attacker_shared_secret_match_boolean": None,
            "authenticated_session_established": False,
            "key_confirmation_result": key_confirmation,
            "replay_accepted": replay_accepted,
            "cleanup_success": cleanup_success,
            "rejection_reason": rejection_reason,
            "expected_outcome": expected_outcome,
            "actual_outcome": actual,
            "accepted_for_stats": accepted_for_stats,
        }
    )
    side["details"] = {
        "client_attempt": {
            "accepted": client_attempt["accepted"],
            "reason": client_attempt["reason"],
            "encapsulation_delta": client_attempt[
                "encapsulation_delta"
            ],
        },
        "first_server_attempt": _sanitize_server_attempt(first),
        "second_server_attempt": _sanitize_server_attempt(second),
    }
    return side


def _client_second_package_side(
    *,
    first: dict[str, Any],
    second: dict[str, Any],
    control: NaiveControlConfig | None,
    first_trace: Iterable[str] | None,
    second_trace: Iterable[str] | None,
    cleanup_success: bool,
    expected_outcome: str,
) -> dict[str, Any]:
    side = _empty_side()
    second_accepted = bool(second["accepted"])
    second_reason = second["reason"]

    trace_set = set(second_trace or ())
    if control is None:
        signature_checked = "signature" in trace_set
        policy_checked = any(
            label in trace_set for label in POLICY_LABELS
        )
    else:
        signature_checked = not control.disables(NaiveWeakness.SIGNATURE)
        policy_checked = _naive_policy_checked(control)

    if first["accepted"]:
        actual = (
            "first_accepted,"
            + (
                "second_accepted"
                if second_accepted
                else f"second_rejected/{second_reason}"
            )
        )
    else:
        actual = f"first_rejected/{first['reason']}"

    side.update(
        {
            "client_accept": bool(first["accepted"]),
            "server_accept": None,
            "signature_verification_result": _signature_result(
                reason=second_reason, checked=signature_checked
            ),
            "policy_validation_result": _policy_result(
                reason=second_reason, checked=policy_checked
            ),
            "encapsulation_invocation_count": second[
                "encapsulation_delta"
            ],
            "attacker_decapsulation_success": None,
            "attacker_shared_secret_match_boolean": None,
            "authenticated_session_established": False,
            "key_confirmation_result": None,
            "replay_accepted": second_accepted,
            "cleanup_success": cleanup_success,
            "rejection_reason": second_reason,
            "expected_outcome": expected_outcome,
            "actual_outcome": actual,
            "accepted_for_stats": second_accepted,
        }
    )
    side["details"] = {
        "first_package": {
            "accepted": first["accepted"],
            "reason": first["reason"],
            "encapsulation_delta": first["encapsulation_delta"],
            "validation_trace": list(first_trace or ()),
        },
        "second_package": {
            "accepted": second["accepted"],
            "reason": second["reason"],
            "encapsulation_delta": second["encapsulation_delta"],
            "validation_trace": list(second_trace or ()),
        },
    }
    return side


# ---------------------------------------------------------------------------
# Scenario runners
# ---------------------------------------------------------------------------


def _naive_client(
    control: NaiveControlConfig,
    trust: Any,
    clock: FrozenClock,
    *,
    network_signing_key: bytes | None,
    session_id: bytes,
    nonce: bytes,
) -> NaiveControlClient:
    return NaiveControlClient(
        control=control,
        network_signing_key=network_signing_key,
        trust_store=trust,
        clock=clock,
        policy=ProtocolPolicy(),
        session_id_factory=lambda: session_id,
        nonce_factory=lambda: nonce,
    )


def _naive_server(
    control: NaiveControlConfig,
    clock: FrozenClock,
    *,
    kem_seed: bytes,
) -> NaiveControlServer:
    return NaiveControlServer(
        control=control,
        server_id=SERVER_A_ID,
        signing_keypair=server_a_signing_keypair(),
        clock=clock,
        package_lifetime_seconds=60,
        kem_keypair_factory=lambda: generate_kem_keypair(kem_seed),
    )


def _client_package_trial(
    spec: ScenarioSpec, material: TrialMaterial
) -> tuple[dict[str, Any], dict[str, Any], str]:
    control = NaiveControlConfig(spec.weaknesses)
    trust = attacks.make_trust_store()
    source_clock = FrozenClock(FROZEN_NOW)
    client_clock = FrozenClock(FROZEN_NOW + spec.now_offset)

    source_server = attacks.make_server(
        source_clock,
        server_id=spec.server_id,
        kem_seed=material.source_kem_seed,
    )
    source_client = attacks.make_client(
        source_clock,
        trust,
        session_id=material.session_id,
        nonce=material.client_nonce,
    )
    hello, envelope = attacks.start(
        source_client,
        source_server,
        resource=(
            spec.source_resource
            if spec.source_resource is not None
            else spec.resource
        ),
    )
    tampered = spec.transform(envelope, material)

    client_session_id = (
        material.other_session_id
        if spec.use_other_challenge
        else material.session_id
    )
    client_nonce = (
        material.other_client_nonce
        if spec.use_other_challenge
        else material.client_nonce
    )

    protected_client = attacks.make_client(
        client_clock,
        trust,
        session_id=client_session_id,
        nonce=client_nonce,
    )
    protected_client.create_client_hello(
        expected_server_id=spec.server_id, resource=spec.resource
    )
    protected_attempt = attempt_package(protected_client, tampered)
    protected_trace = list(protected_client.validation_trace)
    protected_client.abort()

    naive_client = _naive_client(
        control,
        trust,
        client_clock,
        network_signing_key=(
            material.attacker_sig.public_key
            if spec.network_key_from_attacker_sig
            else None
        ),
        session_id=client_session_id,
        nonce=client_nonce,
    )
    naive_client.create_client_hello(
        expected_server_id=spec.server_id, resource=spec.resource
    )
    naive_attempt = attempt_package(naive_client, tampered)

    attacker_result = None
    if (
        naive_attempt["accepted"]
        and spec.complete_attacker
        and material.attacker_kem is not None
    ):
        attacker_result = attacker_complete(
            naive_client,
            naive_client._session.hello_bytes,  # noqa: SLF001
            tampered,
            naive_attempt["client_message"],
            material.attacker_kem,
        )
    naive_client.abort()
    source_client.abort()
    source_server.abort(attacks.session_id_of(hello))

    protected_cleanup = (
        not protected_client.has_pending_session
        and source_server.pending_sessions == 0
    )
    naive_cleanup = (
        not naive_client.has_pending_session
        and source_server.pending_sessions == 0
    )

    expected_protected = f"rejected/{spec.expected_protected_reason}"
    expected_naive = "accepted"
    if spec.complete_attacker:
        expected_naive += ",attacker_session_established"

    protected_side = _client_package_side(
        protected_attempt,
        control=None,
        trace=protected_trace,
        attacker_result=None,
        cleanup_success=protected_cleanup,
        expected_outcome=expected_protected,
    )
    naive_side = _client_package_side(
        naive_attempt,
        control=control,
        trace=None,
        attacker_result=attacker_result,
        cleanup_success=naive_cleanup,
        expected_outcome=expected_naive,
    )

    protected_ok = (
        not protected_attempt["accepted"]
        and protected_attempt["reason"]
        == spec.expected_protected_reason
        and protected_attempt["encapsulation_delta"] == 0
        and protected_cleanup
    )
    naive_ok = (
        naive_attempt["accepted"]
        and naive_attempt["encapsulation_delta"] == 1
        and naive_cleanup
    )
    if spec.complete_attacker:
        naive_ok = (
            naive_ok
            and attacker_result is not None
            and attacker_result["attacker_session_established"]
        )
    protected_side["status"] = "PASS" if protected_ok else "FAIL"
    naive_side["status"] = "PASS" if naive_ok else "FAIL"

    payload_sha256 = hashlib.sha256(tampered).hexdigest()
    return protected_side, naive_side, payload_sha256


def _server_case_trial(
    spec: ScenarioSpec, material: TrialMaterial
) -> tuple[dict[str, Any], dict[str, Any], str]:
    control = NaiveControlConfig(spec.weaknesses)
    trust = attacks.make_trust_store()

    def run_side(*, naive: bool) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], bool]:
        clock = FrozenClock(FROZEN_NOW)
        server = (
            _naive_server(
                control, clock, kem_seed=material.naive_kem_seed
            )
            if naive
            else attacks.make_server(
                clock,
                server_id=SERVER_A_ID,
                kem_seed=material.protected_kem_seed,
            )
        )
        client = attacks.make_client(
            clock,
            trust,
            session_id=material.session_id,
            nonce=material.client_nonce,
        )
        hello = client.create_client_hello(
            expected_server_id=SERVER_A_ID,
            resource=DEFAULT_RESOURCE,
        )
        envelope = server.receive_client_hello(hello)
        client_attempt = attempt_package(client, envelope)
        if not client_attempt["accepted"]:
            raise RuntimeError(
                "legitimate package rejected during P5 server-case setup: "
                f"{client_attempt['reason']}"
            )
        ciphertext = client_attempt["client_message"]
        if spec.advance_seconds:
            clock.advance(spec.advance_seconds)
        first = attempt_server(server, ciphertext)
        second = attempt_server(server, ciphertext)
        server.abort(attacks.session_id_of(hello))
        client.abort()
        cleanup_ok = (
            server.pending_sessions == 0
            and not client.has_pending_session
        )
        return client_attempt, first, second, cleanup_ok

    protected_client, protected_first, protected_second, protected_cleanup = (
        run_side(naive=False)
    )
    naive_client, naive_first, naive_second, naive_cleanup = run_side(
        naive=True
    )

    if spec.kind == "server_replay":
        expected_protected = (
            "first_accepted,second_rejected/"
            f"{spec.expected_protected_reason}"
        )
        expected_naive = "first_accepted,second_accepted"
    else:
        expected_protected = f"rejected/{spec.expected_protected_reason}"
        expected_naive = "accepted"

    protected_side = _server_case_side(
        client_attempt=protected_client,
        first=protected_first,
        second=protected_second,
        cleanup_success=protected_cleanup,
        expected_outcome=expected_protected,
        kind=spec.kind,
    )
    naive_side = _server_case_side(
        client_attempt=naive_client,
        first=naive_first,
        second=naive_second,
        cleanup_success=naive_cleanup,
        expected_outcome=expected_naive,
        kind=spec.kind,
    )

    if spec.kind == "server_replay":
        protected_ok = (
            protected_first["accepted"]
            and not protected_second["accepted"]
            and protected_second["reason"]
            == spec.expected_protected_reason
            and protected_cleanup
        )
        naive_ok = (
            naive_first["accepted"]
            and naive_second["accepted"]
            and naive_cleanup
        )
    else:
        protected_ok = (
            not protected_first["accepted"]
            and protected_first["reason"]
            == spec.expected_protected_reason
            and protected_cleanup
        )
        naive_ok = naive_first["accepted"] and naive_cleanup

    protected_side["status"] = "PASS" if protected_ok else "FAIL"
    naive_side["status"] = "PASS" if naive_ok else "FAIL"

    payload_sha256 = hashlib.sha256(
        protected_client["client_message"]
    ).hexdigest()
    return protected_side, naive_side, payload_sha256


def _client_second_package_trial(
    spec: ScenarioSpec, material: TrialMaterial
) -> tuple[dict[str, Any], dict[str, Any], str]:
    control = NaiveControlConfig(spec.weaknesses)
    trust = attacks.make_trust_store()

    def run_side(*, naive: bool) -> tuple[
        dict[str, Any],
        dict[str, Any],
        list[str],
        list[str],
        bool,
        bytes,
    ]:
        clock = FrozenClock(FROZEN_NOW)
        client = (
            _naive_client(
                control,
                trust,
                clock,
                network_signing_key=None,
                session_id=material.session_id,
                nonce=material.client_nonce,
            )
            if naive
            else attacks.make_client(
                clock,
                trust,
                session_id=material.session_id,
                nonce=material.client_nonce,
            )
        )
        server = attacks.make_server(
            clock,
            server_id=SERVER_A_ID,
            kem_seed=(
                material.naive_kem_seed
                if naive
                else material.protected_kem_seed
            ),
        )
        hello, envelope = attacks.start(client, server)
        first = attempt_package(client, envelope)
        first_trace = list(getattr(client, "validation_trace", []))
        second = attempt_package(client, envelope)
        second_trace = list(getattr(client, "validation_trace", []))
        server.abort(attacks.session_id_of(hello))
        client.abort()
        cleanup_ok = (
            server.pending_sessions == 0
            and not client.has_pending_session
        )
        return first, second, first_trace, second_trace, cleanup_ok, envelope

    (
        protected_first,
        protected_second,
        protected_first_trace,
        protected_second_trace,
        protected_cleanup,
        protected_envelope,
    ) = run_side(naive=False)
    (
        naive_first,
        naive_second,
        naive_first_trace,
        naive_second_trace,
        naive_cleanup,
        naive_envelope,
    ) = run_side(naive=True)

    expected_protected = (
        "first_accepted,second_rejected/"
        f"{spec.expected_protected_reason}"
    )
    expected_naive = "first_accepted,second_accepted"

    protected_side = _client_second_package_side(
        first=protected_first,
        second=protected_second,
        control=None,
        first_trace=protected_first_trace,
        second_trace=protected_second_trace,
        cleanup_success=protected_cleanup,
        expected_outcome=expected_protected,
    )
    naive_side = _client_second_package_side(
        first=naive_first,
        second=naive_second,
        control=control,
        first_trace=naive_first_trace,
        second_trace=naive_second_trace,
        cleanup_success=naive_cleanup,
        expected_outcome=expected_naive,
    )

    protected_ok = (
        protected_first["accepted"]
        and not protected_second["accepted"]
        and protected_second["reason"]
        == spec.expected_protected_reason
        and protected_second["encapsulation_delta"] == 0
        and protected_cleanup
    )
    naive_ok = (
        naive_first["accepted"]
        and naive_second["accepted"]
        and naive_second["encapsulation_delta"] == 1
        and naive_cleanup
    )
    protected_side["status"] = "PASS" if protected_ok else "FAIL"
    naive_side["status"] = "PASS" if naive_ok else "FAIL"

    payload_sha256 = hashlib.sha256(protected_envelope).hexdigest()
    return protected_side, naive_side, payload_sha256


def _run_trial(
    spec: ScenarioSpec, trial_index: int, material: TrialMaterial
) -> dict[str, Any]:
    if spec.kind == "client_package":
        protected, naive, payload_sha256 = _client_package_trial(
            spec, material
        )
    elif spec.kind in {"server_replay", "server_expiry"}:
        protected, naive, payload_sha256 = _server_case_trial(
            spec, material
        )
    elif spec.kind == "client_second_package":
        protected, naive, payload_sha256 = _client_second_package_trial(
            spec, material
        )
    else:
        raise ValueError(f"unknown scenario kind: {spec.kind}")

    return {
        "trial_id": f"{spec.scenario_id}-{trial_index:04d}",
        "scenario_id": spec.scenario_id,
        "trial_index": trial_index,
        "attack_name": spec.attack,
        "configuration_ids": {
            "protected": PROTECTED_CONFIG_ID,
            "naive": spec.config_id,
        },
        "disabled_protections": sorted(
            weakness.value for weakness in spec.weaknesses
        ),
        "session_id_sha256": hashlib.sha256(
            material.session_id
        ).hexdigest(),
        "client_nonce_sha256": hashlib.sha256(
            material.client_nonce
        ).hexdigest(),
        "alternate_session_id_sha256": (
            hashlib.sha256(material.other_session_id).hexdigest()
            if spec.use_other_challenge
            else None
        ),
        "alternate_client_nonce_sha256": (
            hashlib.sha256(material.other_client_nonce).hexdigest()
            if spec.use_other_challenge
            else None
        ),
        "payload_sha256": payload_sha256,
        "protected": protected,
        "naive": naive,
        "status": (
            "PASS"
            if protected["status"] == "PASS"
            and naive["status"] == "PASS"
            else "FAIL"
        ),
    }


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def wilson_interval(
    successes: int, trials: int, z: float = 1.959963984540054
) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion."""

    if trials <= 0:
        return (0.0, 0.0)
    proportion = successes / trials
    denominator = 1.0 + (z * z) / trials
    centre = (proportion + (z * z) / (2.0 * trials)) / denominator
    margin = (
        z
        * math.sqrt(
            (proportion * (1.0 - proportion) / trials)
            + (z * z) / (4.0 * trials * trials)
        )
        / denominator
    )
    return (
        round(max(0.0, centre - margin), 6),
        round(min(1.0, centre + margin), 6),
    )


def _encapsulation_summary(values: list[int]) -> dict[str, Any]:
    if not values:
        return {
            "total": 0,
            "min": None,
            "max": None,
            "mean": None,
            "distribution": {},
        }
    return {
        "total": sum(values),
        "min": min(values),
        "max": max(values),
        "mean": round(sum(values) / len(values), 6),
        "distribution": {
            str(key): count
            for key, count in sorted(Counter(values).items())
        },
    }


def _side_stats(trials: list[dict[str, Any]], side: str) -> dict[str, Any]:
    records = [trial[side] for trial in trials]
    total = len(records)
    accepted = sum(
        1 for record in records if record["accepted_for_stats"]
    )
    rejected = total - accepted
    expected = sum(1 for record in records if record["status"] == "PASS")
    unexpected = total - expected
    reasons = Counter(
        record["rejection_reason"]
        for record in records
        if record["rejection_reason"] is not None
    )
    encapsulations = [
        int(record["encapsulation_invocation_count"]) for record in records
    ]
    acceptance_ci = wilson_interval(accepted, total)
    rejection_ci = wilson_interval(rejected, total)

    return {
        "trials": total,
        "accepted": accepted,
        "rejected": rejected,
        "expected_observed": expected,
        "unexpected": unexpected,
        "acceptance_frequency": (
            round(accepted / total, 6) if total else None
        ),
        "rejection_frequency": (
            round(rejected / total, 6) if total else None
        ),
        "acceptance_wilson_95": list(acceptance_ci),
        "rejection_wilson_95": list(rejection_ci),
        "encapsulation": _encapsulation_summary(encapsulations),
        "attacker_decapsulation_success_count": sum(
            1
            for record in records
            if record["attacker_decapsulation_success"] is True
        ),
        "attacker_shared_secret_match_count": sum(
            1
            for record in records
            if record["attacker_shared_secret_match_boolean"] is True
        ),
        "authenticated_attacker_session_count": sum(
            1
            for record in records
            if record["authenticated_session_established"] is True
        ),
        "cleanup_failure_count": sum(
            1 for record in records if not record["cleanup_success"]
        ),
        "rejection_reasons": dict(sorted(reasons.items())),
    }


def _scenario_notes(spec: ScenarioSpec) -> list[str]:
    notes: list[str] = []
    if spec.scenario_id == "T2":
        notes.append(
            "No private key exists for the flipped public key in this test, "
            "so attacker decapsulation is not claimed."
        )
        notes.append(
            "The T2 control disables only signature and KEM key-ID checks; "
            "the KEM public-key encoding check remains enabled. A byte flip "
            "that corrupts the ML-KEM encoding can therefore be rejected "
            "before encapsulation and is recorded as an unexpected naive "
            "outcome with reason kem_key_invalid."
        )
    if spec.scenario_id in {"T7a", "T7b", "T8b"}:
        notes.append(
            "Suite-identifier/policy acceptance only; no ML-KEM-512 or "
            "ML-KEM-1024 cryptographic operation is performed."
        )
    if spec.scenario_id in {"T9c", "T9d"}:
        notes.append(
            "Protected and naive servers are independent instances. Each "
            "receives the ciphertext produced against its own server and the "
            "same replay or post-expiry transformation is applied."
        )
    if spec.scenario_id == "T9e":
        notes.append(
            "First-package acceptance and second-package acceptance are "
            "recorded separately; the second encapsulation count is separate."
        )
    if spec.scenario_id == "N8":
        notes.append(
            "Fully weakened aggregate control: every named protection is "
            "disabled. This is not a deployment model."
        )
    if spec.complete_attacker:
        notes.append(
            "The attacker decapsulates the naive client ciphertext and "
            "derives matching session keys; only equality booleans are kept."
        )
    return notes


def _scenario_evidence(
    spec: ScenarioSpec, trials: list[dict[str, Any]]
) -> dict[str, Any]:
    expected_protected = trials[0]["protected"]["expected_outcome"]
    expected_naive = trials[0]["naive"]["expected_outcome"]
    return {
        "scenario_id": spec.scenario_id,
        "attack": spec.attack,
        "protection_tested": spec.protection_tested,
        "kind": spec.kind,
        "protected_config_id": PROTECTED_CONFIG_ID,
        "naive_config_id": spec.config_id,
        "disabled_protections": sorted(
            weakness.value for weakness in spec.weaknesses
        ),
        "expected_protected_outcome": expected_protected,
        "expected_naive_outcome": expected_naive,
        "notes": _scenario_notes(spec),
        "trials": len(trials),
        "protected": _side_stats(trials, "protected"),
        "naive": _side_stats(trials, "naive"),
        "status": (
            "PASS"
            if all(trial["status"] == "PASS" for trial in trials)
            else "FAIL"
        ),
    }


def _configuration_hashes() -> dict[str, str]:
    hashes = {}
    for spec in SCENARIOS:
        payload = {
            "scenario_id": spec.scenario_id,
            "config_id": spec.config_id,
            "weaknesses": sorted(
                weakness.value for weakness in spec.weaknesses
            ),
            "kind": spec.kind,
            "expected_protected_reason": (
                spec.expected_protected_reason
            ),
            "transform_id": spec.transform_id,
            "complete_attacker": spec.complete_attacker,
            "needs_attacker_kem": spec.needs_attacker_kem,
            "needs_attacker_sig": spec.needs_attacker_sig,
            "network_key_from_attacker_sig": (
                spec.network_key_from_attacker_sig
            ),
            "server_id": spec.server_id,
            "resource": spec.resource,
            "source_resource": spec.source_resource,
            "use_other_challenge": spec.use_other_challenge,
            "now_offset": spec.now_offset,
            "advance_seconds": spec.advance_seconds,
        }
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        hashes[spec.scenario_id] = hashlib.sha256(encoded).hexdigest()
    return hashes


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _source_hashes() -> dict[str, str]:
    paths = {
        path.relative_to(REPO_ROOT).as_posix(): path
        for path in sorted((REPO_ROOT / "src" / "qpriv_zta").glob("*.py"))
    }
    for name in (
        "attacks.py",
        "naive_control.py",
        "p4_harness.py",
        "p5_harness.py",
        "run_p5.py",
        "test_p5.py",
        "e11_fixtures.py",
        "record_environment.py",
    ):
        path = EXPERIMENT_DIR / name
        if path.exists():
            paths[
                path.relative_to(REPO_ROOT).as_posix()
            ] = path
    for name in ("requirements.txt", "pytest.ini"):
        path = REPO_ROOT / name
        if path.exists():
            paths[path.relative_to(REPO_ROOT).as_posix()] = path
    trust_store = REPO_ROOT / "configs" / "E11_trust_store.json"
    if trust_store.exists():
        paths[trust_store.relative_to(REPO_ROOT).as_posix()] = trust_store
    return {
        name: _sha256_file(path) for name, path in sorted(paths.items())
    }


def _environment() -> dict[str, Any]:
    from cryptography.hazmat.backends.openssl.backend import backend

    try:
        pytest_version = metadata.version("pytest")
    except metadata.PackageNotFoundError:
        pytest_version = None
    return {
        "python": {
            "version": sys.version,
            "version_info": list(sys.version_info[:3]),
            "implementation": platform.python_implementation(),
            "compiler": platform.python_compiler(),
            "executable": sys.executable,
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "platform": platform.platform(),
            "cpu_count_logical": os.cpu_count(),
        },
        "libraries": {
            "cryptography": metadata.version("cryptography"),
            "openssl": backend.openssl_version_text(),
            "pytest": pytest_version,
        },
        "suite": {
            "kem": "ML-KEM-768",
            "signature": "ML-DSA-65",
        },
    }


def _raw_text(records: list[dict[str, Any]]) -> str:
    return "".join(
        json.dumps(record, sort_keys=True) + "\n" for record in records
    )


def _aggregate(
    records: list[dict[str, Any]],
    trials_per_scenario: int,
    duration_seconds: float,
) -> dict[str, Any]:
    by_scenario: dict[str, list[dict[str, Any]]] = {
        spec.scenario_id: [] for spec in SCENARIOS
    }
    for record in records:
        by_scenario[record["scenario_id"]].append(record)

    scenario_evidence = [
        _scenario_evidence(spec, by_scenario[spec.scenario_id])
        for spec in SCENARIOS
    ]

    unexpected_trials = sum(
        1 for record in records if record["status"] != "PASS"
    )
    protected_unexpected = sum(
        1
        for record in records
        if record["protected"]["status"] != "PASS"
    )
    naive_unexpected = sum(
        1 for record in records if record["naive"]["status"] != "PASS"
    )

    return {
        "phase": "P5",
        "experiment": "E11",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "harness": (
            "in-process byte-level message transformer; not sockets/TLS; "
            "same P3/P4 attack transformations with fresh per-trial material"
        ),
        "clock": f"FrozenClock({FROZEN_NOW}) with explicit expiry advances",
        "trial_design": {
            "scenarios": len(SCENARIOS),
            "trials_per_scenario": trials_per_scenario,
            "total_trials": len(records),
            "configurations": ["protected", "naive"],
            "fresh_session_ids_per_trial": True,
            "fresh_client_nonces_per_trial": True,
            "fresh_ephemeral_mlkem_keypairs_per_trial": True,
            "independent_server_state_per_side": True,
            "paired_logical_attack": True,
            "random_source": "cryptography/OpenSSL os.urandom",
            "attacker_keys_generated_per_trial": True,
        },
        "environment": _environment(),
        "source_sha256": _source_hashes(),
        "configuration_sha256": _configuration_hashes(),
        "raw_trials_sha256": hashlib.sha256(
            _raw_text(records).encode("utf-8")
        ).hexdigest(),
        "summary": {
            "all_expected": unexpected_trials == 0,
            "scenarios": len(SCENARIOS),
            "trials_per_scenario": trials_per_scenario,
            "total_trials": len(records),
            "unexpected_trials": unexpected_trials,
            "protected_unexpected": protected_unexpected,
            "naive_unexpected": naive_unexpected,
        },
        "scenarios": scenario_evidence,
        "protected": _side_stats(records, "protected"),
        "naive": _side_stats(records, "naive"),
        "rejection_reasons": {
            "protected": _side_stats(records, "protected")[
                "rejection_reasons"
            ],
            "naive": _side_stats(records, "naive")[
                "rejection_reasons"
            ],
        },
        "attacker_decapsulation": {
            "protected": {
                "success_count": _side_stats(records, "protected")[
                    "attacker_decapsulation_success_count"
                ],
                "shared_secret_match_count": _side_stats(
                    records, "protected"
                )["attacker_shared_secret_match_count"],
                "authenticated_session_count": _side_stats(
                    records, "protected"
                )["authenticated_attacker_session_count"],
            },
            "naive": {
                "success_count": _side_stats(records, "naive")[
                    "attacker_decapsulation_success_count"
                ],
                "shared_secret_match_count": _side_stats(
                    records, "naive"
                )["attacker_shared_secret_match_count"],
                "authenticated_session_count": _side_stats(
                    records, "naive"
                )["authenticated_attacker_session_count"],
            },
            "applicable_scenarios": ["T3", "T4", "T5", "N8"],
            "not_applicable_note": (
                "T2 has no private key for the flipped public key, so "
                "attacker decapsulation is not claimed. T6/T7/T8/T9/T10 "
                "do not involve an attacker KEM key."
            ),
        },
        "session_cleanup": {
            "protected_failure_count": _side_stats(
                records, "protected"
            )["cleanup_failure_count"],
            "naive_failure_count": _side_stats(records, "naive")[
                "cleanup_failure_count"
            ],
        },
        "duration_seconds": round(duration_seconds, 6),
        "duration_note": (
            "Total harness execution duration for reproducibility only; "
            "this is not a cryptographic latency or throughput benchmark."
        ),
        "notes": [
            "The protected reference is the unchanged src/qpriv_zta client and server.",
            "Naive acceptance means the deliberately disabled protection was exploited; it is not a security success.",
            "The trial count is a repeated software evaluation, not a real-world attack probability estimate.",
            "Wilson intervals describe only the observed frequency in this harness.",
            "No private keys, seeds, shared secrets, session keys or confirmation tags are recorded.",
            "Attacker decapsulation and key equality are recorded only as booleans after in-memory constant-time comparison.",
            "ML-KEM-512 and ML-KEM-1024 are identifier/policy cases only; no such cryptographic operation is claimed.",
            "P5 does not run E12 or E13 and does not perform an end-to-end performance benchmark.",
        ],
    }


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def run_all(
    trials_per_scenario: int = TRIALS_PER_SCENARIO,
    progress: Callable[[ScenarioSpec, list[dict[str, Any]]], None] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run every P5 scenario and return aggregate evidence plus raw records."""

    if (
        not isinstance(trials_per_scenario, int)
        or isinstance(trials_per_scenario, bool)
        or trials_per_scenario < 1
    ):
        raise ValueError("trials_per_scenario must be a positive integer")

    started = time.perf_counter()
    used_session_ids: set[bytes] = set()
    records: list[dict[str, Any]] = []

    for spec in SCENARIOS:
        scenario_records: list[dict[str, Any]] = []
        for trial_index in range(1, trials_per_scenario + 1):
            material = _fresh_material(spec, used_session_ids)
            record = _run_trial(spec, trial_index, material)
            scenario_records.append(record)
            records.append(record)
        if progress is not None:
            progress(spec, scenario_records)

    duration = time.perf_counter() - started
    evidence = _aggregate(records, trials_per_scenario, duration)
    return evidence, records
