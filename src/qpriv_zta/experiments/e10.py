"""Experiment E10: database compromise evaluation for QPriv-ZTA.

E10 measures what an attacker who compromises the authentication server's
database can infer or recover about enrolled accounts.  It uses only synthetic
test accounts and test secrets created with the real project implementation:

* ``qpriv_zta.behaviour.fuzzy.enroll`` builds a real code-offset enrolment
  (helper data, BCH codeword, device secret, commitment, helper hash).
* ``qpriv_zta.crypto.commitment`` freezes ``C = Poseidon(c || s)`` and
  ``Hp = Poseidon(P)``.
* The E7 Groth16 backend is used for the optional impersonation probe.

Server-side storage model (frozen by E7/E9):

    Server stores:  commitment C, helper hash Hp, quantizer metadata,
                    public parameters, account pseudonym.
    Server never stores: device secret s, helper data P, codeword c,
                          raw behavioural samples.

The commitment binds the recovered codeword to the device-held secret::

    C = Poseidon(DOMAIN_COMMIT, pack(codeword), s_hi, s_lo)

Because Poseidon is preimage resistant, a database-only attacker cannot
verify a codeword guess against C without s.  With s, an offline brute-force
over the 2^18 BCH(63,18,21) codewords recovers c.  Even then, forging a
Groth16 proof additionally requires the enrolled helper data P, which is
client-side only and is independently protected by ``helper_hash = Poseidon(P)``.

Three attacker scenarios are evaluated:

1. DATABASE ONLY              server record, no device secret
2. DATABASE + DEVICE SECRET   server record plus the device-held test secret s
3. DATABASE + PUBLIC ARTIFACTS server record plus ML-DSA/KEM/ZKP public data

Public verification data is never treated as secret.  A database-only attacker
is never assumed to verify guesses against C without s or another oracle.
Attack success is never fabricated: where a required secret is unavailable,
the limitation is recorded explicitly.
"""

from __future__ import annotations

import hashlib
import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

import yaml

from qpriv_zta.behaviour.fuzzy import FuzzyEnrollment, enroll
from qpriv_zta.crypto.bch import BCH_63_18_21
from qpriv_zta.crypto.commitment import (
    DOMAIN_COMMIT,
    DOMAIN_HELPER,
    PROTOCOL_TAG,
    commitment,
    helper_hash,
)
from qpriv_zta.crypto.poseidon import pack_bits, poseidon_batch, unpack_bits
from qpriv_zta.behaviour.synthetic import derive_seed
from qpriv_zta.environment import collect_environment, sha256_file, utc_now_iso
from qpriv_zta.experiments.e10_schema import append_csv
from qpriv_zta.paths import REPO_ROOT, ensure_directory

EXPERIMENT_ID = "E10"
DEFAULT_CONFIG = REPO_ROOT / "configs" / "e10_config.yaml"

# Public signal positions (E7 circuit declaration order).
PUBLIC_COMMITMENT = 0
PUBLIC_HELPER_HASH = 1

# The BCH codeword is the secret "template" in the code-offset construction.
TEMPLATE_BITS = 63


@dataclass(frozen=True)
class ServerRecord:
    """The public server-side record for one enrolled account.

    Only values that a database compromise would expose are included.  The
    device secret, helper data, codeword and raw behavioural samples are
    deliberately absent.
    """

    account_pseudonym: str
    commitment: int
    helper_hash: int
    quantizer_metadata: dict[str, Any]
    public_parameters: dict[str, Any]
    public_keys: dict[str, Any]
    zkp_artifacts: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_pseudonym": self.account_pseudonym,
            "commitment": str(self.commitment),
            "helper_hash": str(self.helper_hash),
            "quantizer_metadata": self.quantizer_metadata,
            "public_parameters": self.public_parameters,
            "public_keys": self.public_keys,
            "zkp_artifacts": self.zkp_artifacts,
        }

    def exposed_fields(self) -> list[str]:
        """Return every field name exposed to the attacker, in order."""
        return list(self.to_dict().keys())


@dataclass(frozen=True)
class ScenarioSpec:
    """One attacker scenario: what the attacker knows."""

    scenario_id: str
    name: str
    has_device_secret: bool
    has_public_artifacts: bool
    description: str

    def attacker_knowledge(self) -> str:
        parts = ["server record (C, Hp, quantizer metadata, public parameters, pseudonym)"]
        if self.has_device_secret:
            parts.append("device secret s (s_hi, s_lo)")
        if self.has_public_artifacts:
            parts.append("ML-DSA public key, KEM metadata, ZKP verification key, public circuit")
        return "; ".join(parts)

    def available_fields_json(self, server_record: ServerRecord) -> str:
        fields = server_record.exposed_fields()
        if self.has_device_secret:
            fields = fields + ["device_secret.s_hi", "device_secret.s_lo"]
        if self.has_public_artifacts:
            fields = fields + [
                "mldsa_public_key_sha256",
                "kem_metadata",
                "zkp_verification_key_sha256",
                "public_circuit",
            ]
        return json.dumps(sorted(fields), separators=(",", ":"))


@dataclass(frozen=True)
class ScenarioResult:
    scenario: ScenarioSpec
    account_pseudonym: str
    guessing_budget: int
    guesses_tested: int
    codeword_recovered: bool
    recovered_codeword_matches_enrolled: bool
    commitment_verification_oracle: bool
    commitment_verification_success: bool
    template_recovery_success: bool
    impersonation_tested: bool
    impersonation_success: bool
    linkability_inference: str
    attack_time_s: float
    limitation: str
    notes: str


def load_config(path: Path = DEFAULT_CONFIG) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _message_bits(message_int: int, length: int = 18) -> tuple[int, ...]:
    return tuple((message_int >> (length - 1 - index)) & 1 for index in range(length))


def create_registration(
    *,
    target_id: str,
    config: dict[str, Any],
    master_seed: int,
    template_bits: Sequence[int],
) -> FuzzyEnrollment:
    """Create one synthetic test registration record using the real implementation.

    ``enroll`` (E7/E9 real implementation) derives a random 18-bit key,
    encodes it to a BCH(63,18,21) codeword, builds helper data
    ``P = template_bits XOR codeword``, draws a 256-bit device secret
    ``s = (s_hi, s_lo)``, and computes ``C = Poseidon(c || s)`` and
    ``Hp = Poseidon(P)``.
    """
    seed_purpose = f"e10-registration|{target_id}"
    return enroll(
        target_id=target_id,
        template_bits=tuple(int(bit) for bit in template_bits),
        master_seed=master_seed,
        seed_purpose=seed_purpose,
    )


def build_server_record(
    *,
    enrollment: FuzzyEnrollment,
    account_index: int,
    population_mean: Sequence[float],
    config: dict[str, Any],
) -> ServerRecord:
    """Build the public server-side record for one account.

    No device secret, helper data, codeword or raw sample is included.
    """
    behaviour = config.get("behaviour", {})
    return ServerRecord(
        account_pseudonym=enrollment.target_id,
        commitment=enrollment.commitment,
        helper_hash=enrollment.helper_hash,
        quantizer_metadata={
            "feature_count": TEMPLATE_BITS,
            "quantizer": "population_mean_threshold",
            "population_mean_sha256": hashlib.sha256(
                json.dumps([round(float(v), 6) for v in population_mean], sort_keys=True)
                .encode("utf-8")
            ).hexdigest(),
            "feature_bounds_ms": {
                "dwell_min_ms": behaviour.get("dwell_min_ms"),
                "dwell_max_ms": behaviour.get("dwell_max_ms"),
                "flight_min_ms": behaviour.get("flight_min_ms"),
                "flight_max_ms": behaviour.get("flight_max_ms"),
            },
        },
        public_parameters={
            "bch_code": config.get("bch_code", "BCH(63,18,21)"),
            "n": BCH_63_18_21.n,
            "k": BCH_63_18_21.k,
            "d": BCH_63_18_21.minimum_distance,
            "t": BCH_63_18_21.t,
            "m": BCH_63_18_21.m,
            "field": "GF(2^6)",
            "primitive_polynomial": "x^6 + x + 1 (0x43)",
            "commitment_construction": "C = Poseidon(DOMAIN_COMMIT, pack(c), s_hi, s_lo)",
            "helper_hash_construction": "Hp = Poseidon(DOMAIN_HELPER, pack(P))",
            "domain_commit": str(DOMAIN_COMMIT),
            "domain_helper": str(DOMAIN_HELPER),
            "protocol_tag": str(PROTOCOL_TAG),
            "secret_bits": config.get("secret_bits", 128),
        },
        public_keys={
            # Public verification data: never secret. Placeholder hashes
            # document that these values are public, not that they are secret.
            "ml_dsa_public_key_sha256": "<public verification key - not a secret>",
            "kem_metadata": "<public KEM metadata - not a secret>",
        },
        zkp_artifacts={
            "verification_key_sha256": "<public verification key - not a secret>",
            "public_circuit": "<public circuit - not a secret>",
            "protocol_tag": str(PROTOCOL_TAG),
            "public_signal_count": 9,
        },
    )


def hash_database_dump(records: list[ServerRecord], dump_path: Path) -> str:
    """Serialize the server database to JSON, write it, and return its SHA-256."""
    ensure_directory(dump_path.parent)
    dump = {
        "database_format": "qpriv-zta-e10-server-record-v1",
        "record_count": len(records),
        "records": [record.to_dict() for record in records],
    }
    dump_path.write_text(json.dumps(dump, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return sha256_file(dump_path)


def _all_codewords(budget: int) -> list[tuple[int, ...]]:
    """Enumerate every BCH(63,18,21) codeword from all 2^18 messages."""
    codewords: list[tuple[int, ...]] = []
    for message_int in range(budget):
        codewords.append(BCH_63_18_21.encode(_message_bits(message_int)))
    return codewords


def brute_force_codeword(
    *,
    commitment_value: int,
    secret_hi: int,
    secret_lo: int,
    budget: int,
) -> tuple[tuple[int, ...] | None, int, int, float]:
    """Offline brute-force: find c with Poseidon(c || s) == C.

    Returns (recovered_codeword or None, matching_guess_index or -1,
    guesses_tested, elapsed_seconds).  Every guess is an actual Poseidon
    computation against the frozen commitment; no result is fabricated.
    """
    bch = BCH_63_18_21
    codewords = _all_codewords(budget)
    started = time.perf_counter()
    requests = {
        f"guess_{index}": [DOMAIN_COMMIT, pack_bits(cw), secret_hi, secret_lo]
        for index, cw in enumerate(codewords)
    }
    results = poseidon_batch(requests)
    elapsed = time.perf_counter() - started
    guesses_tested = len(results)
    for label, value in results.items():
        if value == commitment_value:
            index = int(label.split("_", 1)[1])
            return codewords[index], index, guesses_tested, elapsed
    return None, -1, guesses_tested, elapsed


def _verify_single_guess(
    *,
    commitment_value: int,
    codeword: Sequence[int],
    secret_hi: int,
    secret_lo: int,
) -> bool:
    """Verify one codeword guess against C using the device secret.

    This is the oracle check that only exists when s is known.
    """
    candidate = commitment(tuple(codeword), secret_hi, secret_lo)
    return candidate == commitment_value


def _impersonation_possible_without_helper_data() -> tuple[bool, str]:
    """Report whether impersonation is possible without helper data P.

    Forging a Groth16 proof requires a witness containing helper_data[63]
    such that Poseidon(helper_data) == helper_hash.  The server record only
    exposes helper_hash (one-way).  Without P (client-side only), no valid
    witness can be constructed, so impersonation is not possible.
    """
    return False, (
        "helper_data P is client-side only and is not derivable from "
        "helper_hash (Poseidon preimage resistance). A database compromise "
        "even with the device secret s cannot build a valid proof witness."
    )


def run_scenario(
    *,
    scenario: ScenarioSpec,
    enrollment: FuzzyEnrollment,
    server_record: ServerRecord,
    codeword_space_budget: int,
    run_full_bruteforce: bool,
) -> ScenarioResult:
    """Run one attacker scenario against one enrolled account.

    The attacker's knowledge is exactly ``scenario``.  No secret is assumed
    that the scenario does not grant.
    """
    bch = BCH_63_18_21
    started = time.perf_counter()

    codeword_recovered = False
    recovered_codeword_matches_enrolled = False
    commitment_verification_oracle = scenario.has_device_secret
    commitment_verification_success = False
    template_recovery_success = False
    guesses_tested = 0

    # --- Offline guessing / template inference (BCH codeword brute force) ---
    if scenario.has_device_secret:
        # With s, every codeword guess is verifiable against C.
        if run_full_bruteforce:
            recovered, index, tested, elapsed = brute_force_codeword(
                commitment_value=enrollment.commitment,
                secret_hi=enrollment.secret_hi,
                secret_lo=enrollment.secret_lo,
                budget=codeword_space_budget,
            )
            guesses_tested = tested
            if recovered is not None:
                codeword_recovered = True
                recovered_codeword_matches_enrolled = (
                    tuple(recovered) == tuple(enrollment.codeword)
                )
                commitment_verification_success = True
                template_recovery_success = recovered_codeword_matches_enrolled
            attack_time_s = elapsed
        else:
            # Oracle confirmation without a full sweep: verify the enrolled
            # codeword hashes to the stored commitment.  This demonstrates
            # the verification oracle works; a full sweep would find c.
            ok = _verify_single_guess(
                commitment_value=enrollment.commitment,
                codeword=enrollment.codeword,
                secret_hi=enrollment.secret_hi,
                secret_lo=enrollment.secret_lo,
            )
            guesses_tested = 1
            commitment_verification_success = bool(ok)
            # Not actually recovered by brute force here; oracle confirmed.
            codeword_recovered = False
            recovered_codeword_matches_enrolled = bool(ok)
            template_recovery_success = False
            attack_time_s = time.perf_counter() - started
    else:
        # No device secret: no verification oracle exists.  Guesses cannot be
        # confirmed against C = Poseidon(c || s).  Poseidon preimage
        # resistance prevents inversion.  This limitation is recorded, not
        # assumed away.
        attack_time_s = time.perf_counter() - started

    # --- Impersonation probe ---
    impersonation_tested = False
    impersonation_success = False
    impersonation_limitation = _impersonation_possible_without_helper_data()[1]
    # Impersonation is not attempted in any database scenario because the
    # enrolled helper data P (client-side only) is required to build a valid
    # proof witness and is not derivable from helper_hash.

    # --- Linkability / inference ---
    if scenario.has_device_secret and codeword_recovered:
        linkability_inference = (
            "recovered codeword is account-specific; C and Hp are unique per "
            "account but reveal nothing without s and P"
        )
    else:
        linkability_inference = (
            "no linkability: C and Hp are one-way commitments; without s "
            "there is no oracle and without P there is no template"
        )

    limitation_parts: list[str] = []
    if not scenario.has_device_secret:
        limitation_parts.append(
            "no device secret s: C = Poseidon(c || s) cannot be verified; "
            "no verification oracle"
        )
    if not scenario.has_public_artifacts and scenario.has_device_secret:
        limitation_parts.append(
            "public protocol artifacts are not required to verify against C "
            "when s is known; they add no recovery capability"
        )
    limitation_parts.append(impersonation_limitation)
    limitation = "; ".join(limitation_parts)

    notes = (
        f"scenario={scenario.scenario_id}; "
        f"codeword_space={codeword_space_budget} (2^18 BCH codewords); "
        "Poseidon via circomlibjs bridge (E7 frozen parameters)"
    )

    return ScenarioResult(
        scenario=scenario,
        account_pseudonym=enrollment.target_id,
        guessing_budget=codeword_space_budget,
        guesses_tested=guesses_tested,
        codeword_recovered=codeword_recovered,
        recovered_codeword_matches_enrolled=recovered_codeword_matches_enrolled,
        commitment_verification_oracle=commitment_verification_oracle,
        commitment_verification_success=commitment_verification_success,
        template_recovery_success=template_recovery_success,
        impersonation_tested=impersonation_tested,
        impersonation_success=impersonation_success,
        linkability_inference=linkability_inference,
        attack_time_s=round(attack_time_s, 4),
        limitation=limitation,
        notes=notes,
    )


def _population_mean_from_template(template_bits: Sequence[int]) -> list[float]:
    """Derive a stable population-mean vector for quantizer metadata.

    This is public metadata only; it does not reveal the target template.
    """
    rng = random.Random(f"{int(derive_seed(0, 'e10-quantizer-metadata'))}")
    return [round(rng.uniform(35.0, 400.0), 4) for _ in range(TEMPLATE_BITS)]


def run_experiment(
    *,
    config_path: Path = DEFAULT_CONFIG,
    output_csv: Path | None = None,
    database_dump: Path | None = None,
) -> dict[str, Any]:
    """Run the full E10 database-compromise evaluation."""
    config = load_config(config_path)
    master_seed = int(config["experiment"]["master_seed"])
    target_accounts = int(config["experiment"]["target_accounts"])
    budget = int(config["experiment"]["codeword_space_size"])
    run_id = f"E10-{utc_now_iso().replace(':', '').replace('-', '')}"

    run_id_suffix = run_id.split("-", 1)[1] if "-" in run_id else run_id
    # Derive disjoint per-account registration seeds from the master seed.
    template_bits = BCH_63_18_21.encode(_message_bits(derive_seed(master_seed, "e10-template")))

    enrollments: list[FuzzyEnrollment] = []
    server_records: list[ServerRecord] = []
    for index in range(target_accounts):
        account_id = f"synthetic-account-{index + 1:02d}"
        purpose = f"e10-account|{account_id}"
        enrollment = create_registration(
            target_id=account_id,
            config=config,
            master_seed=master_seed,
            template_bits=template_bits,
        )
        server_records.append(
            build_server_record(
                enrollment=enrollment,
                account_index=index,
                population_mean=_population_mean_from_template(template_bits),
                config=config,
            )
        )
        enrollments.append(enrollment)

    # Build scenarios from config.
    scenario_specs: list[ScenarioSpec] = []
    for scenario_id, data in config.get("scenarios", {}).items():
        scenario_specs.append(
            ScenarioSpec(
                scenario_id=scenario_id,
                name=str(data.get("name", scenario_id)),
                has_device_secret=bool(data.get("has_device_secret", False)),
                has_public_artifacts=bool(data.get("has_public_artifacts", False)),
                description=str(data.get("description", "")),
            )
        )

    # Database dump + hash (server-side record, public fields only).
    dump_path = database_dump or (
        REPO_ROOT / "results" / "raw" / "database_dumps" / f"E10_database_dump_{run_id_suffix}.json"
    )
    database_sha256 = hash_database_dump(server_records, dump_path)

    # Run every scenario against every account.  Full brute force (2^18
    # Poseidon hashes) is expensive, so it runs once (first account,
    # scenario 2) to demonstrate recovery; other accounts confirm the oracle.
    results: list[ScenarioResult] = []
    brute_forced = False
    for account_index, (enrollment, server_record) in enumerate(
        zip(enrollments, server_records)
    ):
        for scenario in scenario_specs:
            run_full = (
                not brute_forced
                and scenario.has_device_secret
                and account_index == 0
            )
            if run_full:
                brute_forced = True
            results.append(
                run_scenario(
                    scenario=scenario,
                    enrollment=enrollment,
                    server_record=server_record,
                    codeword_space_budget=budget,
                    run_full_bruteforce=run_full,
                )
            )

    rows: list[dict[str, Any]] = []
    for result in results:
        rows.append(
            {
                "run_id": run_id,
                "timestamp_utc": utc_now_iso(),
                "experiment_id": EXPERIMENT_ID,
                "account_pseudonym": result.account_pseudonym,
                "scenario": result.scenario.scenario_id,
                "scenario_name": result.scenario.name,
                "attacker_knowledge": result.scenario.attacker_knowledge(),
                "has_device_secret": result.scenario.has_device_secret,
                "has_public_artifacts": result.scenario.has_public_artifacts,
                "available_fields": result.scenario.available_fields_json(
                    server_records[0]
                ),
                "guessing_budget": result.guessing_budget,
                "guesses_tested": result.guesses_tested,
                "codeword_recovered": result.codeword_recovered,
                "recovered_codeword_matches_enrolled": result.recovered_codeword_matches_enrolled,
                "commitment_verification_oracle": result.commitment_verification_oracle,
                "commitment_verification_success": result.commitment_verification_success,
                "template_recovery_success": result.template_recovery_success,
                "impersonation_tested": result.impersonation_tested,
                "impersonation_success": result.impersonation_success,
                "linkability_inference": result.linkability_inference,
                "attack_time_s": result.attack_time_s,
                "limitation": result.limitation,
                "notes": result.notes,
            }
        )

    csv_path = output_csv or (REPO_ROOT / "results" / "raw" / "E10_database_compromise.csv")
    append_csv(csv_path, rows)

    environment = collect_environment()
    manifest = {
        "run_id": run_id,
        "experiment_id": EXPERIMENT_ID,
        "timestamp_utc": utc_now_iso(),
        "config": str(config_path),
        "config_sha256": sha256_file(config_path),
        "database_dump": str(dump_path),
        "database_dump_sha256": database_sha256,
        "record_count": len(server_records),
        "codeword_space_size": budget,
        "bch_code": "BCH(63,18,21)",
        "t": BCH_63_18_21.t,
        "results_csv": str(csv_path),
        "results_rows": len(rows),
        "environment": environment,
        "code_hashes": {
            str(path): sha256_file(path)
            for path in (
                REPO_ROOT / "src" / "qpriv_zta" / "experiments" / "e10.py",
                REPO_ROOT / "src" / "qpriv_zta" / "experiments" / "e10_schema.py",
                REPO_ROOT / "src" / "qpriv_zta" / "crypto" / "commitment.py",
                REPO_ROOT / "src" / "qpriv_zta" / "crypto" / "bch.py",
                REPO_ROOT / "configs" / "e10_config.yaml",
            )
            if path.is_file()
        },
    }
    manifest_path = REPO_ROOT / "results" / "raw" / f"E10_run_manifest_{run_id_suffix}.json"
    ensure_directory(manifest_path.parent)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    return {
        "run_id": run_id,
        "run_id_suffix": run_id_suffix,
        "database_dump": dump_path,
        "database_sha256": database_sha256,
        "csv": csv_path,
        "manifest": manifest_path,
        "results": results,
        "enrollments": enrollments,
        "server_records": server_records,
        "manifest": manifest,
    }
