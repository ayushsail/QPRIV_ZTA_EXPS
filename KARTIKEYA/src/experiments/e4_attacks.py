"""Attacker models, helper-data leakage and linkability analysis for E4.

Scope and integrity rules
-------------------------
* The frozen E1 dataset, temporal split, E1/E2 quantizer and E2 BCH
  configuration are reused.  No threshold, template or parameter is refitted
  on validation or test data.
* Attacker models are fitted on auxiliary users' enrolment data only.  A
  target user's test attempts never enter any fitting corpus.
* Scenario A is auxiliary behavioural data only.  Scenario B adds the target's
  public quantizer thresholds (a sensitivity: the implementation keeps them
  local, not server-side).  Scenario C adds one code-offset helper record
  ``P = w XOR c``.  Scenario D adds the commitment ``C`` and server metadata
  without the device secret.  ``D_compromised`` is a separate, explicitly
  labelled device-secret compromise.  Scenario E studies multiple independent
  helper records and same-user/different-user linkability.
* The helper data is treated as public.  The enrolled codeword ``c`` and the
  device secret ``s`` are never placed in an attacker view.  E4 only *measures*
  whether they can be derived; it does not export them.
* No raw timing trace, bit-string template, codeword, device secret or
  commitment value is written to a result file.

The frozen E1 quantizer is degenerate: every enrolled template is all ones
(E2's strict diagnostic is all zeros).  That is a measured property of the
project, not something E4 hides.  It makes several attacker comparisons hit a
ceiling, and it prevents a meaningful empirical demonstration of same-user
linkability from user-specific templates.  The report states this limitation
explicitly instead of substituting a new quantizer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

import numpy as np
import pandas as pd

from ..data_loader import feature_matrix
from ..entropy.guessing_model import (
    ChowLiuModel,
    MarginalModel,
    candidate_rank_map,
    cross_entropy_summary,
    ranks_for_words,
)
from ..entropy.joint_entropy import joint_entropy_summary, words_from_integers
from ..entropy.marginal_entropy import marginal_entropy_summary
from ..entropy.pipeline import Representation
from ..entropy.side_information import build_scenario_model, quantize_with_thresholds
from ..fuzzy.bch_encoder import BCHCode
from ..fuzzy.helper_data import make_helper_record
from ..fuzzy.quantizer import QuantizerSpec, fit_quantizer
from ..metrics import bootstrap_ci
from ..security.commitment import (
    DOMAIN_SEPARATOR,
    commitment_matches,
    reference_commitment,
)

SPLITS = ("enrolment", "validation", "test")
DEFAULT_BUDGETS = (1, 2, 10, 100, 1000, 10000)
E3_COMPARABLE_BUDGETS = (10, 100, 1000, 10000)
FULL_WORD_SPACE = 1 << 31


# --------------------------------------------------------------------------- #
# Attacker view definitions
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class AttackerScenario:
    key: str
    label: str
    available_information: str
    unavailable_information: str
    attacker_assumptions: str
    public_or_server_stored: str
    permitted_attack_methods: str
    baseline: bool
    uses_auxiliary_data: bool = True
    uses_public_quantizer: bool = False
    uses_helper_data: bool = False
    uses_commitment: bool = False
    uses_device_secret: bool = False
    uses_multiple_records: bool = False
    notes: str = ""


ATTACKER_SCENARIOS: dict[str, AttackerScenario] = {
    "A": AttackerScenario(
        key="A",
        label="Auxiliary behavioural data only",
        available_information=(
            "Other users' enrolment timing words and the public algorithm, "
            "feature schema and code parameters."
        ),
        unavailable_information=(
            "Target user's raw attempts, quantizer thresholds, enrolled "
            "template, helper data, codeword, commitment and device secret."
        ),
        attacker_assumptions=(
            "The attacker has a corpus from other enrolled users but no "
            "target-specific value."
        ),
        public_or_server_stored="Auxiliary data is assumed obtainable; no target field is exposed.",
        permitted_attack_methods=(
            "Fit a Chow-Liu / marginal word model on auxiliary users; rank "
            "candidate templates and fresh attempts by model probability."
        ),
        baseline=True,
        notes="E3 S0 baseline reused without modification.",
    ),
    "B": AttackerScenario(
        key="B",
        label="Auxiliary data + public quantizer Q",
        available_information=(
            "Auxiliary users' raw enrolment timings plus the target user's "
            "31 quantizer thresholds Q and the public quantizer rule."
        ),
        unavailable_information=(
            "Target attempts, enrolled template, helper data, codeword, "
            "commitment and device secret."
        ),
        attacker_assumptions=(
            "Q is treated as public. In the current implementation Q is "
            "fitted locally and is not a server-stored field; this scenario is "
            "therefore a sensitivity analysis, not the normal database view."
        ),
        public_or_server_stored="Sensitivity: Q is local in the current design.",
        permitted_attack_methods=(
            "Re-quantize auxiliary raw timings with the target thresholds and "
            "fit a marginal model; rank candidate templates and attempts."
        ),
        baseline=False,
        uses_public_quantizer=True,
        notes="E3 S1 sensitivity reused; must not be described as normally exposed.",
    ),
    "C": AttackerScenario(
        key="C",
        label="Auxiliary data + helper data P",
        available_information=(
            "Auxiliary users' data plus the target's public code-offset helper "
            "record P = w XOR c and the public BCH parameters."
        ),
        unavailable_information=(
            "Target attempts, enrolled codeword c, device secret s and the "
            "commitment value C."
        ),
        attacker_assumptions=(
            "P is public/server-stored helper data. The attacker knows the code "
            "C and therefore knows that the enrolled template lies in the "
            "coset P + C."
        ),
        public_or_server_stored="P is public helper data by construction.",
        permitted_attack_methods=(
            "Enumerate or rank the helper coset; use the auxiliary model to "
            "pick a template; condition a fresh-attempt model on it."
        ),
        baseline=False,
        uses_helper_data=True,
        notes="The attacker does not receive c or s; c is only inferred if the template is known.",
    ),
    "D": AttackerScenario(
        key="D",
        label="Auxiliary data + P + commitment C + server metadata",
        available_information=(
            "Everything in C plus the commitment C and server-stored metadata "
            "(pseudonym, BCH parameters, quantizer name, record count)."
        ),
        unavailable_information=(
            "Target attempts, enrolled codeword c and device secret s."
        ),
        attacker_assumptions=(
            "C is a hiding commitment C = Commit(c, s). Without s the attacker "
            "cannot recompute C for a candidate. No candidate can be verified "
            "against C in this scenario."
        ),
        public_or_server_stored=(
            "C and metadata are server-stored; s is device-held."
        ),
        permitted_attack_methods=(
            "All C methods; C itself is not usable as a verification oracle "
            "because s is unavailable."
        ),
        baseline=False,
        uses_helper_data=True,
        uses_commitment=True,
        notes="Normal database-compromise view. Commitment exposure does not imply s exposure.",
    ),
    "D_compromised": AttackerScenario(
        key="D_compromised",
        label="D + device secret s (separate compromise)",
        available_information=(
            "Everything in D plus the test device secret s."
        ),
        unavailable_information=(
            "The target's fresh test attempts are still held out from fitting; "
            "the attacker may use them only for scoring."
        ),
        attacker_assumptions=(
            "This is a stronger, explicitly labelled compromise: the device "
            "secret is available. It is not the normal database-only attacker."
        ),
        public_or_server_stored=(
            "C and metadata are server-stored; s is compromised from the device."
        ),
        permitted_attack_methods=(
            "Verify each helper-coset candidate against C using s; exact "
            "recovery is possible if the commitment is binding."
        ),
        baseline=False,
        uses_helper_data=True,
        uses_commitment=True,
        uses_device_secret=True,
        notes="Synthetic/test-account compromise scenario; s is never exported.",
    ),
    "E": AttackerScenario(
        key="E",
        label="Multiple independent helper records + public metadata",
        available_information=(
            "Two independent enrolment records per user: P1, P2, their public "
            "BCH parameters, pseudonyms and record counts."
        ),
        unavailable_information=(
            "Codewords c1, c2, device secrets s1, s2, templates and raw traces."
        ),
        attacker_assumptions=(
            "The attacker may compare records. Same-user pairs share the same "
            "underlying template; different-user pairs generally do not."
        ),
        public_or_server_stored="Helper records and public metadata are server-stored.",
        permitted_attack_methods=(
            "Compute P1 XOR P2, its syndrome and Hamming distance; test whether "
            "the XOR is a codeword; fit/evaluate a same-user classifier."
        ),
        baseline=False,
        uses_helper_data=True,
        uses_multiple_records=True,
        notes=(
            "The XOR relationship is tested empirically; it is not assumed to "
            "prove identity."
        ),
    ),
}


def attacker_view_frame() -> pd.DataFrame:
    """One row per documented attacker scenario, safe for export."""
    rows = []
    for scenario in ATTACKER_SCENARIOS.values():
        rows.append(
            {
                "scenario": scenario.key,
                "label": scenario.label,
                "available_information": scenario.available_information,
                "unavailable_information": scenario.unavailable_information,
                "attacker_assumptions": scenario.attacker_assumptions,
                "public_or_server_stored": scenario.public_or_server_stored,
                "permitted_attack_methods": scenario.permitted_attack_methods,
                "baseline": scenario.baseline,
                "uses_auxiliary_data": scenario.uses_auxiliary_data,
                "uses_public_quantizer": scenario.uses_public_quantizer,
                "uses_helper_data": scenario.uses_helper_data,
                "uses_commitment": scenario.uses_commitment,
                "uses_device_secret": scenario.uses_device_secret,
                "uses_multiple_records": scenario.uses_multiple_records,
                "notes": scenario.notes,
            }
        )
    return pd.DataFrame(rows)


# --------------------------------------------------------------------------- #
# Representation and enrolment generation
# --------------------------------------------------------------------------- #
def build_representation_for_spec(
    df: pd.DataFrame,
    feature_names: Sequence[str],
    spec: QuantizerSpec,
) -> Representation:
    """Fit one quantizer specification on enrolment only and build all words.

    This mirrors ``src.entropy.pipeline.build_representation`` but accepts an
    arbitrary documented quantizer spec so E4 can report the strict diagnostic
    as a sensitivity.  The primary E4 analysis always uses the frozen E1 spec.
    """
    features = list(feature_names)
    users = sorted(df["subject_pseudonym"].unique())
    templates: dict[str, np.ndarray] = {}
    thresholds: dict[str, np.ndarray] = {}
    bits: dict[str, dict[str, np.ndarray]] = {}
    raw: dict[str, dict[str, np.ndarray]] = {}
    sessions: dict[str, dict[str, np.ndarray]] = {}
    reps: dict[str, dict[str, np.ndarray]] = {}

    for user in users:
        own = df[df["subject_pseudonym"] == user].copy()
        own = own.sort_values(["sessionIndex", "rep"], kind="stable")
        enrolment = own[own["split"] == "enrolment"]
        X_enrolment = feature_matrix(enrolment, features)
        quantizer = fit_quantizer(X_enrolment, spec)
        templates[user] = quantizer.template
        thresholds[user] = quantizer.thresholds_.copy()
        bits[user] = {}
        raw[user] = {}
        sessions[user] = {}
        reps[user] = {}
        for split in SPLITS:
            part = own[own["split"] == split]
            X = feature_matrix(part, features)
            bits[user][split] = quantizer.transform_bits(X)
            raw[user][split] = X.astype(float, copy=True)
            sessions[user][split] = part["sessionIndex"].to_numpy(dtype=int)
            reps[user][split] = part["rep"].to_numpy(dtype=int)

    return Representation(
        users=users,
        feature_names=features,
        templates=templates,
        thresholds=thresholds,
        bits=bits,
        raw=raw,
        sessions=sessions,
        reps=reps,
    )


def template_snapshot(representation: Representation) -> dict[str, Any]:
    """Descriptive template degeneracy check (no bit-strings exported)."""
    templates = np.vstack(
        [representation.templates[user] for user in representation.users]
    )
    ones = templates.sum(axis=1)
    zeros = templates.shape[1] - ones
    return {
        "n_templates": int(templates.shape[0]),
        "n_bits": int(templates.shape[1]),
        "unique_templates": int(np.unique(templates, axis=0).shape[0]),
        "template_ones_min": int(ones.min()),
        "template_ones_max": int(ones.max()),
        "template_zeros_min": int(zeros.min()),
        "template_zeros_max": int(zeros.max()),
        "all_templates_all_ones": bool(np.all(templates == 1)),
        "all_templates_all_zeros": bool(np.all(templates == 0)),
        "all_templates_constant": bool(np.all(templates == templates[:, [0]])),
    }


@dataclass
class EnrolmentRecord:
    """One in-memory enrolment record.

    ``helper_bits`` is public helper data.  ``codeword``, ``device_secret``,
    ``commitment_hex`` and ``template`` are kept for verification only and are
    never exported or logged.  All sensitive fields use ``repr=False``.
    """

    user: str
    record_index: int
    bch_name: str
    quantizer_name: str
    helper_bits: np.ndarray = field(repr=False)
    codeword: np.ndarray = field(repr=False)
    device_secret: np.ndarray = field(repr=False)
    commitment_hex: str = field(repr=False)
    template: np.ndarray = field(repr=False)

    def public_metadata(self) -> dict[str, Any]:
        """Metadata that is safe to expose to the attacker."""
        return {
            "user_id_pseudonym": self.user,
            "record_index": int(self.record_index),
            "bch_config": self.bch_name,
            "quantizer": self.quantizer_name,
            "n_bits": int(self.helper_bits.size),
        }

    def database_view(self) -> dict[str, Any]:
        """Normal database compromise view: P and C, but no c and no s."""
        return {
            **self.public_metadata(),
            "helper_record_exposed": True,
            "commitment_exposed": True,
            "codeword_available": False,
            "device_secret_available": False,
        }

    def compromised_view(self) -> dict[str, Any]:
        """Explicitly labelled stronger view: s is available."""
        return {
            **self.database_view(),
            "device_secret_available": True,
            "note": "synthetic/test-account compromise only",
        }


def _codeword_rng(seed: int, user_index: int, record_index: int, k: int) -> np.random.Generator:
    return np.random.default_rng(
        int(seed)
        + 100_003 * (user_index + 1)
        + 7_919 * (record_index + 1)
        + 104_729 * (k + 1)
    )


def generate_enrolments(
    representation: Representation,
    code: BCHCode,
    *,
    seed: int,
    n_records: int = 2,
    condition: str = "independent",
    domain_separator: bytes = DOMAIN_SEPARATOR,
    secret_bytes: int = 32,
    max_resample_attempts: int = 10_000,
) -> tuple[dict[tuple[str, int], EnrolmentRecord], dict[str, Any]]:
    """Generate independent code-offset helper records for every user.

    ``condition='independent'`` draws a fresh random message for every record.
    ``condition='distinct'`` is a separate sensitivity that resamples until the
    records for one user have different codewords.  The latter is not the
    primary condition; it exists because the frozen E2 code has ``k=1`` and
    independent draws collide half the time.
    """
    if condition not in ("independent", "distinct"):
        raise ValueError("condition must be 'independent' or 'distinct'")
    if n_records < 1:
        raise ValueError("n_records must be at least 1")
    users = representation.users
    records: dict[tuple[str, int], EnrolmentRecord] = {}
    collisions = 0
    distinct_failures = 0

    for user_index, user in enumerate(users):
        user_codewords: list[np.ndarray] = []
        for record_index in range(n_records):
            rng = _codeword_rng(seed, user_index, record_index, code.k)
            message = rng.integers(0, 2, size=code.k, dtype=np.uint8)
            codeword = code.encode(message)
            if condition == "distinct":
                attempts = 0
                while any(np.array_equal(codeword, previous) for previous in user_codewords):
                    attempts += 1
                    if attempts > max_resample_attempts:
                        distinct_failures += 1
                        raise RuntimeError(
                            f"Could not generate a distinct codeword for {user} "
                            f"with k={code.k} after {max_resample_attempts} attempts"
                        )
                    message = rng.integers(0, 2, size=code.k, dtype=np.uint8)
                    codeword = code.encode(message)
            if any(np.array_equal(codeword, previous) for previous in user_codewords):
                collisions += 1
            user_codewords.append(codeword)

            secret = rng.integers(0, 256, size=int(secret_bytes), dtype=np.uint8)
            commitment_hex = reference_commitment(
                codeword, secret, domain_separator=domain_separator
            )
            template = representation.templates[user]
            helper = make_helper_record(
                template,
                codeword,
                user_id=user,
                bch_name=code.config.name,
                quantizer_name="e4_primary",
            )
            records[(user, record_index)] = EnrolmentRecord(
                user=user,
                record_index=int(record_index),
                bch_name=code.config.name,
                quantizer_name="e4_primary",
                helper_bits=helper.parity_bits.copy(),
                codeword=codeword.copy(),
                device_secret=secret.copy(),
                commitment_hex=commitment_hex,
                template=template.copy(),
            )

    metadata = {
        "n_users": int(len(users)),
        "n_records_per_user": int(n_records),
        "total_records": int(len(records)),
        "condition": condition,
        "codeword_collisions_within_user": int(collisions),
        "distinct_failures": int(distinct_failures),
        "secret_bytes": int(secret_bytes),
        "domain_separator": domain_separator.decode("ascii"),
        "codeword_exported": False,
        "device_secret_exported": False,
        "commitment_value_exported": False,
    }
    return records, metadata


# --------------------------------------------------------------------------- #
# Helper-coset analysis
# --------------------------------------------------------------------------- #
def coset_candidates(
    helper_bits: np.ndarray,
    code: BCHCode,
    *,
    max_bits: int = 16,
) -> np.ndarray:
    """Enumerate the helper coset ``{P XOR c : c in C}``.

    The true enrolled template is guaranteed to be in this set.  The set has
    exactly ``2**k`` elements.  Enumeration is limited to ``2**max_bits``
    candidates; the selected E2 code has ``k=1``, so the set has two words.
    """
    if code.k > int(max_bits):
        raise ValueError(
            f"k={code.k} exceeds max_bits={max_bits}; enumerate a smaller code "
            "or use the analytic coset size instead"
        )
    messages = np.arange(1 << code.k, dtype=np.uint64)
    message_bits = words_from_integers(messages, code.k)
    codewords = code.encode(message_bits)
    helper = np.asarray(helper_bits, dtype=np.uint8).reshape(1, -1)
    if helper.shape[1] != code.n:
        raise ValueError("helper_bits length does not match the code length")
    return np.bitwise_xor(codewords, helper)


def rank_candidates_by_model(
    model: Any, candidates: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    """Sort candidate words by non-increasing model log-probability."""
    components = model.log_prob_components(candidates)
    scores = np.asarray(components, dtype=float).sum(axis=1)
    order = np.argsort(-scores, kind="stable")
    return candidates[order], scores[order]


def rank_of_word(word: np.ndarray, ranked_candidates: np.ndarray) -> float:
    """1-based rank of ``word`` in ``ranked_candidates``; NaN if absent."""
    target = np.asarray(word, dtype=np.uint8).reshape(1, -1)
    matches = np.all(ranked_candidates == target, axis=1)
    if not matches.any():
        return float("nan")
    return float(1 + int(np.argmax(matches)))


def posterior_entropy(scores: np.ndarray) -> tuple[float, np.ndarray]:
    """Entropy in bits of the softmax distribution implied by log-scores."""
    values = np.asarray(scores, dtype=float).reshape(-1)
    if values.size == 0:
        raise ValueError("scores must not be empty")
    shifted = values - np.max(values)
    weights = np.exp2(shifted)
    probabilities = weights / weights.sum()
    nonzero = probabilities > 0.0
    entropy = float(-np.sum(probabilities[nonzero] * np.log2(probabilities[nonzero])))
    return entropy, probabilities


def verify_candidates_against_commitment(
    candidates: np.ndarray,
    record: EnrolmentRecord,
    code: BCHCode,
    *,
    domain_separator: bytes = DOMAIN_SEPARATOR,
) -> list[np.ndarray]:
    """Return candidates whose implied codeword matches the commitment.

    This function requires ``record.device_secret``.  It is only called for the
    explicitly labelled ``D_compromised`` scenario.  The database-only ``D``
    scenario never calls it.
    """
    matches: list[np.ndarray] = []
    for candidate in candidates:
        implied_codeword = np.bitwise_xor(record.helper_bits, candidate)
        if not code.is_codeword(implied_codeword):
            continue
        if commitment_matches(
            record.commitment_hex,
            implied_codeword,
            record.device_secret,
            domain_separator=domain_separator,
        ):
            matches.append(np.asarray(candidate, dtype=np.uint8).copy())
    return matches


# --------------------------------------------------------------------------- #
# Auxiliary corpora and models
# --------------------------------------------------------------------------- #
def auxiliary_corpus(
    representation: Representation,
    target_user: str,
    *,
    split: str = "enrolment",
) -> dict[str, Any]:
    """Return auxiliary users' data, proven to exclude the target user."""
    if target_user not in representation.users:
        raise ValueError(f"Unknown target user: {target_user}")
    others = [user for user in representation.users if user != target_user]
    if not others:
        raise ValueError("At least one auxiliary user is required")
    bits = np.vstack([representation.bits[user][split] for user in others])
    raw = np.vstack([representation.raw[user][split] for user in others])
    templates = np.vstack([representation.templates[user] for user in others])
    counts = [representation.bits[user][split].shape[0] for user in others]
    template_rows = np.repeat(templates, counts, axis=0)
    if target_user in others:
        raise AssertionError("Target user leaked into the auxiliary corpus")
    return {
        "users": others,
        "bits": bits,
        "raw": raw,
        "templates": templates,
        "template_rows": template_rows,
        "target_test_attempts_used_in_fit": 0,
    }


def fit_baseline_models(
    representation: Representation,
    target_user: str,
    *,
    smoothing: float,
) -> tuple[ChowLiuModel, ChowLiuModel, dict[str, Any]]:
    """Fit the E3 S0 auxiliary-only template and attempt models."""
    aux = auxiliary_corpus(representation, target_user)
    template_model = ChowLiuModel.fit(
        aux["templates"], smoothing=smoothing, name="E4_A_template"
    )
    attempt_model = ChowLiuModel.fit(
        aux["bits"], smoothing=smoothing, name="E4_A_attempt"
    )
    metadata = {
        "aux_users": int(len(aux["users"])),
        "aux_templates": int(aux["templates"].shape[0]),
        "aux_attempts": int(aux["bits"].shape[0]),
        "target_test_attempts_used_in_fit": 0,
        "model": "chow_liu",
    }
    return template_model, attempt_model, metadata


def fit_public_quantizer_model(
    representation: Representation,
    target_user: str,
    *,
    smoothing: float,
) -> tuple[MarginalModel, dict[str, Any]]:
    """E3 S1 sensitivity: auxiliary timings re-quantized with target Q."""
    aux = auxiliary_corpus(representation, target_user)
    under_target = quantize_with_thresholds(
        aux["raw"], representation.thresholds[target_user]
    )
    model = MarginalModel.fit(
        under_target, smoothing=smoothing, name="E4_B_public_quantizer"
    )
    metadata = {
        "aux_users": int(len(aux["users"])),
        "aux_attempts": int(under_target.shape[0]),
        "target_test_attempts_used_in_fit": 0,
        "model": "marginal_under_target_thresholds",
    }
    return model, metadata


def fit_template_conditional_model(
    representation: Representation,
    target_user: str,
    target_template: np.ndarray,
    *,
    smoothing: float,
) -> MarginalModel:
    """Fresh-attempt model conditioned on a candidate enrolled template.

    Reuses E3's S3 construction: per-bit P(attempt bit = 1 | template bit) is
    estimated from auxiliary users only.  No target test attempt is used.
    """
    aux = auxiliary_corpus(representation, target_user)
    model = build_scenario_model(
        "S3_target_template",
        target_kind="attempt",
        aux_bits=aux["bits"],
        aux_templates=aux["template_rows"],
        target_template=target_template,
        smoothing=smoothing,
    )
    return model


# --------------------------------------------------------------------------- #
# Per-user scenario evaluation
# --------------------------------------------------------------------------- #
def _attempt_metrics(
    candidates: np.ndarray,
    scores: np.ndarray,
    true_attempts: np.ndarray,
    budgets: Sequence[int],
) -> dict[str, Any]:
    rank_map = candidate_rank_map(candidates)
    ranks = ranks_for_words(true_attempts, rank_map)
    found = np.isfinite(ranks)
    confidences = np.full(ranks.shape, np.nan, dtype=float)
    if found.any():
        indices = ranks[found].astype(int) - 1
        confidences[found] = np.exp2(scores[indices])
    top1 = candidates[0]
    top1_hamming = float(
        np.mean(np.count_nonzero(top1 != true_attempts, axis=1))
    )
    result: dict[str, Any] = {
        "n_target": int(ranks.size),
        "n_found": int(found.sum()),
        "found_rate": float(found.mean()),
        "rank1_rate": float(np.mean(ranks == 1)),
        "mean_rank_found": float(ranks[found].mean()) if found.any() else float("nan"),
        "median_rank_found": float(np.median(ranks[found])) if found.any() else float("nan"),
        "min_rank_found": float(ranks[found].min()) if found.any() else float("nan"),
        "max_rank_found": float(ranks[found].max()) if found.any() else float("nan"),
        "top1_confidence": float(np.exp2(scores[0])),
        "mean_matched_confidence": (
            float(confidences[found].mean()) if found.any() else float("nan")
        ),
        "top1_hamming": top1_hamming,
        "ranks": ranks,
        "confidences": confidences,
    }
    for budget in budgets:
        budget = int(budget)
        successes = int(np.sum(found & (ranks <= budget)))
        result[f"success_at_{budget}"] = successes
        result[f"success_rate_at_{budget}"] = float(successes / ranks.size)
    return result


def _attempt_row_fields(metrics: Mapping[str, Any]) -> dict[str, Any]:
    """Drop the per-attempt arrays before a metric dict becomes a CSV row."""
    return {
        key: value
        for key, value in metrics.items()
        if key not in ("ranks", "confidences")
    }


def _template_metrics(
    candidates: np.ndarray,
    scores: np.ndarray,
    true_template: np.ndarray,
    budgets: Sequence[int],
    *,
    candidate_set_size: int,
) -> dict[str, Any]:
    rank = rank_of_word(true_template, candidates)
    top1 = candidates[0]
    hamming = int(np.count_nonzero(top1 != true_template))
    entropy, probabilities = posterior_entropy(scores)
    true_probability = float("nan")
    if np.isfinite(rank):
        true_probability = float(probabilities[int(rank) - 1])
    result: dict[str, Any] = {
        "n_target": 1,
        "n_found": int(np.isfinite(rank)),
        "found_rate": float(np.isfinite(rank)),
        "rank1_rate": float(rank == 1),
        "rank": rank,
        "mean_rank_found": rank,
        "median_rank_found": rank,
        "min_rank_found": rank,
        "max_rank_found": rank,
        "top1_confidence": float(np.exp2(scores[0])),
        "mean_matched_confidence": float(np.exp2(scores[int(rank) - 1])) if np.isfinite(rank) else float("nan"),
        "top1_hamming": hamming,
        "template_hamming": hamming,
        "candidate_set_size": int(candidate_set_size),
        "posterior_entropy_bits": entropy,
        "posterior_prob_true": true_probability,
    }
    for budget in budgets:
        budget = int(budget)
        success = int(np.isfinite(rank) and rank <= budget)
        result[f"success_at_{budget}"] = success
        result[f"success_rate_at_{budget}"] = float(success)
    return result


def _unconstrained_scenario_rows(
    *,
    scenario: str,
    representation: Representation,
    user: str,
    template_model: Any,
    attempt_model: Any,
    budgets: Sequence[int],
    max_budget: int,
    metadata: Mapping[str, Any],
    run_id: str,
    timestamp: str,
    bch_name: str,
    quantizer_name: str,
    n_records: int,
    record_index: int,
    notes: str,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    """Evaluate A or B: no helper-coset constraint."""
    true_template = representation.templates[user]
    true_attempts = representation.bits[user]["test"]

    template_candidates, template_scores = template_model.top_candidates(max_budget)
    template = _template_metrics(
        template_candidates,
        template_scores,
        true_template,
        budgets,
        candidate_set_size=FULL_WORD_SPACE,
    )
    attempt_candidates, attempt_scores = attempt_model.top_candidates(max_budget)
    attempt = _attempt_metrics(
        attempt_candidates, attempt_scores, true_attempts, budgets
    )

    base = {
        "run_id": run_id,
        "timestamp": timestamp,
        "experiment_id": "E4",
        "scenario": scenario,
        "bch_config": bch_name,
        "quantizer": quantizer_name,
        "user_id_pseudonym": user,
        "n_records": int(n_records),
        "record_index": int(record_index),
        "attempt_candidate_budget": int(max_budget),
        "model": metadata.get("model", "unknown"),
        "aux_users": int(metadata.get("aux_users", 0)),
        "aux_attempts": int(metadata.get("aux_attempts", 0)),
        "target_test_attempts_used_in_fit": 0,
        "notes": notes,
    }
    template_row = {
        **base,
        "target_kind": "template",
        **template,
        "bch_word_recovered": np.nan,
        "commitment_verifiable": False,
        "commitment_verified_count": 0,
        "commitment_recovery_correct": np.nan,
    }
    attempt_row = {
        **base,
        "target_kind": "attempt",
        **_attempt_row_fields(attempt),
        "candidate_set_size": FULL_WORD_SPACE,
        "template_hamming": np.nan,
        "posterior_entropy_bits": np.nan,
        "posterior_prob_true": np.nan,
        "bch_word_recovered": np.nan,
        "commitment_verifiable": False,
        "commitment_verified_count": 0,
        "commitment_recovery_correct": np.nan,
    }
    return [template_row, attempt_row], template, attempt


def evaluate_user_scenarios(
    *,
    representation: Representation,
    user: str,
    code: BCHCode,
    record0: EnrolmentRecord,
    record1: EnrolmentRecord | None,
    budgets: Sequence[int],
    max_budget: int,
    smoothing: float,
    max_coset_bits: int,
    run_id: str,
    timestamp: str,
    n_records: int,
    quantizer_name: str,
    domain_separator: bytes = DOMAIN_SEPARATOR,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Evaluate scenarios A, B, C, D and D_compromised for one user.

    Returns ``(user_rows, entropy_row, raw_attempt_rows)``.  The raw attempt
    rows contain ranks and success flags only; no bit-string is exported.
    """
    true_template = representation.templates[user]
    true_attempts = representation.bits[user]["test"]
    sessions = representation.sessions[user]["test"]
    reps = representation.reps[user]["test"]
    user_rows: list[dict[str, Any]] = []
    raw_attempt_rows: list[dict[str, Any]] = []

    # ---------------------------------------------------------------- A / B
    a_template_model, a_attempt_model, a_metadata = fit_baseline_models(
        representation, user, smoothing=smoothing
    )
    rows_a, template_a, attempt_a = _unconstrained_scenario_rows(
        scenario="A",
        representation=representation,
        user=user,
        template_model=a_template_model,
        attempt_model=a_attempt_model,
        budgets=budgets,
        max_budget=max_budget,
        metadata=a_metadata,
        run_id=run_id,
        timestamp=timestamp,
        bch_name=code.config.name,
        quantizer_name=quantizer_name,
        n_records=n_records,
        record_index=0,
        notes="Auxiliary users' enrolment data only; no target-specific value.",
    )
    user_rows.extend(rows_a)
    raw_attempt_rows.extend(
        _raw_attempt_rows(
            scenario="A",
            user=user,
            attempt=attempt_a,
            sessions=sessions,
            reps=reps,
            candidate_set_size=FULL_WORD_SPACE,
            template_hamming=float("nan"),
            run_id=run_id,
            timestamp=timestamp,
            bch_name=code.config.name,
            quantizer_name=quantizer_name,
            n_records=n_records,
            record_index=0,
        )
    )

    b_model, b_metadata = fit_public_quantizer_model(
        representation, user, smoothing=smoothing
    )
    rows_b, template_b, attempt_b = _unconstrained_scenario_rows(
        scenario="B",
        representation=representation,
        user=user,
        template_model=b_model,
        attempt_model=b_model,
        budgets=budgets,
        max_budget=max_budget,
        metadata=b_metadata,
        run_id=run_id,
        timestamp=timestamp,
        bch_name=code.config.name,
        quantizer_name=quantizer_name,
        n_records=n_records,
        record_index=0,
        notes=(
            "Sensitivity: target public quantizer thresholds. Q is local in "
            "the current implementation and is not normally server-exposed."
        ),
    )
    user_rows.extend(rows_b)
    raw_attempt_rows.extend(
        _raw_attempt_rows(
            scenario="B",
            user=user,
            attempt=attempt_b,
            sessions=sessions,
            reps=reps,
            candidate_set_size=FULL_WORD_SPACE,
            template_hamming=float("nan"),
            run_id=run_id,
            timestamp=timestamp,
            bch_name=code.config.name,
            quantizer_name=quantizer_name,
            n_records=n_records,
            record_index=0,
        )
    )

    # ------------------------------------------------------------- helper C
    coset = coset_candidates(
        record0.helper_bits, code, max_bits=max_coset_bits
    )
    if not np.isfinite(rank_of_word(true_template, coset)):
        raise RuntimeError(
            f"True template for {user} is not in the helper coset; "
            "helper data and template are inconsistent"
        )
    c_ranked, c_scores = rank_candidates_by_model(a_template_model, coset)
    c_template = _template_metrics(
        c_ranked,
        c_scores,
        true_template,
        budgets,
        candidate_set_size=coset.shape[0],
    )
    c_top1 = c_ranked[0]
    c_bch_recovered = bool(
        np.array_equal(
            np.bitwise_xor(record0.helper_bits, c_top1), record0.codeword
        )
    )
    c_template_model = fit_template_conditional_model(
        representation, user, c_top1, smoothing=smoothing
    )
    c_attempt_candidates, c_attempt_scores = c_template_model.top_candidates(
        max_budget
    )
    c_attempt = _attempt_metrics(
        c_attempt_candidates, c_attempt_scores, true_attempts, budgets
    )
    base_c = {
        "run_id": run_id,
        "timestamp": timestamp,
        "experiment_id": "E4",
        "scenario": "C",
        "bch_config": code.config.name,
        "quantizer": quantizer_name,
        "user_id_pseudonym": user,
        "n_records": int(n_records),
        "record_index": 0,
        "attempt_candidate_budget": int(max_budget),
        "model": "helper_coset + auxiliary_chow_liu",
        "aux_users": int(a_metadata["aux_users"]),
        "aux_attempts": int(a_metadata["aux_attempts"]),
        "target_test_attempts_used_in_fit": 0,
        "notes": (
            "One helper record P. Enrolled template constrained to P + C; "
            "c and s are not supplied to the attacker."
        ),
    }
    user_rows.append(
        {
            **base_c,
            "target_kind": "template",
            **c_template,
            "bch_word_recovered": c_bch_recovered,
            "commitment_verifiable": False,
            "commitment_verified_count": 0,
            "commitment_recovery_correct": np.nan,
        }
    )
    user_rows.append(
        {
            **base_c,
            "target_kind": "attempt",
            **_attempt_row_fields(c_attempt),
            "candidate_set_size": int(coset.shape[0]),
            "template_hamming": int(np.count_nonzero(c_top1 != true_template)),
            "posterior_entropy_bits": c_template["posterior_entropy_bits"],
            "posterior_prob_true": c_template["posterior_prob_true"],
            "bch_word_recovered": c_bch_recovered,
            "commitment_verifiable": False,
            "commitment_verified_count": 0,
            "commitment_recovery_correct": np.nan,
        }
    )
    raw_attempt_rows.extend(
        _raw_attempt_rows(
            scenario="C",
            user=user,
            attempt=c_attempt,
            sessions=sessions,
            reps=reps,
            candidate_set_size=int(coset.shape[0]),
            template_hamming=int(np.count_nonzero(c_top1 != true_template)),
            run_id=run_id,
            timestamp=timestamp,
            bch_name=code.config.name,
            quantizer_name=quantizer_name,
            n_records=n_records,
            record_index=0,
        )
    )

    # ------------------------------------------------------ commitment D
    # Normal database view: C is exposed but s is unavailable.  The attacker
    # cannot verify any candidate, so the inference result is exactly C.
    base_d = {**base_c, "scenario": "D", "notes": (
        "P + commitment C + metadata; device secret s unavailable. "
        "C cannot be used as a verification oracle without s."
    )}
    user_rows.append(
        {
            **base_d,
            "target_kind": "template",
            **c_template,
            "bch_word_recovered": c_bch_recovered,
            "commitment_verifiable": False,
            "commitment_verified_count": 0,
            "commitment_recovery_correct": np.nan,
        }
    )
    user_rows.append(
        {
            **base_d,
            "target_kind": "attempt",
            **_attempt_row_fields(c_attempt),
            "candidate_set_size": int(coset.shape[0]),
            "template_hamming": int(np.count_nonzero(c_top1 != true_template)),
            "posterior_entropy_bits": c_template["posterior_entropy_bits"],
            "posterior_prob_true": c_template["posterior_prob_true"],
            "bch_word_recovered": c_bch_recovered,
            "commitment_verifiable": False,
            "commitment_verified_count": 0,
            "commitment_recovery_correct": np.nan,
        }
    )
    raw_attempt_rows.extend(
        _raw_attempt_rows(
            scenario="D",
            user=user,
            attempt=c_attempt,
            sessions=sessions,
            reps=reps,
            candidate_set_size=int(coset.shape[0]),
            template_hamming=int(np.count_nonzero(c_top1 != true_template)),
            run_id=run_id,
            timestamp=timestamp,
            bch_name=code.config.name,
            quantizer_name=quantizer_name,
            n_records=n_records,
            record_index=0,
        )
    )

    # ------------------------------------------- commitment D_compromised
    matches = verify_candidates_against_commitment(
        coset, record0, code, domain_separator=domain_separator
    )
    if len(matches) == 1:
        d_top1 = matches[0]
        d_rank = rank_of_word(true_template, np.vstack([d_top1]))
        d_template = _template_metrics(
            np.vstack([d_top1]),
            np.array([0.0]),
            true_template,
            budgets,
            candidate_set_size=1,
        )
        d_template["posterior_entropy_bits"] = 0.0
        d_template["posterior_prob_true"] = 1.0
    else:
        # Ambiguous or missing commitment match: fall back to the C ranking.
        d_top1 = c_top1
        d_template = dict(c_template)
        d_rank = c_template["rank"]
    d_template_model = fit_template_conditional_model(
        representation, user, d_top1, smoothing=smoothing
    )
    d_attempt_candidates, d_attempt_scores = d_template_model.top_candidates(
        max_budget
    )
    d_attempt = _attempt_metrics(
        d_attempt_candidates, d_attempt_scores, true_attempts, budgets
    )
    d_bch_recovered = bool(
        np.array_equal(
            np.bitwise_xor(record0.helper_bits, d_top1), record0.codeword
        )
    )
    base_dc = {
        **base_c,
        "scenario": "D_compromised",
        "notes": (
            "Separate device-secret compromise: s is supplied to the attacker. "
            "Not the normal database-only view; s is never exported."
        ),
    }
    user_rows.append(
        {
            **base_dc,
            "target_kind": "template",
            **d_template,
            "bch_word_recovered": d_bch_recovered,
            "commitment_verifiable": True,
            "commitment_verified_count": int(len(matches)),
            "commitment_recovery_correct": bool(
                len(matches) == 1 and np.array_equal(matches[0], true_template)
            ),
        }
    )
    user_rows.append(
        {
            **base_dc,
            "target_kind": "attempt",
            **_attempt_row_fields(d_attempt),
            "candidate_set_size": 1 if len(matches) == 1 else int(coset.shape[0]),
            "template_hamming": int(np.count_nonzero(d_top1 != true_template)),
            "posterior_entropy_bits": d_template["posterior_entropy_bits"],
            "posterior_prob_true": d_template["posterior_prob_true"],
            "bch_word_recovered": d_bch_recovered,
            "commitment_verifiable": True,
            "commitment_verified_count": int(len(matches)),
            "commitment_recovery_correct": bool(
                len(matches) == 1 and np.array_equal(matches[0], true_template)
            ),
        }
    )
    raw_attempt_rows.extend(
        _raw_attempt_rows(
            scenario="D_compromised",
            user=user,
            attempt=d_attempt,
            sessions=sessions,
            reps=reps,
            candidate_set_size=1 if len(matches) == 1 else int(coset.shape[0]),
            template_hamming=int(np.count_nonzero(d_top1 != true_template)),
            run_id=run_id,
            timestamp=timestamp,
            bch_name=code.config.name,
            quantizer_name=quantizer_name,
            n_records=n_records,
            record_index=0,
        )
    )

    # --------------------------------------------------------- entropy row
    marginal = marginal_entropy_summary(true_attempts)
    joint = joint_entropy_summary(true_attempts, bootstrap_resamples=0)
    baseline_ce = cross_entropy_summary(a_attempt_model, true_attempts)
    helper_ce = cross_entropy_summary(c_template_model, true_attempts)
    compromised_ce = cross_entropy_summary(d_template_model, true_attempts)
    entropy_row = {
        "user_id_pseudonym": user,
        "bch_config": code.config.name,
        "quantizer": quantizer_name,
        "n_records": int(n_records),
        "candidate_set_size": int(coset.shape[0]),
        "structural_remaining_template_min_entropy_upper_bound_bits": float(
            code.k
        ),
        "structural_remaining_template_min_entropy_after_s_bits": 0.0,
        "baseline_marginal_min_entropy_mean_bits": float(
            marginal["min_entropy_bits"].mean()
        ),
        "baseline_sum_marginal_min_entropy_bits_descriptive": float(
            marginal["min_entropy_bits"].sum()
        ),
        "baseline_joint_plugin_shannon_bits": float(
            joint["plugin_shannon_bits"]
        ),
        "baseline_joint_plugin_min_entropy_bits": float(
            joint["plugin_min_entropy_bits"]
        ),
        "baseline_auxiliary_cross_entropy_bits": float(
            baseline_ce["joint_word_cross_entropy_bits"]
        ),
        "helper_exposed_cross_entropy_bits": float(
            helper_ce["joint_word_cross_entropy_bits"]
        ),
        "commitment_compromised_cross_entropy_bits": float(
            compromised_ce["joint_word_cross_entropy_bits"]
        ),
        "helper_posterior_entropy_bits": float(
            c_template["posterior_entropy_bits"]
        ),
        "helper_posterior_prob_true": float(
            c_template["posterior_prob_true"]
        ),
        "template_rank": float(c_template["rank"]),
        "template_rank1": bool(c_template["rank"] == 1),
        "template_hamming": int(np.count_nonzero(c_top1 != true_template)),
        "bch_word_recovered": c_bch_recovered,
        "commitment_verified_count": int(len(matches)),
        "commitment_recovery_correct": bool(
            len(matches) == 1 and np.array_equal(matches[0], true_template)
        ),
    }
    return user_rows, entropy_row, raw_attempt_rows


def _raw_attempt_rows(
    *,
    scenario: str,
    user: str,
    attempt: Mapping[str, Any],
    sessions: np.ndarray,
    reps: np.ndarray,
    candidate_set_size: int,
    template_hamming: int | float,
    run_id: str,
    timestamp: str,
    bch_name: str,
    quantizer_name: str,
    n_records: int,
    record_index: int,
) -> list[dict[str, Any]]:
    """Per-attempt raw rows for the guessing-scores CSV (no bit-strings)."""
    ranks = np.asarray(attempt["ranks"], dtype=float)
    confidences = np.asarray(attempt["confidences"], dtype=float)
    rows: list[dict[str, Any]] = []
    for index, rank in enumerate(ranks):
        found = bool(np.isfinite(rank))
        row: dict[str, Any] = {
            "run_id": run_id,
            "timestamp": timestamp,
            "experiment_id": "E4",
            "scenario": scenario,
            "target_kind": "attempt",
            "user_id_pseudonym": user,
            "bch_config": bch_name,
            "quantizer": quantizer_name,
            "n_records": int(n_records),
            "record_index": int(record_index),
            "attempt_index": int(index),
            "session_id": int(sessions[index]),
            "rep": int(reps[index]),
            "true_word_rank": float(rank) if found else np.nan,
            "found": int(found),
            "matched_confidence": (
                float(confidences[index]) if found else np.nan
            ),
            "top1_confidence": float(attempt["top1_confidence"]),
            "top1_hamming": float(attempt["top1_hamming"]),
            "candidate_set_size": int(candidate_set_size),
            "template_hamming": (
                float(template_hamming)
                if isinstance(template_hamming, float)
                else int(template_hamming)
            ),
            "notes": (
                "Rank and success flags only; the true word and candidate "
                "bit-strings are not exported."
            ),
        }
        for budget in DEFAULT_BUDGETS:
            key = f"success_at_{int(budget)}"
            if key in attempt:
                row[key] = int(attempt[key]) if budget == 1 else np.nan
        rows.append(row)
    # The per-attempt success flags need the actual rank; fill them directly.
    for row, rank in zip(rows, ranks):
        for budget in DEFAULT_BUDGETS:
            row[f"success_at_{int(budget)}"] = int(
                np.isfinite(rank) and rank <= int(budget)
            )
    return rows


# --------------------------------------------------------------------------- #
# Aggregation
# --------------------------------------------------------------------------- #
SUCCESS_COLUMNS = [f"success_at_{int(budget)}" for budget in DEFAULT_BUDGETS]
RATE_COLUMNS = [f"success_rate_at_{int(budget)}" for budget in DEFAULT_BUDGETS]


def aggregate_scenario_rows(
    user_rows: pd.DataFrame,
    *,
    n_resamples: int,
    confidence: float,
    seed: int,
) -> pd.DataFrame:
    """Aggregate per-user scenario rows with user-level bootstrap CIs."""
    rows: list[dict[str, Any]] = []
    for (scenario, target_kind), group in user_rows.groupby(
        ["scenario", "target_kind"], observed=True, sort=False
    ):
        # Use the A row for the same target kind as the reference.
        reference = user_rows[
            (user_rows["scenario"] == "A")
            & (user_rows["target_kind"] == target_kind)
        ].set_index("user_id_pseudonym")
        for budget in DEFAULT_BUDGETS:
            rate_column = f"success_rate_at_{int(budget)}"
            values = group[rate_column].to_numpy(dtype=float)
            interval = bootstrap_ci(
                values,
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed + int(budget),
            )
            if target_kind == "template":
                successes = int(group[f"success_at_{int(budget)}"].sum())
                attempts = int(len(group))
                pooled_rate = successes / attempts if attempts else float("nan")
            else:
                successes = int(group[f"success_at_{int(budget)}"].sum())
                attempts = int(group["n_target"].sum())
                pooled_rate = successes / attempts if attempts else float("nan")
            deltas = []
            for user in group["user_id_pseudonym"]:
                if user in reference.index:
                    deltas.append(
                        float(group.loc[group["user_id_pseudonym"] == user, rate_column].iloc[0])
                        - float(reference.loc[user, rate_column])
                    )
            delta_interval = (
                bootstrap_ci(
                    deltas,
                    n_resamples=n_resamples,
                    confidence=confidence,
                    seed=seed + 1000 + int(budget),
                )
                if deltas
                else {"mean": float("nan"), "ci_low": float("nan"), "ci_high": float("nan")}
            )
            rows.append(
                {
                    "scenario": scenario,
                    "target_kind": target_kind,
                    "budget": int(budget),
                    "n_users": int(len(group)),
                    "n_target": attempts,
                    "successes": successes,
                    "pooled_success_rate": float(pooled_rate),
                    "mean_user_success_rate": interval["mean"],
                    "ci_low": interval["ci_low"],
                    "ci_high": interval["ci_high"],
                    "min_user_success_rate": float(np.min(values)),
                    "median_user_success_rate": float(np.median(values)),
                    "max_user_success_rate": float(np.max(values)),
                    "delta_vs_A_mean": delta_interval["mean"],
                    "delta_vs_A_ci_low": delta_interval["ci_low"],
                    "delta_vs_A_ci_high": delta_interval["ci_high"],
                    "bootstrap_resamples": int(n_resamples),
                    "confidence": float(confidence),
                }
            )

        # Non-budget summary rows.
        summary_metrics = (
            "found_rate",
            "rank1_rate",
            "mean_rank_found",
            "median_rank_found",
            "top1_confidence",
            "mean_matched_confidence",
            "top1_hamming",
            "template_hamming",
            "candidate_set_size",
            "posterior_entropy_bits",
            "posterior_prob_true",
            "bch_word_recovered",
            "commitment_verified_count",
            "commitment_recovery_correct",
        )
        for metric in summary_metrics:
            if metric not in group.columns:
                continue
            values = group[metric].to_numpy(dtype=float)
            finite = np.isfinite(values)
            if not finite.any():
                continue
            interval = bootstrap_ci(
                values[finite],
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed + 2000 + len(metric),
            )
            rows.append(
                {
                    "scenario": scenario,
                    "target_kind": target_kind,
                    "budget": -1,
                    "metric": metric,
                    "n_users": int(finite.sum()),
                    "mean": interval["mean"],
                    "ci_low": interval["ci_low"],
                    "ci_high": interval["ci_high"],
                    "min_user": float(values[finite].min()),
                    "median_user": float(np.median(values[finite])),
                    "max_user": float(values[finite].max()),
                    "bootstrap_resamples": int(n_resamples),
                    "confidence": float(confidence),
                }
            )
    return pd.DataFrame(rows)


def scenario_headline_table(aggregate: pd.DataFrame) -> pd.DataFrame:
    """Compact scenario comparison at the E3-comparable budgets."""
    rows: list[dict[str, Any]] = []
    for (scenario, target_kind), group in aggregate.groupby(
        ["scenario", "target_kind"], observed=True, sort=False
    ):
        row: dict[str, Any] = {
            "scenario": scenario,
            "target_kind": target_kind,
            "n_users": int(group["n_users"].max()),
        }
        for budget in (1, 2) + E3_COMPARABLE_BUDGETS:
            budget_rows = group[group["budget"] == budget]
            if budget_rows.empty:
                continue
            row[f"success_at_{budget}"] = float(
                budget_rows["pooled_success_rate"].iloc[0]
            )
            row[f"success_at_{budget}_ci_low"] = float(
                budget_rows["ci_low"].iloc[0]
            )
            row[f"success_at_{budget}_ci_high"] = float(
                budget_rows["ci_high"].iloc[0]
            )
        for metric in (
            "rank1_rate",
            "mean_rank_found",
            "template_hamming",
            "top1_hamming",
            "candidate_set_size",
            "posterior_entropy_bits",
            "bch_word_recovered",
            "commitment_verified_count",
            "commitment_recovery_correct",
        ):
            metric_rows = group[(group["budget"] == -1) & (group["metric"] == metric)]
            if not metric_rows.empty:
                row[metric] = float(metric_rows["mean"].iloc[0])
                row[f"{metric}_ci_low"] = float(metric_rows["ci_low"].iloc[0])
                row[f"{metric}_ci_high"] = float(metric_rows["ci_high"].iloc[0])
        rows.append(row)
    return pd.DataFrame(rows)


# --------------------------------------------------------------------------- #
# Linkability
# --------------------------------------------------------------------------- #
def build_record_pairs(
    records: Mapping[tuple[str, int], EnrolmentRecord],
    users: Sequence[str],
    *,
    n_records: int = 2,
) -> pd.DataFrame:
    """Build same-user and different-user record pairs.

    Positive pairs are the two independent records of one user.  Negative
    pairs are all unordered pairs of records from different users.  No
    ``(u, u)`` pair is ever labelled negative.
    """
    if n_records < 2:
        raise ValueError("Linkability requires at least two records per user")
    rows: list[dict[str, Any]] = []
    for user in users:
        for record_index in range(n_records):
            if (user, record_index) not in records:
                raise KeyError(f"Missing record {user}/{record_index}")
        rows.append(
            {
                "user_a": user,
                "record_a": 0,
                "user_b": user,
                "record_b": 1,
                "same_user": 1,
            }
        )
    for index_a, user_a in enumerate(users):
        for user_b in users[index_a + 1 :]:
            for record_a in range(n_records):
                for record_b in range(n_records):
                    rows.append(
                        {
                            "user_a": user_a,
                            "record_a": record_a,
                            "user_b": user_b,
                            "record_b": record_b,
                            "same_user": 0,
                        }
                    )
    frame = pd.DataFrame(rows)
    if ((frame["user_a"] == frame["user_b"]) & (frame["same_user"] == 0)).any():
        raise AssertionError("A same-user pair was labelled negative")
    if ((frame["user_a"] != frame["user_b"]) & (frame["same_user"] == 1)).any():
        raise AssertionError("A different-user pair was labelled positive")
    return frame


def add_pair_features(
    pairs: pd.DataFrame,
    records: Mapping[tuple[str, int], EnrolmentRecord],
    code: BCHCode,
) -> pd.DataFrame:
    """Attach helper-derived linkability features to each record pair."""
    rows: list[dict[str, Any]] = []
    for _, pair in pairs.iterrows():
        record_a = records[(str(pair["user_a"]), int(pair["record_a"]))]
        record_b = records[(str(pair["user_b"]), int(pair["record_b"]))]
        xor = np.bitwise_xor(record_a.helper_bits, record_b.helper_bits)
        syndrome_int = int(code.syndromes(xor.reshape(1, -1))[0])
        xor_is_codeword = bool(code.is_codeword(xor))
        hamming = int(np.count_nonzero(record_a.helper_bits != record_b.helper_bits))
        rows.append(
            {
                "user_a": record_a.user,
                "record_a": int(record_a.record_index),
                "user_b": record_b.user,
                "record_b": int(record_b.record_index),
                "same_user": int(pair["same_user"]),
                "syndrome_int": syndrome_int,
                "syndrome_zero": int(syndrome_int == 0),
                "xor_is_codeword": int(xor_is_codeword),
                "hamming_p1_p2": hamming,
                "bit_agreement": float(1.0 - hamming / code.n),
                "link_score": float(syndrome_int == 0),
                "link_score_negative_syndrome": float(-syndrome_int),
                "codeword_collision": int(
                    np.array_equal(record_a.codeword, record_b.codeword)
                ),
            }
        )
    return pd.DataFrame(rows)


def _binary_linkability_metrics(
    labels: np.ndarray,
    scores: np.ndarray,
    *,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Confusion matrix and rates for a same-user score."""
    y = np.asarray(labels, dtype=int).reshape(-1)
    s = np.asarray(scores, dtype=float).reshape(-1)
    if y.shape != s.shape:
        raise ValueError("labels and scores must have the same length")
    if not np.isin(y, (0, 1)).all():
        raise ValueError("labels must be 0/1")
    predicted = s >= float(threshold)
    same = y == 1
    different = y == 0
    tp = int(np.sum(predicted & same))
    fn = int(np.sum(~predicted & same))
    fp = int(np.sum(predicted & different))
    tn = int(np.sum(~predicted & different))
    tpr = tp / (tp + fn) if (tp + fn) else float("nan")
    fpr = fp / (fp + tn) if (fp + tn) else float("nan")
    accuracy = (tp + tn) / y.size if y.size else float("nan")
    balanced = (tpr + (1.0 - fpr)) / 2.0 if np.isfinite(tpr) and np.isfinite(fpr) else float("nan")
    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    f1 = (
        2.0 * precision * tpr / (precision + tpr)
        if np.isfinite(precision) and np.isfinite(tpr) and (precision + tpr) > 0
        else float("nan")
    )
    auc = 0.5
    if y.size and np.unique(s).size > 1 and np.unique(y).size > 1:
        # Rank-based AUC without requiring sklearn at call sites.
        order = np.argsort(s, kind="stable")
        ranks = np.empty(s.size, dtype=float)
        ranks[order] = np.arange(1, s.size + 1, dtype=float)
        # Average ties.
        unique, inverse, counts = np.unique(s, return_inverse=True, return_counts=True)
        if np.any(counts > 1):
            for value_index, count in enumerate(counts):
                if count > 1:
                    mask = inverse == value_index
                    ranks[mask] = ranks[mask].mean()
        n_pos = int(same.sum())
        n_neg = int(different.sum())
        auc = float(
            (ranks[same].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)
        )
    return {
        "n_pairs": int(y.size),
        "n_same": int(same.sum()),
        "n_different": int(different.sum()),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "tpr": float(tpr),
        "fpr": float(fpr),
        "accuracy": float(accuracy),
        "balanced_accuracy": float(balanced),
        "precision": float(precision),
        "f1": float(f1),
        "auc": float(auc),
        "threshold": float(threshold),
    }


def linkability_metrics(
    pair_features: pd.DataFrame,
    *,
    seed: int,
    n_resamples: int,
    confidence: float,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Aggregate and per-user linkability metrics with user bootstrap.

    Returns ``(aggregate_rows, per_user_rows)``.  The balanced evaluation uses
    one different-user pair per user so that the confusion matrix is not
    dominated by the much larger number of negative pairs.
    """
    rng = np.random.default_rng(int(seed))
    positives = pair_features[pair_features["same_user"] == 1].reset_index(drop=True)
    negatives = pair_features[pair_features["same_user"] == 0].reset_index(drop=True)
    if positives.empty or negatives.empty:
        raise ValueError("Both same-user and different-user pairs are required")

    n_balanced = min(len(positives), len(negatives))
    negative_indices = rng.choice(len(negatives), size=n_balanced, replace=False)
    balanced = pd.concat(
        [positives, negatives.iloc[negative_indices].reset_index(drop=True)],
        ignore_index=True,
    )

    full_metrics = _binary_linkability_metrics(
        pair_features["same_user"].to_numpy(), pair_features["link_score"].to_numpy()
    )
    balanced_metrics = _binary_linkability_metrics(
        balanced["same_user"].to_numpy(), balanced["link_score"].to_numpy()
    )

    # Per-user positive and negative scores.
    per_user_rows: list[dict[str, Any]] = []
    positive_by_user: dict[str, np.ndarray] = {}
    negative_by_user: dict[str, np.ndarray] = {}
    for user in sorted(pair_features["user_a"].unique()):
        positive_scores = pair_features[
            (pair_features["user_a"] == user) & (pair_features["same_user"] == 1)
        ]["link_score"].to_numpy(float)
        negative_scores = pair_features[
            (pair_features["user_a"] == user) & (pair_features["same_user"] == 0)
        ]["link_score"].to_numpy(float)
        positive_by_user[user] = positive_scores
        negative_by_user[user] = negative_scores
        per_user_rows.append(
            {
                "population": "user",
                "user_id_pseudonym": user,
                "n_positive_pairs": int(positive_scores.size),
                "n_negative_pairs": int(negative_scores.size),
                "tpr_user": float(positive_scores.mean()) if positive_scores.size else float("nan"),
                "fpr_user": float(negative_scores.mean()) if negative_scores.size else float("nan"),
                "mean_positive_score": float(positive_scores.mean()) if positive_scores.size else float("nan"),
                "mean_negative_score": float(negative_scores.mean()) if negative_scores.size else float("nan"),
            }
        )

    # User-level bootstrap.  Resample users, not pairs.
    users = sorted(positive_by_user)
    boot_rows: list[dict[str, float]] = []
    for _ in range(int(n_resamples)):
        sampled = rng.choice(users, size=len(users), replace=True)
        pos = np.concatenate([positive_by_user[user] for user in sampled])
        neg = np.concatenate([negative_by_user[user] for user in sampled])
        labels = np.concatenate([np.ones(pos.size, dtype=int), np.zeros(neg.size, dtype=int)])
        scores = np.concatenate([pos, neg])
        metrics = _binary_linkability_metrics(labels, scores)
        boot_rows.append(
            {
                "tpr": metrics["tpr"],
                "fpr": metrics["fpr"],
                "auc": metrics["auc"],
                "accuracy": metrics["accuracy"],
                "balanced_accuracy": metrics["balanced_accuracy"],
            }
        )
    boot = pd.DataFrame(boot_rows)

    def _ci(column: str) -> tuple[float, float]:
        values = boot[column].to_numpy(float)
        values = values[np.isfinite(values)]
        if values.size == 0:
            return float("nan"), float("nan")
        alpha = (1.0 - float(confidence)) / 2.0
        low, high = np.percentile(values, [100 * alpha, 100 * (1 - alpha)])
        return float(low), float(high)

    aggregate_rows: list[dict[str, Any]] = []
    for population, metrics in (("full", full_metrics), ("balanced", balanced_metrics)):
        row: dict[str, Any] = {
            "population": population,
            **metrics,
            "bootstrap_resamples": int(n_resamples),
            "confidence": float(confidence),
        }
        for metric in ("tpr", "fpr", "auc", "accuracy", "balanced_accuracy"):
            low, high = _ci(metric)
            row[f"{metric}_ci_low"] = low
            row[f"{metric}_ci_high"] = high
        aggregate_rows.append(row)
    return pd.DataFrame(aggregate_rows), pd.DataFrame(per_user_rows)


# --------------------------------------------------------------------------- #
# One vs two helper records
# --------------------------------------------------------------------------- #
def helper_record_comparison(
    *,
    representation: Representation,
    user: str,
    code: BCHCode,
    record0: EnrolmentRecord,
    record1: EnrolmentRecord | None,
    template_model: Any,
    budgets: Sequence[int],
    max_coset_bits: int,
) -> list[dict[str, Any]]:
    """Compare template leakage with one versus two helper records.

    With two records P1, P2 for the same template w, each coset is ``w + C``.
    The intersection is the same coset when ``P1 XOR P2`` is a codeword, so the
    second record does not reduce the template candidate set.  This function
    measures that statement rather than assuming it.
    """
    true_template = representation.templates[user]
    rows: list[dict[str, Any]] = []

    coset_one = coset_candidates(record0.helper_bits, code, max_bits=max_coset_bits)
    ranked_one, scores_one = rank_candidates_by_model(template_model, coset_one)
    template_one = _template_metrics(
        ranked_one, scores_one, true_template, budgets, candidate_set_size=coset_one.shape[0]
    )
    rows.append(
        {
            "user_id_pseudonym": user,
            "bch_config": code.config.name,
            "condition": "one_record",
            "n_records": 1,
            "candidate_count": int(coset_one.shape[0]),
            "intersection_count": int(coset_one.shape[0]),
            "rank": template_one["rank"],
            "rank1": int(template_one["rank"] == 1),
            "template_hamming": template_one["template_hamming"],
            "posterior_entropy_bits": template_one["posterior_entropy_bits"],
            "codeword_collision": np.nan,
            "bch_word_recovered": int(
                np.array_equal(
                    np.bitwise_xor(record0.helper_bits, ranked_one[0]),
                    record0.codeword,
                )
            ),
            **{f"success_at_{int(b)}": template_one[f"success_at_{int(b)}"] for b in budgets},
        }
    )

    if record1 is None:
        return rows

    coset_two = coset_candidates(record1.helper_bits, code, max_bits=max_coset_bits)
    # Intersection of two small cosets: compare integer words.
    words_one = {
        tuple(int(bit) for bit in word) for word in coset_one
    }
    intersection = np.vstack(
        [word for word in coset_two if tuple(int(bit) for bit in word) in words_one]
    ) if any(tuple(int(bit) for bit in word) in words_one for word in coset_two) else np.empty((0, code.n), dtype=np.uint8)
    if intersection.shape[0] == 0:
        # Inconsistent helper records: report the empty intersection instead of
        # silently falling back to one record.
        rows.append(
            {
                "user_id_pseudonym": user,
                "bch_config": code.config.name,
                "condition": "two_records",
                "n_records": 2,
                "candidate_count": int(coset_two.shape[0]),
                "intersection_count": 0,
                "rank": np.nan,
                "rank1": 0,
                "template_hamming": np.nan,
                "posterior_entropy_bits": np.nan,
                "codeword_collision": int(
                    np.array_equal(record0.codeword, record1.codeword)
                ),
                "bch_word_recovered": 0,
                **{f"success_at_{int(b)}": 0 for b in budgets},
            }
        )
        return rows

    ranked_two, scores_two = rank_candidates_by_model(template_model, intersection)
    template_two = _template_metrics(
        ranked_two,
        scores_two,
        true_template,
        budgets,
        candidate_set_size=intersection.shape[0],
    )
    rows.append(
        {
            "user_id_pseudonym": user,
            "bch_config": code.config.name,
            "condition": "two_records",
            "n_records": 2,
            "candidate_count": int(coset_two.shape[0]),
            "intersection_count": int(intersection.shape[0]),
            "rank": template_two["rank"],
            "rank1": int(template_two["rank"] == 1),
            "template_hamming": template_two["template_hamming"],
            "posterior_entropy_bits": template_two["posterior_entropy_bits"],
            "codeword_collision": int(
                np.array_equal(record0.codeword, record1.codeword)
            ),
            "bch_word_recovered": int(
                np.array_equal(
                    np.bitwise_xor(record0.helper_bits, ranked_two[0]),
                    record0.codeword,
                )
            ),
            **{f"success_at_{int(b)}": template_two[f"success_at_{int(b)}"] for b in budgets},
        }
    )
    return rows


# --------------------------------------------------------------------------- #
# Entropy comparison
# --------------------------------------------------------------------------- #
def aggregate_entropy_rows(
    entropy: pd.DataFrame,
    *,
    n_resamples: int,
    confidence: float,
    seed: int,
) -> pd.DataFrame:
    """Aggregate per-user entropy rows with user-level bootstrap CIs."""
    metrics = [
        column
        for column in entropy.columns
        if column
        not in (
            "user_id_pseudonym",
            "bch_config",
            "quantizer",
            "n_records",
        )
        and pd.api.types.is_numeric_dtype(entropy[column])
    ]
    rows: list[dict[str, Any]] = []
    for metric in metrics:
        values = entropy[metric].to_numpy(dtype=float)
        finite = np.isfinite(values)
        if not finite.any():
            continue
        interval = bootstrap_ci(
            values[finite],
            n_resamples=n_resamples,
            confidence=confidence,
            seed=seed + len(metric),
        )
        rows.append(
            {
                "population": "per_user_mean",
                "metric": metric,
                "value": interval["mean"],
                "ci_low": interval["ci_low"],
                "ci_high": interval["ci_high"],
                "min_user": float(values[finite].min()),
                "median_user": float(np.median(values[finite])),
                "max_user": float(values[finite].max()),
                "n_users": int(finite.sum()),
                "bootstrap_resamples": int(n_resamples),
                "confidence": float(confidence),
                "source": "E4_recomputed",
                "note": (
                    "Empirical/structural quantity. Not a formal security "
                    "proof; structural bounds are labelled separately."
                ),
            }
        )
    return pd.DataFrame(rows)


__all__ = [
    "ATTACKER_SCENARIOS",
    "DEFAULT_BUDGETS",
    "E3_COMPARABLE_BUDGETS",
    "EnrolmentRecord",
    "add_pair_features",
    "aggregate_entropy_rows",
    "aggregate_scenario_rows",
    "attacker_view_frame",
    "auxiliary_corpus",
    "build_record_pairs",
    "build_representation_for_spec",
    "coset_candidates",
    "evaluate_user_scenarios",
    "fit_baseline_models",
    "fit_public_quantizer_model",
    "fit_template_conditional_model",
    "generate_enrolments",
    "helper_record_comparison",
    "linkability_metrics",
    "posterior_entropy",
    "rank_candidates_by_model",
    "rank_of_word",
    "scenario_headline_table",
    "template_snapshot",
    "verify_candidates_against_commitment",
]
