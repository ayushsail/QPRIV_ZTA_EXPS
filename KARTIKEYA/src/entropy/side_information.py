"""Attacker side-information scenarios for E3.

The baseline attacker (``S0_aux_only``) receives auxiliary users' quantized
words and the public algorithm/schema, but no target-specific data.  Two
sensitivity scenarios add information that a deployed system might expose:

* ``S1_public_quantizer`` — the target user's 31 public quantizer thresholds
  (and the public quantizer rule) are known; auxiliary raw timings are
  re-quantized with those thresholds.  This is a sensitivity analysis: if a
  design keeps the thresholds local, this scenario is not part of the baseline
  threat model.
* ``S2_task_metadata`` — the declared fixed-password/feature schema is known,
  so per-bit auxiliary probabilities are shrunk towards their feature-type
  group mean (H, DD, UD).  This uses metadata only, never target attempts.

``S3_target_template`` is an additional sensitivity scenario in which the
server-stored enrolled template is exposed; it is not part of the E3 baseline
and overlaps with the helper-data/compromise questions reserved for E4.  The
exposed template is used only to condition the bit probabilities estimated
from auxiliary users; this handles a template that is anti-correlated with
fresh attempts (the frozen E1 template is all ones while test bits are mostly
zero) instead of assuming a sub-0.5 bit-flip channel.

No scenario permits the target user's held-out test attempts to enter model
fitting.  The runner enforces this by constructing every auxiliary view from
users other than the target.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

import numpy as np

from .guessing_model import (
    ChowLiuModel,
    MarginalModel,
    TemplateModel,
)
from .marginal_entropy import validate_bit_matrix


@dataclass(frozen=True)
class ScenarioSpec:
    name: str
    description: str
    uses_target_quantizer: bool
    uses_schema_shrinkage: bool
    uses_target_template: bool
    baseline: bool


SCENARIOS: dict[str, ScenarioSpec] = {
    "S0_aux_only": ScenarioSpec(
        name="S0_aux_only",
        description=(
            "Auxiliary users' quantized words only; public algorithm and "
            "schema; no target-specific values."
        ),
        uses_target_quantizer=False,
        uses_schema_shrinkage=False,
        uses_target_template=False,
        baseline=True,
    ),
    "S1_public_quantizer": ScenarioSpec(
        name="S1_public_quantizer",
        description=(
            "Auxiliary raw timings re-quantized with the target's public "
            "thresholds; no target attempts."
        ),
        uses_target_quantizer=True,
        uses_schema_shrinkage=False,
        uses_target_template=False,
        baseline=False,
    ),
    "S2_task_metadata": ScenarioSpec(
        name="S2_task_metadata",
        description=(
            "Auxiliary words plus the declared H/DD/UD feature schema; "
            "per-bit probabilities shrunk towards the feature-type mean."
        ),
        uses_target_quantizer=False,
        uses_schema_shrinkage=True,
        uses_target_template=False,
        baseline=False,
    ),
    "S3_target_template": ScenarioSpec(
        name="S3_target_template",
        description=(
            "Sensitivity: the target's server-stored enrolled template is "
            "exposed and used to rank nearby words. Not part of the baseline."
        ),
        uses_target_quantizer=False,
        uses_schema_shrinkage=False,
        uses_target_template=True,
        baseline=False,
    ),
}


def scenario_metadata() -> list[dict[str, Any]]:
    """Return JSON-serialisable scenario descriptions for the run summary."""
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "uses_target_quantizer": spec.uses_target_quantizer,
            "uses_schema_shrinkage": spec.uses_schema_shrinkage,
            "uses_target_template": spec.uses_target_template,
            "baseline": spec.baseline,
        }
        for spec in SCENARIOS.values()
    ]


def schema_group_ids(feature_names: Iterable[str]) -> np.ndarray:
    """Map each feature to a declared timing family: H=0, DD=1, UD=2."""
    groups: list[int] = []
    for name in feature_names:
        if name.startswith("H."):
            groups.append(0)
        elif name.startswith("DD."):
            groups.append(1)
        elif name.startswith("UD."):
            groups.append(2)
        else:
            raise ValueError(f"Unrecognised feature name for schema: {name}")
    return np.asarray(groups, dtype=int)


def quantize_with_thresholds(
    features: np.ndarray | list,
    thresholds: np.ndarray | list,
) -> np.ndarray:
    """Apply another user's public thresholds to raw timing features."""
    array = np.asarray(features, dtype=float)
    cutpoints = np.asarray(thresholds, dtype=float).reshape(-1)
    if array.ndim != 2 or array.shape[1] != cutpoints.size:
        raise ValueError("features and thresholds have incompatible shapes")
    if not np.isfinite(array).all():
        raise ValueError("features contain NaN or infinite values")
    return (array >= cutpoints[None, :]).astype(np.uint8)


def _template_conditional_p1(
    aux_bits: np.ndarray,
    aux_templates: np.ndarray,
    target_template: np.ndarray,
    smoothing: float,
) -> np.ndarray:
    """P(attempt bit=1 | target template bit) estimated from auxiliary users."""
    target = validate_bit_matrix(target_template).reshape(-1)
    if aux_bits.shape[1] != target.size or aux_templates.shape[1] != target.size:
        raise ValueError("bit width mismatch")
    p1 = np.empty(target.size, dtype=float)
    for bit in range(target.size):
        mask = aux_templates[:, bit] == target[bit]
        if not mask.any():
            mask = np.ones(aux_bits.shape[0], dtype=bool)
        values = aux_bits[mask, bit]
        p1[bit] = (values.sum() + smoothing) / (values.size + 2.0 * smoothing)
    return np.clip(p1, 1e-12, 1.0 - 1e-12)


def build_scenario_model(
    scenario: str,
    *,
    target_kind: str,
    aux_bits: np.ndarray | list,
    aux_bits_under_target: np.ndarray | list | None = None,
    aux_templates: np.ndarray | list | None = None,
    target_template: np.ndarray | list | None = None,
    feature_names: Iterable[str] | None = None,
    schema_shrinkage: float = 0.5,
    template_flip_probability: float | None = None,
    smoothing: float = 1.0,
) -> Any:
    """Fit the model for one documented scenario.

    ``aux_bits`` must already exclude the target user.  ``aux_bits_under_target``
    is the auxiliary view re-quantized with the target's thresholds and is
    required for ``S1_public_quantizer``.  ``target_template`` is required only
    for the ``S3_target_template`` sensitivity scenario.
    """
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {scenario}")
    if target_kind not in ("attempt", "template"):
        raise ValueError("target_kind must be 'attempt' or 'template'")
    spec = SCENARIOS[scenario]
    aux = validate_bit_matrix(aux_bits)

    if spec.uses_target_template:
        if target_kind != "attempt":
            raise ValueError(
                "S3_target_template applies only to fresh-attempt targets"
            )
        if target_template is None:
            raise ValueError("target_template is required for S3_target_template")
        if aux_templates is None:
            raise ValueError("aux_templates are required for S3_target_template")
        template_matrix = validate_bit_matrix(aux_templates)
        if template_matrix.shape != (aux.shape[0], aux.shape[1]):
            raise ValueError("aux_templates must match aux_bits")
        p1 = _template_conditional_p1(
            aux,
            template_matrix,
            target_template,
            smoothing,
        )
        return MarginalModel(
            p1=p1,
            smoothing=smoothing,
            name=f"{scenario}::template_conditional",
        )

    if spec.uses_target_quantizer:
        if aux_bits_under_target is None:
            raise ValueError(
                "aux_bits_under_target is required for S1_public_quantizer"
            )
        view = validate_bit_matrix(aux_bits_under_target)
        if view.shape != aux.shape:
            raise ValueError("auxiliary views must have the same shape")
        return MarginalModel.fit(
            view,
            smoothing=smoothing,
            name=f"{scenario}::marginal",
        )

    if spec.uses_schema_shrinkage:
        if feature_names is None:
            raise ValueError("feature_names are required for S2_task_metadata")
        groups = schema_group_ids(feature_names)
        if groups.size != aux.shape[1]:
            raise ValueError("feature_names do not match the bit width")
        return MarginalModel.fit(
            aux,
            smoothing=smoothing,
            group_ids=groups,
            shrinkage=float(schema_shrinkage),
            name=f"{scenario}::marginal",
        )

    # Baseline: a Chow-Liu tree captures pairwise dependence without any
    # target-specific side information.
    return ChowLiuModel.fit(aux, smoothing=smoothing, name=f"{scenario}::chow_liu")
