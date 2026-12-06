"""E4 helper-data leakage tests.

These tests validate E4's attacker-view construction, helper-data handling,
linkability metrics, and export safety. They use small synthetic fixtures and
the real project modules; they do not read raw keystroke rows or export secrets.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from src.entropy.pipeline import Representation
from src.experiments.e4_attacks import (
    ATTACKER_SCENARIOS,
    add_pair_features,
    attacker_view_frame,
    auxiliary_corpus,
    build_record_pairs,
    coset_candidates,
    generate_enrolments,
    helper_record_comparison,
    linkability_metrics,
    rank_candidates_by_model,
    verify_candidates_against_commitment,
)
from src.experiments.run_e4 import _forbidden_columns, snapshot_frozen_outputs, verify_frozen_outputs
from src.fuzzy.bch_encoder import BCHCode, BCHConfig
from src.fuzzy.helper_data import make_helper_record
from src.security.commitment import commitment_matches, reference_commitment


def _small_representation(n_bits: int = 31) -> Representation:
    # 3 users, n_bits, deterministic tiny fixture.
    users = ["U01", "U02", "U03"]
    templates = {u: np.ones(n_bits, dtype=np.uint8) for u in users}
    thresholds = {u: np.zeros(n_bits, dtype=float) for u in users}
    bits = {}
    raw = {}
    sessions = {}
    reps = {}
    rng = np.random.default_rng(7)
    for u in users:
        base = rng.integers(0, 2, size=(20, n_bits)).astype(np.uint8)
        if u == "U01":
            base[:, 0] = 1
        bits[u] = {
            "enrolment": base[:8].copy(),
            "validation": base[8:12].copy(),
            "test": base[12:20].copy(),
        }
        raw[u] = {k: v.astype(float) for k, v in bits[u].items()}
        sessions[u] = {
            "enrolment": np.array([1, 1, 2, 2, 3, 3, 3, 3]),
            "validation": np.array([4, 4, 4, 4]),
            "test": np.array([5, 5, 6, 6, 7, 7, 8, 8]),
        }
        reps[u] = {k: np.arange(v.shape[0], dtype=int) for k, v in bits[u].items()}
    return Representation(
        users=users,
        feature_names=[f"f{i}" for i in range(n_bits)],
        templates=templates,
        thresholds=thresholds,
        bits=bits,
        raw=raw,
        sessions=sessions,
        reps=reps,
    )


def _code_k1() -> BCHCode:
    return BCHCode(BCHConfig(name="BCH_31_1_t15", k=1, n=31))


def _code_k6() -> BCHCode:
    return BCHCode(BCHConfig(name="BCH_31_6_t7", k=6, n=31))


def test_helper_data_generation_consistent_with_code_offset():
    code = _code_k1()
    template = np.ones(31, dtype=np.uint8)
    message = np.array([1], dtype=np.uint8)
    codeword = code.encode(message)
    record = make_helper_record(template, codeword, user_id="U01", bch_name=code.config.name, quantizer_name="q")
    # P = w XOR c  =>  w = P XOR c
    recovered = np.bitwise_xor(record.parity_bits, codeword)
    assert np.array_equal(recovered, template)
    # public dict must not expose parity bits or codeword
    public = record.to_public_dict()
    assert "parity_bits" not in public
    assert "codeword" not in public
    assert "template" not in public


def test_independent_enrolments_use_fresh_codewords():
    rep = _small_representation()
    code = _code_k6()  # larger k reduces collision chance
    records_ind, meta_ind = generate_enrolments(rep, code, seed=123, n_records=2, condition="independent", secret_bytes=16)
    assert ("U01", 0) in records_ind and ("U01", 1) in records_ind
    r0 = records_ind[("U01", 0)]
    r1 = records_ind[("U01", 1)]
    assert meta_ind["condition"] == "independent"
    assert meta_ind["n_records_per_user"] == 2
    assert meta_ind["total_records"] == 6
    # records contain no exported sensitive fields in repr
    assert "codeword" not in repr(r0)
    assert "device_secret" not in repr(r0)
    assert "commitment_hex" not in repr(r0)
    # different records should generally differ (k=6 => very unlikely equal)
    assert not np.array_equal(r0.codeword, r1.codeword)

    records_dist, meta_dist = generate_enrolments(rep, code, seed=123, n_records=2, condition="distinct", secret_bytes=16)
    d0 = records_dist[("U01", 0)]
    d1 = records_dist[("U01", 1)]
    assert not np.array_equal(d0.codeword, d1.codeword)
    assert meta_dist["condition"] == "distinct"


def test_attacker_views_documented_and_separated():
    frame = attacker_view_frame()
    scenarios = set(frame["scenario"])
    assert scenarios == {"A", "B", "C", "D", "D_compromised", "E"}
    a = ATTACKER_SCENARIOS["A"]
    assert a.uses_helper_data is False and a.uses_commitment is False and a.uses_device_secret is False
    c = ATTACKER_SCENARIOS["C"]
    assert c.uses_helper_data is True and c.uses_commitment is False and c.uses_device_secret is False
    d = ATTACKER_SCENARIOS["D"]
    assert d.uses_commitment is True and d.uses_device_secret is False
    dc = ATTACKER_SCENARIOS["D_compromised"]
    assert dc.uses_device_secret is True
    assert "compromise" in (dc.label + " " + dc.attacker_assumptions).lower()
    b = ATTACKER_SCENARIOS["B"]
    assert b.uses_public_quantizer is True
    assert "sensitivity" in (b.attacker_assumptions + " " + b.notes).lower()


def test_no_accidental_exposure_of_c_or_s_in_database_views():
    rep = _small_representation()
    code = _code_k1()
    records, _ = generate_enrolments(rep, code, seed=99, n_records=1, condition="independent", secret_bytes=16)
    rec = records[("U01", 0)]
    db = rec.database_view()
    compromised = rec.compromised_view()
    assert db["codeword_available"] is False
    assert db["device_secret_available"] is False
    for forbidden in ("device_secret", "codeword", "commitment_hex"):
        assert forbidden not in db
    assert compromised["device_secret_available"] is True
    assert compromised["codeword_available"] is False
    pub = rec.public_metadata()
    for forbidden in ("codeword", "device_secret", "commitment_hex", "parity_bits", "template"):
        assert forbidden not in pub


def test_target_auxiliary_separation():
    rep = _small_representation()
    aux = auxiliary_corpus(rep, "U01", split="enrolment")
    assert "U01" not in aux["users"]
    assert set(aux["users"]) == {"U02", "U03"}
    assert aux["target_test_attempts_used_in_fit"] == 0
    assert aux["templates"].shape[0] == 2


def test_same_user_and_different_user_pairing():
    rep = _small_representation()
    code = _code_k1()
    records, _ = generate_enrolments(rep, code, seed=5, n_records=2, condition="independent", secret_bytes=16)
    pairs = build_record_pairs(records, rep.users, n_records=2)
    same = pairs[pairs["same_user"] == 1]
    diff = pairs[pairs["same_user"] == 0]
    assert len(same) == 3
    assert len(diff) == 12  # C(3,2)*2*2
    assert not ((pairs["user_a"] == pairs["user_b"]) & (pairs["same_user"] == 0)).any()
    assert not ((pairs["user_a"] != pairs["user_b"]) & (pairs["same_user"] == 1)).any()


def test_reproducibility_with_fixed_seed():
    rep = _small_representation()
    code = _code_k1()
    r1, m1 = generate_enrolments(rep, code, seed=2024, n_records=2, condition="independent", secret_bytes=16)
    r2, m2 = generate_enrolments(rep, code, seed=2024, n_records=2, condition="independent", secret_bytes=16)
    assert m1["codeword_collisions_within_user"] == m2["codeword_collisions_within_user"]
    for key in r1:
        assert np.array_equal(r1[key].helper_bits, r2[key].helper_bits)
        assert np.array_equal(r1[key].codeword, r2[key].codeword)
        assert np.array_equal(r1[key].device_secret, r2[key].device_secret)
        assert r1[key].commitment_hex == r2[key].commitment_hex


def test_linkability_metrics_and_xor_property():
    rep = _small_representation()
    code = _code_k1()
    records, _ = generate_enrolments(rep, code, seed=77, n_records=2, condition="independent", secret_bytes=16)
    pairs = build_record_pairs(records, rep.users, n_records=2)
    features = add_pair_features(pairs, records, code)
    # Same-user: P1 XOR P2 = c1 XOR c2, which is always a codeword for linear BCH.
    same = features[features["same_user"] == 1]
    assert (same["xor_is_codeword"] == 1).all()
    # In this fixture templates are identical, so different-user XOR is also a codeword.
    diff = features[features["same_user"] == 0]
    assert (diff["xor_is_codeword"] == 1).all()

    agg, per_user = linkability_metrics(features, seed=1, n_resamples=50, confidence=0.95)
    assert not agg.empty
    assert {"population", "auc", "tpr", "fpr", "tp", "fp", "tn", "fn"}.issubset(agg.columns)
    balanced = agg[agg["population"] == "balanced"].iloc[0]
    assert balanced["auc"] == 0.5
    assert balanced["tpr"] == 1.0
    assert balanced["fpr"] == 1.0


def test_commitment_requires_secret_for_verification():
    code = _code_k1()
    codeword = code.encode(np.array([1], dtype=np.uint8))
    secret = np.array([1, 2, 3, 4, 5, 6, 7, 8], dtype=np.uint8)
    c_hex = reference_commitment(codeword, secret)
    assert commitment_matches(c_hex, codeword, secret)
    wrong = secret.copy(); wrong[0] = 9
    assert not commitment_matches(c_hex, codeword, wrong)
    other = codeword.copy(); other[0] ^= 1
    assert not commitment_matches(c_hex, other, secret)


def test_coset_contains_true_template_and_has_size_2k():
    rep = _small_representation()
    code = _code_k1()  # k=1 => 2 candidates
    records, _ = generate_enrolments(rep, code, seed=11, n_records=1, condition="independent", secret_bytes=16)
    rec = records[("U01", 0)]
    coset = coset_candidates(rec.helper_bits, code, max_bits=16)
    assert coset.shape == (2 ** code.k, code.n)
    assert any(np.array_equal(row, rep.templates["U01"]) for row in coset)
    for row in coset:
        implied = np.bitwise_xor(rec.helper_bits, row)
        assert code.is_codeword(implied)


def test_no_sensitive_columns_exported():
    frames = {
        "a": pd.DataFrame({"user_id_pseudonym": ["U01"], "score": [0.1]}),
        "b": pd.DataFrame({"user_id_pseudonym": ["U01"], "codeword_bits": ["..."]}),
    }
    bad = _forbidden_columns(frames)
    assert any("codeword_bits" in x for x in bad)
    safe = {"a": pd.DataFrame({"user_id_pseudonym": ["U01"], "rank": [1], "success_at_10": [1]})}
    assert _forbidden_columns(safe) == []


def test_frozen_output_snapshot_detects_change(tmp_path, monkeypatch):
    import src.experiments.run_e4 as run_e4
    fake_root = tmp_path
    (fake_root / "results").mkdir()
    f = fake_root / "results" / "E1_dummy.csv"
    f.write_text("a,b\n1,2\n", encoding="utf-8")
    monkeypatch.setattr(run_e4, "PROJECT_ROOT", fake_root)
    before = run_e4.snapshot_frozen_outputs()
    status = run_e4.verify_frozen_outputs(before)
    assert status["unchanged"] is True
    f.write_text("a,b\n1,3\n", encoding="utf-8")
    status2 = run_e4.verify_frozen_outputs(before)
    assert status2["unchanged"] is False
    assert "results/E1_dummy.csv" in status2["changed_files"]
