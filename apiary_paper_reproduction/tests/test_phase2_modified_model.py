"""
Phase 2 Pytest Suite: Fine-Tuning (FT-1, FT-2) & Modified APIARY-M (M1, M2, M3, M4).
"""

from __future__ import annotations

import inspect
import subprocess
from pathlib import Path

import pytest
from sklearn.model_selection import train_test_split

from apiary_paper_reproduction.benchmarks.dataset_loader import load_paper_dataset
from apiary_paper_reproduction.core.baseline_apiary import YARA_EXE, YARAC_EXE
from apiary_paper_reproduction.core.fine_tuner import (
    compute_constrained_objective,
    fine_tune_apiary,
)
from apiary_paper_reproduction.core.modified_apiary import (
    ApiaryModifiedConfig,
    ModifiedRuleModel,
    evaluate_modified_rules,
    export_modified_yara_rules,
    fit_modified_apiary,
    format_modified_yara_rule,
    run_modified_phase1,
)


# 1. Baseline Parity & Independent Ablation Flags
def test_baseline_mode_in_modified_engine_matches_kim_2018_exact_numbers() -> None:
    kim = load_paper_dataset("kim_2018")
    m_train, m_test = train_test_split(kim["malware_sequences"], test_size=0.25, random_state=735)
    g_train, g_test = train_test_split(kim["goodware_sequences"], test_size=0.25, random_state=735)

    cfg = ApiaryModifiedConfig(
        use_m1=False,
        use_m2=False,
        use_m3=False,
        d_min=2,
        rule_combination="Lambda U Delta",
    )
    assert cfg.model_version == "APIARY-Baseline"

    out = fit_modified_apiary("kim_2018", m_train, g_train, cfg)
    metrics = evaluate_modified_rules(out.rules, m_test, g_test, out.phase1)

    assert out.total_raw_models == 85
    assert out.total_final_models == 44
    assert metrics["TP"] == 30
    assert metrics["TN"] == 14
    assert metrics["FP"] == 4
    assert metrics["FN"] == 8
    assert metrics["F1"] == pytest.approx(0.8333, abs=1e-3)


def test_ablation_flags_toggle_independently_on_kim_2018() -> None:
    kim = load_paper_dataset("kim_2018")
    m_train, m_test = train_test_split(kim["malware_sequences"], test_size=0.25, random_state=42)
    g_train, g_test = train_test_split(kim["goodware_sequences"], test_size=0.25, random_state=42)

    configs = [
        ("Baseline", ApiaryModifiedConfig(use_m1=False, use_m2=False, use_m3=False, d_min=2)),
        ("+M1", ApiaryModifiedConfig(use_m1=True, use_m2=False, use_m3=False, d_min=2)),
        ("+M1+M2", ApiaryModifiedConfig(use_m1=True, use_m2=True, use_m3=False, d_min=2)),
        ("+M1+M2+M3", ApiaryModifiedConfig(use_m1=True, use_m2=True, use_m3=True, d_min=2)),
    ]
    hashes = set()
    for _, cfg in configs:
        out = fit_modified_apiary("kim_2018", m_train, g_train, cfg)
        metrics = evaluate_modified_rules(out.rules, m_test, g_test, out.phase1)
        assert out.total_final_models > 0
        assert 0.0 <= float(metrics["F1"]) <= 1.0
        assert 0.0 <= float(metrics["FPR"]) <= 1.0
        hashes.add(cfg.config_hash())

    assert len(hashes) == 4


# 2. M1: Class-Balanced Discriminative Scoring
def test_m1_class_balanced_scoring_amplifies_rare_discriminative_apis() -> None:
    # Strongly imbalanced dataset (40 malware vs 6 goodware) with a rare malware-only API
    m_seqs = [["CommonAPI", f"MalBase{i % 4}"] for i in range(36)]
    m_seqs += [["CommonAPI", "RareMalExclusiveAPI", "MalBase0"] for _ in range(4)]
    g_seqs = [["CommonAPI", f"GoodOnly{i}"] for i in range(6)]

    cfg_base = ApiaryModifiedConfig(use_m1=False)
    cfg_m1 = ApiaryModifiedConfig(use_m1=True, m1_beta=0.5)

    p1_base = run_modified_phase1(m_seqs, g_seqs, cfg_base)
    p1_m1 = run_modified_phase1(m_seqs, g_seqs, cfg_m1)

    rare_id_base = p1_base.api_to_id["RareMalExclusiveAPI"]
    rare_id_m1 = p1_m1.api_to_id["RareMalExclusiveAPI"]

    # Linear sigma is small (~0.10), while M1 smoothed log-odds boosts discriminative signal
    assert p1_m1.score_by_id[rare_id_m1] > p1_base.score_by_id[rare_id_base]
    assert all(-1.0 <= v <= 1.0 for v in p1_m1.score_by_id.values())


# 3. M2: Delta Positive Pruning & Soft k-of-n FP Guard
def test_m2_delta_pruning_shortens_long_delta_rules_without_train_fp() -> None:
    # Construct malware sequence that is a strict subset of a goodware superset (forcing Delta)
    long_pos = [f"ApiPos{i:02d}" for i in range(18)]
    m_seqs = [
        long_pos,
        [f"ApiPos{i:02d}" for i in range(10)] + ["MalDistA", "MalDistB"],
        [f"ApiPos{i:02d}" for i in range(10)] + ["MalDistC", "MalDistD"],
        [f"ApiPos{i:02d}" for i in range(12)] + ["MalDistE"],
        [f"ApiPos{i:02d}" for i in range(12)] + ["MalDistF"],
    ]
    g_seqs = [
        long_pos + ["GoodGuardA", "GoodGuardB"],
        long_pos + ["GoodGuardA", "GoodGuardC"],
        ["GoodOnly1", "GoodOnly2", "GoodGuardA"],
        ["GoodOnly3", "GoodOnly4", "GoodGuardB"],
        ["GoodOnly5", "GoodOnly6", "GoodGuardC"],
    ]

    cfg_strict = ApiaryModifiedConfig(use_m2=False, rule_combination="Lambda U Delta")
    cfg_m2 = ApiaryModifiedConfig(
        use_m2=True,
        rule_combination="Lambda U Delta",
        max_pos_delta=8,
        delta_keep_ratio=0.5,
        k_ratio=0.80,
    )

    out_strict = fit_modified_apiary("toy_delta", m_seqs, g_seqs, cfg_strict, val_malware=m_seqs, val_goodware=g_seqs)
    out_m2 = fit_modified_apiary("toy_delta", m_seqs, g_seqs, cfg_m2, val_malware=m_seqs, val_goodware=g_seqs)

    delta_strict = [r for r in out_strict.rules if r.category == "Delta"]
    delta_m2 = [r for r in out_m2.rules if r.category == "Delta"]

    assert len(delta_strict) >= 1
    if delta_m2:
        assert max(len(r.pos_apis) for r in delta_m2) <= max(len(r.pos_apis) for r in delta_strict)
    # Zero FP on training goodware AND 100% self-recall on source malware (never self-blocking)
    g_eval = evaluate_modified_rules(out_m2.rules, m_seqs, g_seqs, out_m2.phase1)
    assert g_eval["FP"] == 0
    assert g_eval["TP"] == len(m_seqs)


def test_m2_soft_k_of_n_rejects_relaxation_when_val_fp_would_increase() -> None:
    # Malware has 4 APIs: M0, M1, M2, M3.
    # Validation goodware shares 3 of those 4 APIs (M0, M1, M2) -> relaxing 4-of-4 to 3-of-4 WOULD cause FP!
    m_tr = [
        ["ApiM0", "ApiM1", "ApiM2", "ApiM3"],
        ["ApiM0", "ApiM1", "ApiM2", "ApiM3", "ApiM4"],
        ["ApiM5", "ApiM6", "ApiM7", "ApiM8"],
    ]
    g_tr = [
        ["ApiG0", "ApiG1", "ApiG2"],
        ["ApiG3", "ApiG4", "ApiG5"],
        ["ApiG6", "ApiG7", "ApiG8"],
    ]
    # Val goodware triggers 3-of-4 on {ApiM0..ApiM3} if softened, but NOT 4-of-4
    val_g = [
        ["ApiM0", "ApiM1", "ApiM2", "ApiG0"],
        ["ApiG3", "ApiG4", "ApiG5"],
    ]
    val_m = [["ApiM0", "ApiM1", "ApiM2", "ApiM3"]]

    cfg = ApiaryModifiedConfig(
        use_m2=True,
        use_m3=False,
        d_min=4,
        k_ratio=0.75,
        soft_min_pos_len=4,
        rule_combination="Lambda",
    )
    out = fit_modified_apiary("fp_guard_toy", m_tr, g_tr, cfg, val_malware=val_m, val_goodware=val_g)

    val_metrics = evaluate_modified_rules(out.rules, val_m, val_g, out.phase1)
    assert val_metrics["FP"] == 0, "M2 FP guard must block relaxation that introduces validation FP!"


# 4. M3: Validation-Guided Rule Pruning + Set-Cover Reduction
def test_m3_blocks_fp_exploding_nu_rules_and_reduces_rule_count() -> None:
    # Syeda 2024 has a known Nu rule in baseline that explodes FP from 3 -> 33!
    syeda = load_paper_dataset("syeda_2024")
    m_train, m_test = train_test_split(syeda["malware_sequences"], test_size=0.25, random_state=28)
    g_train, g_test = train_test_split(syeda["goodware_sequences"], test_size=0.25, random_state=28)

    # Unpruned including Nu
    cfg_unpruned = ApiaryModifiedConfig(
        use_m1=False,
        use_m2=False,
        use_m3=False,
        d_min=2,
        rule_combination="Lambda U Delta U Gamma U Nu",
    )
    # With M3 validation-guided pruning + cross-category subsumption + Greedy Set-Cover
    cfg_m3 = ApiaryModifiedConfig(
        use_m1=False,
        use_m2=False,
        use_m3=True,
        d_min=2,
        rule_combination="Lambda U Delta U Gamma U Nu",
        max_rule_val_fpr=0.05,
        min_rule_val_precision=0.80,
        coverage_alpha=0.98,
    )

    out_unpruned = fit_modified_apiary("syeda_2024", m_train, g_train, cfg_unpruned)
    out_m3 = fit_modified_apiary("syeda_2024", m_train, g_train, cfg_m3)

    m_unpruned = evaluate_modified_rules(out_unpruned.rules, m_test, g_test, out_unpruned.phase1)
    m_m3 = evaluate_modified_rules(out_m3.rules, m_test, g_test, out_m3.phase1)

    assert out_m3.pruned_by_val_count >= 1
    assert int(m_m3["FP"]) < int(m_unpruned["FP"]), (
        f"Expected M3 to slash FP below unpruned ({m_unpruned['FP']}), got {m_m3['FP']}"
    )
    assert float(m_m3["PREC"]) > float(m_unpruned["PREC"])
    assert out_m3.total_final_models < out_unpruned.total_final_models


# 5. M4: YARA 4.5.5 Provenance Export & Real yarac64/yara64 Verification
def test_m4_provenance_yara_export_compiles_and_scans_with_yara64(tmp_path: Path) -> None:
    cfg = ApiaryModifiedConfig(use_m1=True, use_m2=True, use_m3=True, d_min=2, k_ratio=0.75)
    id_to_api = {
        1: "NtAllocateVirtualMemory",
        2: "NtWriteVirtualMemory",
        3: "NtCreateThreadEx",
        4: "NtProtectVirtualMemory",
        5: "GetSystemTimeAsFileTime",
    }
    soft_delta_rule = ModifiedRuleModel(
        category="Delta",
        pos_apis=frozenset({1, 2, 3, 4}),
        neg_apis=frozenset({5}),
        k_min=3,
        train_support=18,
        val_tp=5,
        val_fp=0,
        val_precision=1.0,
    )
    yara_text = format_modified_yara_rule(
        rule_idx=1,
        dataset_id="kim_2018",
        config=cfg,
        model=soft_delta_rule,
        id_to_api=id_to_api,
        generated_utc="2026-11-29T11:35:00Z",
    )

    # Verify all 10 required provenance meta fields + soft k-of-n & negation syntax
    for required_field in (
        'source = "kim_2018"',
        'generated_utc = "2026-11-29T11:35:00Z"',
        'model_version = "APIARY-M (M1+M2+M3)"',
        'category = "Delta"',
        "train_support = 18",
        'val_precision = "1.0000"',
        "val_fp = 0",
        "d_min = 2",
        'k_ratio = "0.7500"',
        f'config_hash = "{cfg.config_hash()}"',
        "3 of ($pos*) and not any of ($neg*)",
    ):
        assert required_field in yara_text

    yar_path = tmp_path / "apiary_m_provenance.yar"
    yar_path.write_text(yara_text, encoding="utf-8")

    # Compile with real bin/yarac64.exe
    compiled_path = tmp_path / "compiled.yarc"
    r_comp = subprocess.run([YARAC_EXE, str(yar_path), str(compiled_path)], capture_output=True, text=True)
    assert r_comp.returncode == 0, f"yarac64 failed: {r_comp.stderr}"

    # Scan synthetic malware payload (3 of 4 pos APIs, 0 neg APIs -> MUST MATCH)
    mal_payload = tmp_path / "sample_mal.txt"
    mal_payload.write_text("NtAllocateVirtualMemory NtWriteVirtualMemory NtCreateThreadEx", encoding="utf-8")
    r_mal = subprocess.run([YARA_EXE, str(yar_path), str(mal_payload)], capture_output=True, text=True)
    assert r_mal.returncode == 0
    assert "APIARYM_kim_2018_Delta_d2_0001" in r_mal.stdout

    # Scan synthetic goodware payload (has neg API -> MUST NOT MATCH)
    good_payload = tmp_path / "sample_good.txt"
    good_payload.write_text(
        "NtAllocateVirtualMemory NtWriteVirtualMemory NtCreateThreadEx GetSystemTimeAsFileTime",
        encoding="utf-8",
    )
    r_good = subprocess.run([YARA_EXE, str(yar_path), str(good_payload)], capture_output=True, text=True)
    assert r_good.returncode == 0
    assert r_good.stdout.strip() == ""


def test_m4_end_to_end_export_on_kim_2018_compiles_exit_zero(tmp_path: Path) -> None:
    kim = load_paper_dataset("kim_2018")
    m_train, _ = train_test_split(kim["malware_sequences"], test_size=0.25, random_state=42)
    g_train, _ = train_test_split(kim["goodware_sequences"], test_size=0.25, random_state=42)

    cfg = ApiaryModifiedConfig(use_m1=True, use_m2=True, use_m3=True, d_min=2, k_ratio=0.85)
    out = fit_modified_apiary("kim_2018", m_train, g_train, cfg)

    yar_path = tmp_path / "apiary_m_kim_2018.yar"
    _, ok, stderr = export_modified_yara_rules(out, str(yar_path), verify_compiler=True)
    assert ok is True, f"Exported APIARY-M .yar failed compilation: {stderr}"
    content = yar_path.read_text(encoding="utf-8")
    assert "config_hash =" in content
    assert "train_support =" in content


# 6. FT-1 & FT-2 Leak-Free Fine-Tuning & Zero Data Leakage Guarantee
def test_fine_tuning_has_zero_test_data_leakage() -> None:
    # Structural guarantee: fine_tune_apiary accepts NO test parameters
    sig = inspect.signature(fine_tune_apiary)
    for param_name in sig.parameters:
        assert "test" not in param_name.lower()

    kim = load_paper_dataset("kim_2018")
    m_train, m_test = train_test_split(kim["malware_sequences"], test_size=0.25, random_state=42)
    g_train, g_test = train_test_split(kim["goodware_sequences"], test_size=0.25, random_state=42)

    small_grid = {
        "q_pair": [(20.0, 80.0), (25.0, 75.0)],
        "d_min": [2, 4],
        "v_min_floor": [2],
        "p_gamma": [90.0],
        "rule_combination": ["Lambda U Delta"],
    }

    res1 = fine_tune_apiary("kim_2018", m_train, g_train, ApiaryModifiedConfig(random_seed=42), param_grid=small_grid)
    res2 = fine_tune_apiary("kim_2018", m_train, g_train, ApiaryModifiedConfig(random_seed=42), param_grid=small_grid)

    assert res1.candidates_evaluated == 4
    assert res1.best_config == res2.best_config
    assert res1.best_config.config_hash() == res2.best_config.config_hash()
    assert res1.fitted_output.rules == res2.fitted_output.rules

    # Evaluate on held-out test set AFTER tuning is finalized
    test_metrics = evaluate_modified_rules(
        res1.fitted_output.rules, m_test, g_test, res1.fitted_output.phase1
    )
    assert float(test_metrics["F1"]) > 0.5


def test_constrained_objective_penalizes_fpr_over_budget() -> None:
    safe = {"F1": 0.90, "MCC": 0.80, "FPR": 0.04}
    leaky = {"F1": 0.90, "MCC": 0.80, "FPR": 0.25}
    assert compute_constrained_objective(safe, fpr_budget=0.08) > compute_constrained_objective(
        leaky, fpr_budget=0.08
    )


# 7. BVA Parameter Validation Guards
@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"q_low": 75.0, "q_high": 25.0},
        {"q_low": 50.0, "q_high": 50.0},
        {"q_low": 0.0, "q_high": 75.0},
        {"q_low": 25.0, "q_high": 100.0},
        {"k_ratio": 0.0},
        {"k_ratio": -0.2},
        {"k_ratio": 1.05},
        {"coverage_alpha": 0.0},
        {"coverage_alpha": -0.1},
        {"coverage_alpha": 1.1},
        {"m1_beta": -0.01},
        {"m1_beta": 1.5},
        {"p_gamma": 0.0},
        {"p_gamma": 100.0},
        {"d_min": 0},
        {"d_min": -3},
        {"v_min_floor": 0},
        {"inner_val_ratio": 0.0},
        {"inner_val_ratio": 0.5},
        {"rule_combination": "UnknownCombo"},
        {"delta_keep_ratio": 0.0},
        {"delta_keep_ratio": 1.2},
    ],
)
def test_bva_modified_config_rejects_invalid_parameters(bad_kwargs: dict) -> None:
    with pytest.raises(ValueError):
        ApiaryModifiedConfig(**bad_kwargs)
