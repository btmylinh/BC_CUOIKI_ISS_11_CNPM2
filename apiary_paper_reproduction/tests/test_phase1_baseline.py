"""
Phase 1 Pytest Suite: Baseline APIARY Core, 4 Paper Datasets, YARA64 Compilation & BVA Guards.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from apiary_paper_reproduction.benchmarks.dataset_loader import (
    PAPER_BENCHMARK_IDS,
    load_all_paper_datasets,
    load_paper_dataset,
)
from apiary_paper_reproduction.core.baseline_apiary import (
    compile_yara_with_yarac,
    evaluate_baseline_on_split,
    format_yara_rule,
    run_baseline_pipeline,
    run_validated_phase1,
    validate_api_sequences,
    validate_d_min,
)
from apiary_paper_reproduction.run_apiary_paper import verify_test_cases_1_to_3


# (a) Dataset Loading Verification (All 4 Paper Table 3 Benchmarks)
def test_load_all_four_paper_datasets_successfully() -> None:
    datasets = load_all_paper_datasets()
    assert tuple(datasets.keys()) == PAPER_BENCHMARK_IDS

    expected_counts = {
        "kim_2018": (151, 69),
        "syeda_2024": (547, 229),
        "maniriho_2023": (1285, 1285),
        "oliveira_2019": (42797, 1079),
    }
    for ds_id, (exp_m, exp_g) in expected_counts.items():
        info = datasets[ds_id]
        assert len(info["malware_sequences"]) == exp_m
        assert len(info["goodware_sequences"]) == exp_g
        assert len(info["malware_sequences"][0]) > 0
        assert len(info["goodware_sequences"][0]) > 0


# (b) Baseline Exact Reproduction (TC1-TC3 + Kim 2018 exact F1=0.833, 44 rules)
def test_tc1_to_tc3_paper_sanity_checks_pass() -> None:
    tc_results = verify_test_cases_1_to_3()
    assert tc_results["TC1_Project_Data_Preservation"]["passed"] is True
    assert tc_results["TC2_Phase1_Noise_Removal_Section_4_1_1"]["passed"] is True
    assert tc_results["TC3_Phase1_Table2_Relevance_And_Quartiles"]["passed"] is True


def test_kim_2018_baseline_matches_paper_exact_numbers() -> None:
    kim = load_paper_dataset("kim_2018")
    run_out, metrics, selected_rules = evaluate_baseline_on_split(
        dataset_id="kim_2018",
        malware_sequences=kim["malware_sequences"],
        goodware_sequences=kim["goodware_sequences"],
        d_min=2,
        split_seed=735,
        test_size=0.25,
        rule_combination="Lambda U Delta",
    )

    assert run_out.total_raw_models == 85
    assert run_out.total_synth_models == 44
    assert len(selected_rules) == 44
    assert run_out.synth_counts == {"Lambda": 21, "Delta": 23, "Gamma": 0, "Nu": 0}
    assert run_out.overall_reduction_pct == pytest.approx(48.24, abs=1e-2)

    assert metrics["TP"] == 30
    assert metrics["TN"] == 14
    assert metrics["FP"] == 4
    assert metrics["FN"] == 8
    assert metrics["ACC"] == pytest.approx(0.786, abs=1e-3)
    assert metrics["PREC"] == pytest.approx(0.882, abs=1e-3)
    assert metrics["TPR"] == pytest.approx(0.789, abs=1e-3)
    assert metrics["F1"] == pytest.approx(0.833, abs=1e-3)
    assert metrics["AUC"] == pytest.approx(0.784, abs=1e-3)
    assert metrics["MCC"] == pytest.approx(0.542, abs=1e-3)
    assert metrics["Kappa"] == pytest.approx(0.536, abs=1e-3)


# (c) Official YARA Compiler Verification (yarac64.exe & yara64.exe)
def test_generated_yara_rules_compile_exit_zero_with_yarac64(tmp_path: Path) -> None:
    kim = load_paper_dataset("kim_2018")
    run_out, _, selected_rules = evaluate_baseline_on_split(
        dataset_id="kim_2018",
        malware_sequences=kim["malware_sequences"],
        goodware_sequences=kim["goodware_sequences"],
        d_min=2,
        split_seed=735,
        rule_combination="Lambda U Delta",
    )

    yar_file = tmp_path / "kim_2018_baseline_test.yar"
    blocks = [
        format_yara_rule(idx, "kim_2018", 2, mdl, run_out.phase1.id_to_api)
        for idx, mdl in enumerate(selected_rules, 1)
    ]
    yar_file.write_text("\n".join(blocks), encoding="utf-8")

    comp_rc, scan_rc, stderr = compile_yara_with_yarac(str(yar_file))
    assert comp_rc == 0, f"yarac64.exe failed: {stderr}"
    assert scan_rc == 0, f"yara64.exe failed: {stderr}"


def test_invalid_yara_syntax_fails_yarac64_compiler(tmp_path: Path) -> None:
    bad_yar = tmp_path / "broken_syntax.yar"
    bad_yar.write_text("rule Broken { strings: $a = \"CreateFileA\" condition: INVALID_OP }", encoding="utf-8")

    comp_rc, _, stderr = compile_yara_with_yarac(str(bad_yar))
    assert comp_rc != 0
    assert stderr != ""


# (d) Boundary Value Analysis (BVA) & Invalid Input Guards
@pytest.mark.parametrize(
    "bad_sequences",
    [
        [],
        None,
        "CreateFileA WriteFileA",
        [[], ["   ", "nan"]],
        ["NotAListOfTokens"],
    ],
)
def test_bva_rejects_empty_or_invalid_sequences(bad_sequences) -> None:
    with pytest.raises(ValueError):
        validate_api_sequences(bad_sequences)


def test_bva_phase1_rejects_empty_malware_or_goodware() -> None:
    valid_seq = [["CreateFileA", "WriteFileA"], ["OpenProcess", "ReadFile"]]
    with pytest.raises(ValueError):
        run_validated_phase1([], valid_seq)
    with pytest.raises(ValueError):
        run_validated_phase1(valid_seq, [])


@pytest.mark.parametrize("bad_dmin", [0, -1, -10, True, False, 2.5, "2", None])
def test_bva_rejects_invalid_d_min(bad_dmin) -> None:
    with pytest.raises(ValueError):
        validate_d_min(bad_dmin)  # type: ignore[arg-type]


def test_bva_pipeline_and_loader_invalid_arguments() -> None:
    valid_seq = [["CreateFileA", "WriteFileA"], ["OpenProcess", "ReadFile"]]
    with pytest.raises(ValueError):
        run_baseline_pipeline("", valid_seq, valid_seq, d_min=2)
    with pytest.raises(ValueError):
        run_baseline_pipeline("toy", valid_seq, valid_seq, d_min=0)
    with pytest.raises(ValueError):
        load_paper_dataset("unknown_dataset_xyz")
    with pytest.raises(FileNotFoundError):
        compile_yara_with_yarac(os.path.join("nonexistent_dir", "missing.yar"))
    with pytest.raises(ValueError):
        evaluate_baseline_on_split("toy", valid_seq, valid_seq, test_size=1.0)
    with pytest.raises(ValueError):
        evaluate_baseline_on_split("toy", valid_seq, valid_seq, rule_combination="InvalidCombo")
