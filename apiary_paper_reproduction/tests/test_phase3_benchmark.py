"""
Phase 3 Pytest Suite: CTI Adapter Zero-Source-Leakage, Temporal Split Integrity,
5-Dataset Benchmark JSON Schema & 100% YARA 4.5.5 Compiler Validation.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from apiary_paper_reproduction.benchmarks.cti_adapter import (
    FORBIDDEN_LEAKAGE_COLUMNS,
    build_malwarebazaar_temporal_dataset,
    tokenize_cti_pe_features,
    tokenize_cti_record_strict,
)
from apiary_paper_reproduction.benchmarks.run_benchmark import (
    BENCHMARK_OUTPUT_JSON,
    METRIC_KEYS,
    MODIFIED_RULES_DIR,
)
from apiary_paper_reproduction.core.baseline_apiary import compile_yara_with_yarac


# 1. CTI Adapter Zero-Source-Leakage & BVA Guards
def test_cti_adapter_excludes_all_forbidden_leakage_columns() -> None:
    sample_a = {
        "imphash": "f34d5f2d4577ed6d9ceec516c1f5a744",
        "ssdeep": "12288:zI0fq3ounmQURWTR5pLeNx32Ys/KKcl2:s0i3o4mQUwRLe",
        "file_name": "warden_stealer_malware.exe",
        "reporter": "AbuseChReporter",
        "signature": "WARDENStealer",
        "clamav": "Win.Trojan.Warden",
        "vtpercent": "85.0",
        "sha256_hash": "a" * 64,
        "md5_hash": "b" * 32,
        "sha1_hash": "c" * 40,
        "first_seen_utc": "2026-10-18 10:00:00",
        "file_path": r"C:\Windows\System32\calc.exe",
        "mime_type": "application/x-dosexec",
    }
    sample_b = {
        "imphash": "f34d5f2d4577ed6d9ceec516c1f5a744",
        "ssdeep": "12288:zI0fq3ounmQURWTR5pLeNx32Ys/KKcl2:s0i3o4mQUwRLe",
        "file_name": "notepad.exe",
        "reporter": "WindowsSystem32",
        "signature": "Goodware_Windows",
        "clamav": "clean",
        "vtpercent": "0.0",
        "sha256_hash": "1" * 64,
        "md5_hash": "2" * 32,
        "sha1_hash": "3" * 40,
        "first_seen_utc": "2020-01-01 00:00:00",
        "file_path": r"C:\malware\dropper.exe",
        "mime_type": "application/vnd.microsoft.portable-executable",
    }

    toks_a = tokenize_cti_record_strict(sample_a, ngram=2)
    toks_b = tokenize_cti_record_strict(sample_b, ngram=2)

    # Identical (imphash, ssdeep) MUST produce identical tokens regardless of source metadata
    assert toks_a == toks_b
    assert len(toks_a) >= 10
    joined = " ".join(toks_a).lower()
    for leaked_hint in ("warden", "stealer", "notepad", "system32", "abusech", "trojan", "2026", "2020"):
        assert leaked_hint not in joined
    # Every emitted token must only come from IMP_ or SD* structural hash namespaces
    assert all(t.startswith(("IMP_", "SD")) for t in toks_a)


@pytest.mark.parametrize(
    "bad_imp,bad_sd,bad_ng",
    [
        ("not_a_hex32", "12288:abcdef:1234", 2),
        ("", "12288:abcdef:1234", 2),
        ("f34d5f2d4577ed6d9ceec516c1f5a744", "malformed_ssdeep", 2),
        ("f34d5f2d4577ed6d9ceec516c1f5a744", "abc:chunk1:chunk2", 2),
        ("f34d5f2d4577ed6d9ceec516c1f5a744", "12288:abcdef:1234", 0),
        ("f34d5f2d4577ed6d9ceec516c1f5a744", "12288:abcdef:1234", 6),
    ],
)
def test_cti_tokenizer_bva_rejects_invalid_inputs(bad_imp: str, bad_sd: str, bad_ng: int) -> None:
    with pytest.raises(ValueError):
        tokenize_cti_pe_features(bad_imp, bad_sd, ngram=bad_ng)


# 2. Temporal Split Zero Time-Leakage & Zero Identity-Leakage Verification
def test_dataset5_temporal_split_has_zero_time_and_identity_leakage() -> None:
    ds5 = build_malwarebazaar_temporal_dataset(force_rebuild=False)
    manifest = ds5["manifest"]

    # Confirm manifest records exclusion of all forbidden columns
    assert set(manifest["forbidden_leakage_columns_excluded"]) == set(FORBIDDEN_LEAKAGE_COLUMNS)
    assert manifest["feature_fields_used"] == ["imphash", "ssdeep"]

    tr = ds5["temporal_train"]
    te = ds5["temporal_test"]

    # Strict chronological ordering: Train (2020-2023) < Test 2024 < Test 2025 < Test 2026
    assert tr["max_utc"] < te["2024"]["min_utc"]
    assert te["2024"]["max_utc"] < te["2025"]["min_utc"]
    assert te["2025"]["max_utc"] < te["2026"]["min_utc"]

    # Zero SHA-256 overlap across Train, 2024, 2025, 2026 for both Malware and Goodware
    m_sets = [tr["malware_sha256"], te["2024"]["malware_sha256"], te["2025"]["malware_sha256"], te["2026"]["malware_sha256"]]
    g_sets = [tr["goodware_sha256"], te["2024"]["goodware_sha256"], te["2025"]["goodware_sha256"], te["2026"]["goodware_sha256"]]

    for i in range(len(m_sets)):
        for j in range(i + 1, len(m_sets)):
            assert m_sets[i].isdisjoint(m_sets[j]), f"Malware SHA-256 leakage between split {i} and {j}!"
            assert g_sets[i].isdisjoint(g_sets[j]), f"Goodware SHA-256 leakage between split {i} and {j}!"

    all_m = set().union(*m_sets)
    all_g = set().union(*g_sets)
    assert all_m.isdisjoint(all_g)


# 3. Benchmark Results JSON Schema & Completeness Across All 5 Datasets
def test_benchmark_5datasets_json_schema_and_completeness() -> None:
    assert os.path.exists(BENCHMARK_OUTPUT_JSON), f"Missing benchmark JSON: {BENCHMARK_OUTPUT_JSON}"
    with open(BENCHMARK_OUTPUT_JSON, "r", encoding="utf-8") as f:
        data = json.load(f)

    expected_datasets = [
        "kim_2018",
        "syeda_2024",
        "maniriho_2023",
        "oliveira_2019",
        "malwarebazaar_temporal",
    ]
    expected_variants = [
        "Baseline",
        "Fine-tuned",
        "APIARY-M (+M1)",
        "APIARY-M (+M1+M2)",
        "APIARY-M (+M1+M2+M3)",
    ]

    assert data["datasets_order"] == expected_datasets
    assert data["variants_order"] == expected_variants
    assert data["yara_validation_summary"]["yara_valid_rate_pct"] == 100.0
    assert data["yara_validation_summary"]["total_yara_files_checked"] >= 12

    for ds_id in expected_datasets:
        ds_rec = data["datasets"][ds_id]
        assert ds_rec["cv_folds"] == 5
        for v_name in expected_variants:
            v_rec = ds_rec["variants"][v_name]
            assert len(v_rec["folds"]) == 5
            for mk in METRIC_KEYS:
                stat_block = v_rec["metrics_summary"][mk]
                for field in ("mean", "std", "ci95_low", "ci95_high"):
                    assert field in stat_block
        assert "APIARY-M (+M1+M2+M3)_vs_Baseline" in ds_rec["statistical_tests"]
        assert "Baseline" in ds_rec["error_analysis"]
        assert "APIARY-M (+M1+M2+M3)" in ds_rec["error_analysis"]

    # Pooled significance tests (20 folds + 25 folds)
    assert "pooled_4_paper_api_datasets_20folds" in data["pooled_statistical_tests"]
    assert "pooled_all_5_datasets_25folds" in data["pooled_statistical_tests"]

    # Temporal Rule Aging block
    aging = data["temporal_rule_aging"]
    for v_name in ("Baseline", "Fine-tuned", "APIARY-M (+M1+M2+M3)"):
        assert v_name in aging["variants"]
        for yr in ("2024", "2025", "2026"):
            assert yr in aging["variants"][v_name]["by_year"]
        assert "tpr_decay_pct_per_year" in aging["variants"][v_name]["decay_summary"]


# 4. 100% Real YARA 4.5.5 Compilation Check on All Exported Modified .yar Files
def test_all_exported_modified_yara_files_compile_exit_zero() -> None:
    yar_dir = Path(MODIFIED_RULES_DIR)
    assert yar_dir.exists(), f"Modified rules directory missing: {yar_dir}"
    yar_files = sorted(yar_dir.glob("*.yar"))
    assert len(yar_files) >= 12, f"Expected at least 12 exported .yar files, found {len(yar_files)}"

    for yf in yar_files:
        comp_rc, scan_rc, stderr = compile_yara_with_yarac(str(yf))
        assert comp_rc == 0, f"yarac64.exe failed on {yf.name}: {stderr}"
        assert scan_rc == 0, f"yara64.exe failed on {yf.name}: {stderr}"
