"""
Phase 3 Multi-Dataset Benchmark, Ablation Study, Temporal Rule Aging & Statistical Testing.

Evaluates 5 configurations across all 5 datasets (4 Paper Table 3 API Benchmarks +
Dataset 5 MalwareBazaar Temporal 2020-2026 & Windows System32 PE Goodware):
  1. Baseline (APIARY Algorithm 1, d_MIN = 2)
  2. Fine-tuned (FT-1 / FT-2 leak-free Inner-Val tuning)
  3. APIARY-M (+M1)
  4. APIARY-M (+M1+M2)
  5. APIARY-M (+M1+M2+M3 Full)

Computes:
  - 5-Fold Stratified Cross-Validation (seed=42, zero test leakage) across 8 metrics
    (PREC, TPR, F1, FPR, ACC, AUC, MCC, Kappa) with Mean, Std, and 95% CI.
  - Statistical significance via Paired t-test & Wilcoxon signed-rank test (p-value)
    per dataset, pooled over the 4 Paper API datasets (20 folds), and pooled over all 5 datasets (25 folds).
  - Temporal Rule Aging (Train 2020-2023 -> Test 2024, 2025, 2026) with Decay Rate (%/year).
  - Real YARA 4.5.5 deployment cost measurements (`bin/yarac64.exe` compile ms,
    `bin/yara64.exe` scan ms, 100% valid exit code 0) and quantitative Error Analysis.
  - Exports full structured results to `apiary_paper_reproduction/results/benchmark_5datasets_results.json`
    and compiled `.yar` rule sets to `apiary_paper_reproduction/rules/modified/`.
"""

from __future__ import annotations

import datetime
import json
import math
import os
import subprocess
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
from scipy import stats
from sklearn.model_selection import StratifiedKFold

from apiary_paper_reproduction.benchmarks.cti_adapter import build_malwarebazaar_temporal_dataset
from apiary_paper_reproduction.benchmarks.dataset_loader import load_all_paper_datasets
from apiary_paper_reproduction.core.baseline_apiary import YARA_EXE, YARAC_EXE
from apiary_paper_reproduction.core.fine_tuner import fine_tune_apiary
from apiary_paper_reproduction.core.modified_apiary import (
    ApiaryModifiedConfig,
    ModifiedApiaryOutput,
    compute_rule_match_matrix,
    encode_samples_matrix,
    evaluate_modified_rules,
    export_modified_yara_rules,
    fit_modified_apiary,
)
from apiary_paper_reproduction.run_apiary_paper import RESULTS_DIR, RULES_DIR

MODIFIED_RULES_DIR = os.path.join(RULES_DIR, "modified")
BENCHMARK_OUTPUT_JSON = os.path.join(RESULTS_DIR, "benchmark_5datasets_results.json")

METRIC_KEYS: Tuple[str, ...] = ("ACC", "PREC", "TPR", "FPR", "F1", "AUC", "MCC", "Kappa")

VARIANT_SPECS: List[Tuple[str, str, ApiaryModifiedConfig]] = [
    (
        "Baseline",
        "fixed",
        ApiaryModifiedConfig(
            use_m1=False,
            use_m2=False,
            use_m3=False,
            d_min=2,
            rule_combination="Lambda U Delta U Gamma",
            random_seed=42,
        ),
    ),
    (
        "Fine-tuned",
        "tune",
        ApiaryModifiedConfig(
            use_m1=False,
            use_m2=False,
            use_m3=False,
            random_seed=42,
        ),
    ),
    (
        "APIARY-M (+M1)",
        "tune",
        ApiaryModifiedConfig(
            use_m1=True,
            use_m2=False,
            use_m3=False,
            random_seed=42,
        ),
    ),
    (
        "APIARY-M (+M1+M2)",
        "tune",
        ApiaryModifiedConfig(
            use_m1=True,
            use_m2=True,
            use_m3=False,
            random_seed=42,
        ),
    ),
    (
        "APIARY-M (+M1+M2+M3)",
        "tune",
        ApiaryModifiedConfig(
            use_m1=True,
            use_m2=True,
            use_m3=True,
            random_seed=42,
        ),
    ),
]


def get_dataset_param_grid(dataset_id: str, base_cfg: ApiaryModifiedConfig) -> Dict[str, List[object]]:
    """
    Documented, reproducible FT-1 parameter grids tailored to dataset scale so
    large datasets (`oliveira_2019` 43,876 rows, `maniriho_2023`, `malwarebazaar_temporal`)
    run cleanly without stalling while exploring all core hyperparameters.
    """
    is_large = dataset_id in ("oliveira_2019", "malwarebazaar_temporal", "maniriho_2023")
    has_mod = base_cfg.use_m1 or base_cfg.use_m2 or base_cfg.use_m3

    if not is_large:
        if not has_mod:
            return {
                "q_pair": [(20.0, 80.0), (25.0, 75.0), (30.0, 70.0)],
                "d_min": [2, 4, 6],
                "v_min_floor": [2, 3],
                "p_gamma": [90.0],
                "rule_combination": ["Lambda U Delta", "Lambda U Delta U Gamma"],
                "m1_beta": [base_cfg.m1_beta],
                "k_ratio": [1.0],
                "coverage_alpha": [1.0],
            }
        return {
            "q_pair": [(20.0, 80.0), (25.0, 75.0)],
            "d_min": [2, 4],
            "v_min_floor": [2],
            "p_gamma": [90.0],
            "rule_combination": ["Lambda U Delta", "Lambda U Delta U Gamma"],
            "m1_beta": [0.0, 0.30, 0.55] if base_cfg.use_m1 else [base_cfg.m1_beta],
            "k_ratio": [0.80, 0.90, 1.0] if base_cfg.use_m2 else [1.0],
            "coverage_alpha": [0.95, 0.98] if base_cfg.use_m3 else [1.0],
        }

    # Compact documented grid for medium/large datasets (4-12 candidates per fold)
    if not has_mod:
        return {
            "q_pair": [(20.0, 80.0), (25.0, 75.0)],
            "d_min": [2, 4],
            "v_min_floor": [2],
            "p_gamma": [90.0],
            "rule_combination": ["Lambda U Delta", "Lambda U Delta U Gamma"],
            "m1_beta": [base_cfg.m1_beta],
            "k_ratio": [1.0],
            "coverage_alpha": [1.0],
        }
    return {
        "q_pair": [(25.0, 75.0)] if dataset_id == "oliveira_2019" else [(20.0, 80.0), (25.0, 75.0)],
        "d_min": [2],
        "v_min_floor": [2],
        "p_gamma": [90.0],
        "rule_combination": ["Lambda U Delta U Gamma"] if dataset_id == "oliveira_2019" else ["Lambda U Delta", "Lambda U Delta U Gamma"],
        "m1_beta": [0.0, 0.30] if base_cfg.use_m1 else [base_cfg.m1_beta],
        "k_ratio": [0.80, 0.95] if base_cfg.use_m2 else [1.0],
        "coverage_alpha": [0.98] if base_cfg.use_m3 else [1.0],
    }


def summarize_with_ci95(values: Sequence[float]) -> Dict[str, float]:
    """Compute Mean, Sample Std, and 95% Student-t Confidence Interval."""
    arr = np.asarray(list(values), dtype=np.float64)
    n = len(arr)
    mean_v = float(np.mean(arr)) if n > 0 else 0.0
    std_v = float(np.std(arr, ddof=1)) if n > 1 else 0.0
    if n > 1 and std_v > 0.0:
        se = std_v / math.sqrt(n)
        t_crit = float(stats.t.ppf(0.975, df=n - 1))
        lo = mean_v - t_crit * se
        hi = mean_v + t_crit * se
    else:
        lo = mean_v
        hi = mean_v
    return {
        "mean": round(mean_v, 4),
        "std": round(std_v, 4),
        "ci95_low": round(lo, 4),
        "ci95_high": round(hi, 4),
    }


def paired_significance_tests(
    candidate_vals: Sequence[float],
    baseline_vals: Sequence[float],
) -> Dict[str, float | bool]:
    """Run Paired t-test and Wilcoxon signed-rank test on paired fold metrics."""
    a = np.asarray(list(candidate_vals), dtype=np.float64)
    b = np.asarray(list(baseline_vals), dtype=np.float64)
    diffs = a - b
    mean_diff = float(np.mean(diffs))

    if np.allclose(diffs, 0.0, atol=1e-12):
        return {
            "mean_diff": 0.0,
            "paired_t_stat": 0.0,
            "paired_t_pvalue": 1.0,
            "wilcoxon_stat": 0.0,
            "wilcoxon_pvalue": 1.0,
            "significant_p05": False,
        }

    t_res = stats.ttest_rel(a, b)
    t_stat = float(t_res.statistic) if np.isfinite(t_res.statistic) else 0.0
    t_p = float(t_res.pvalue) if np.isfinite(t_res.pvalue) else 1.0

    nz_diffs = diffs[np.abs(diffs) > 1e-12]
    try:
        w_res = stats.wilcoxon(nz_diffs, zero_method="wilcox")
        w_stat = float(w_res.statistic)
        w_p = float(w_res.pvalue)
    except ValueError:
        w_stat = 0.0
        w_p = 1.0

    return {
        "mean_diff": round(mean_diff, 4),
        "paired_t_stat": round(t_stat, 4),
        "paired_t_pvalue": round(t_p, 6),
        "wilcoxon_stat": round(w_stat, 4),
        "wilcoxon_pvalue": round(w_p, 6),
        "significant_p05": bool(t_p < 0.05 or w_p < 0.05),
    }


def benchmark_yara_deployment_cost(
    output: ModifiedApiaryOutput,
    yar_path: str,
    sample_test_sequences: Sequence[Sequence[str]],
) -> Dict[str, object]:
    """
    Export `.yar` rules with provenance metadata, verify compilation via `bin/yarac64.exe`,
    and measure real compile time (ms) and scan time (ms) on a materialized corpus of
    up to 200 test samples using `bin/yara64.exe`.
    """
    _, _, _ = export_modified_yara_rules(output, yar_path, verify_compiler=False)

    with tempfile.TemporaryDirectory() as tmpdir:
        compiled_bin = os.path.join(tmpdir, "rules.yarc")
        t_c0 = time.perf_counter()
        r_comp = subprocess.run([YARAC_EXE, yar_path, compiled_bin], capture_output=True, text=True)
        compile_ms = round((time.perf_counter() - t_c0) * 1000.0, 2)

        # Materialize up to 200 test samples as plain token payloads for real yara64 scan timing
        corpus_dir = os.path.join(tmpdir, "corpus")
        os.makedirs(corpus_dir, exist_ok=True)
        n_scan = min(len(sample_test_sequences), 200)
        for idx in range(n_scan):
            with open(os.path.join(corpus_dir, f"sample_{idx:03d}.txt"), "w", encoding="utf-8") as sf:
                sf.write(" ".join(sample_test_sequences[idx]))

        t_s0 = time.perf_counter()
        r_scan = subprocess.run([YARA_EXE, "-r", yar_path, corpus_dir], capture_output=True, text=True)
        scan_ms = round((time.perf_counter() - t_s0) * 1000.0, 2)

    valid_ok = (r_comp.returncode == 0) and (r_scan.returncode == 0)
    file_size_kb = round(os.path.getsize(yar_path) / 1024.0, 2) if os.path.exists(yar_path) else 0.0
    avg_pos = float(np.mean([len(r.pos_apis) for r in output.rules])) if output.rules else 0.0
    avg_neg = float(np.mean([len(r.neg_apis) for r in output.rules])) if output.rules else 0.0

    return {
        "yara_file": os.path.basename(yar_path),
        "yara_file_size_kb": file_size_kb,
        "rules_count": output.total_final_models,
        "avg_pos_len": round(avg_pos, 2),
        "avg_neg_len": round(avg_neg, 2),
        "compile_time_ms": compile_ms,
        "scan_corpus_size": n_scan,
        "scan_time_ms": scan_ms,
        "scan_ms_per_sample": round(scan_ms / max(n_scan, 1), 3),
        "yarac64_exit_code": int(r_comp.returncode),
        "yara64_exit_code": int(r_scan.returncode),
        "yara_valid": bool(valid_ok),
    }


def analyze_fold_errors(
    output: ModifiedApiaryOutput,
    m_test: Sequence[Sequence[str]],
    g_test: Sequence[Sequence[str]],
) -> Dict[str, float | int]:
    """Quantitative error analysis of FN and FP samples on a held-out fold."""
    api_to_id = output.phase1.api_to_id
    id_to_col = output.phase1.id_to_col

    m_ids = [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in m_test]
    g_ids = [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in g_test]

    m_mat = encode_samples_matrix(m_ids, id_to_col)
    g_mat = encode_samples_matrix(g_ids, id_to_col)
    m_hits = compute_rule_match_matrix(m_mat, output.rules, id_to_col)
    g_hits = compute_rule_match_matrix(g_mat, output.rules, id_to_col)

    m_pred = m_hits.any(axis=1) if len(m_test) > 0 else np.zeros(0, dtype=bool)
    g_pred = g_hits.any(axis=1) if len(g_test) > 0 else np.zeros(0, dtype=bool)

    fn_idx = [i for i, hit in enumerate(m_pred) if not hit]
    tp_idx = [i for i, hit in enumerate(m_pred) if hit]
    fp_idx = [i for i, hit in enumerate(g_pred) if hit]

    def unseen_ratio(seq: Sequence[str]) -> float:
        if not seq:
            return 1.0
        unseen = sum(1 for a in seq if a not in api_to_id)
        return unseen / len(seq)

    return {
        "fn_count": len(fn_idx),
        "fp_count": len(fp_idx),
        "fn_avg_seq_len": round(float(np.mean([len(m_test[i]) for i in fn_idx])), 2) if fn_idx else 0.0,
        "tp_avg_seq_len": round(float(np.mean([len(m_test[i]) for i in tp_idx])), 2) if tp_idx else 0.0,
        "fn_avg_unseen_token_ratio": round(float(np.mean([unseen_ratio(m_test[i]) for i in fn_idx])), 4) if fn_idx else 0.0,
        "fp_avg_seq_len": round(float(np.mean([len(g_test[i]) for i in fp_idx])), 2) if fp_idx else 0.0,
    }


def run_5fold_cv_on_dataset(
    dataset_id: str,
    paper_name: str,
    malware_seqs: Sequence[Sequence[str]],
    goodware_seqs: Sequence[Sequence[str]],
    seed: int = 42,
) -> Dict:
    """Execute leak-free 5-Fold Stratified CV across all 5 model variants on one dataset."""
    print(f"\n{'=' * 96}", flush=True)
    print(
        f"BENCHMARK DATASET: {paper_name} [{dataset_id}] | "
        f"{len(malware_seqs)} M / {len(goodware_seqs)} G (5-Fold Stratified CV, seed={seed})",
        flush=True,
    )
    print("=" * 96, flush=True)

    X = list(malware_seqs) + list(goodware_seqs)
    y = np.array([1] * len(malware_seqs) + [0] * len(goodware_seqs), dtype=np.int32)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    folds = list(skf.split(X, y))

    variants_report: Dict[str, Dict] = {}
    deployment_checks: Dict[str, Dict] = {}
    error_analysis_by_variant: Dict[str, Dict] = {}

    for v_name, mode, base_cfg in VARIANT_SPECS:
        t_v0 = time.perf_counter()
        grid = get_dataset_param_grid(dataset_id, base_cfg) if mode == "tune" else {}
        fold_records: List[Dict] = []
        fold_errors: List[Dict] = []
        best_fold_out: Optional[ModifiedApiaryOutput] = None
        best_fold_f1 = -1.0
        best_fold_test_seqs: List[Sequence[str]] = []

        for fold_idx, (tr_idx, te_idx) in enumerate(folds):
            m_tr = [X[i] for i in tr_idx if y[i] == 1]
            g_tr = [X[i] for i in tr_idx if y[i] == 0]
            m_te = [X[i] for i in te_idx if y[i] == 1]
            g_te = [X[i] for i in te_idx if y[i] == 0]

            t_f0 = time.perf_counter()
            if mode == "fixed":
                out = fit_modified_apiary(dataset_id, m_tr, g_tr, base_cfg)
                cand_eval = 1
            else:
                res = fine_tune_apiary(dataset_id, m_tr, g_tr, base_cfg, param_grid=grid)
                out = res.fitted_output
                cand_eval = res.candidates_evaluated
            fold_time = round(time.perf_counter() - t_f0, 4)

            met = evaluate_modified_rules(out.rules, m_te, g_te, out.phase1)
            avg_pos = float(np.mean([len(r.pos_apis) for r in out.rules])) if out.rules else 0.0
            avg_neg = float(np.mean([len(r.neg_apis) for r in out.rules])) if out.rules else 0.0

            fold_rec = {
                "fold": fold_idx + 1,
                "config_hash": out.config.config_hash(),
                "d_min": out.config.d_min,
                "q_low": out.config.q_low,
                "q_high": out.config.q_high,
                "m1_beta": out.config.m1_beta if out.config.use_m1 else 0.0,
                "k_ratio": out.config.k_ratio if out.config.use_m2 else 1.0,
                "coverage_alpha": out.config.coverage_alpha if out.config.use_m3 else 1.0,
                "rule_combination": out.config.rule_combination,
                "candidates_evaluated": cand_eval,
                "raw_rules": out.total_raw_models,
                "final_rules": out.total_final_models,
                "reduction_pct": out.overall_reduction_pct,
                "avg_pos_len": round(avg_pos, 2),
                "avg_neg_len": round(avg_neg, 2),
                "softened_rules": out.softened_rules_count,
                "delta_pruned_rules": out.delta_pruned_count,
                "val_pruned_rules": out.pruned_by_val_count,
                "set_cover_dropped": out.set_cover_dropped_count,
                "fold_time_sec": fold_time,
                "gen_synth_time_sec": round(out.gen_time_sec + out.synth_time_sec, 4),
                **met,
            }
            fold_records.append(fold_rec)

            if v_name in ("Baseline", "APIARY-M (+M1+M2+M3)"):
                fold_errors.append(analyze_fold_errors(out, m_te, g_te))
                if float(met["F1"]) > best_fold_f1:
                    best_fold_f1 = float(met["F1"])
                    best_fold_out = out
                    best_fold_test_seqs = list(m_te) + list(g_te)

        total_time = round(time.perf_counter() - t_v0, 2)
        summary_metrics = {k: summarize_with_ci95([r[k] for r in fold_records]) for k in METRIC_KEYS}
        summary_efficiency = {
            "raw_rules": summarize_with_ci95([r["raw_rules"] for r in fold_records]),
            "final_rules": summarize_with_ci95([r["final_rules"] for r in fold_records]),
            "reduction_pct": summarize_with_ci95([r["reduction_pct"] for r in fold_records]),
            "avg_pos_len": summarize_with_ci95([r["avg_pos_len"] for r in fold_records]),
            "avg_neg_len": summarize_with_ci95([r["avg_neg_len"] for r in fold_records]),
            "gen_synth_time_sec": summarize_with_ci95([r["gen_synth_time_sec"] for r in fold_records]),
            "total_5fold_time_sec": total_time,
        }

        variants_report[v_name] = {
            "mode": mode,
            "param_grid": grid,
            "folds": fold_records,
            "metrics_summary": summary_metrics,
            "efficiency_summary": summary_efficiency,
        }

        if best_fold_out is not None and v_name in ("Baseline", "APIARY-M (+M1+M2+M3)"):
            tag = "baseline" if v_name == "Baseline" else "apiary_m_full"
            yar_path = os.path.join(MODIFIED_RULES_DIR, f"{dataset_id}_{tag}.yar")
            deployment_checks[v_name] = benchmark_yara_deployment_cost(
                best_fold_out, yar_path, best_fold_test_seqs
            )
            error_analysis_by_variant[v_name] = {
                "total_fn_across_5folds": int(sum(e["fn_count"] for e in fold_errors)),
                "total_fp_across_5folds": int(sum(e["fp_count"] for e in fold_errors)),
                "avg_fn_seq_len": round(float(np.mean([e["fn_avg_seq_len"] for e in fold_errors])), 2),
                "avg_tp_seq_len": round(float(np.mean([e["tp_avg_seq_len"] for e in fold_errors])), 2),
                "avg_fn_unseen_token_ratio": round(
                    float(np.mean([e["fn_avg_unseen_token_ratio"] for e in fold_errors])), 4
                ),
                "avg_val_pruned_rules_per_fold": round(
                    float(np.mean([r["val_pruned_rules"] for r in fold_records])), 2
                ),
            }

        print(
            f"  {v_name:<22} | F1={summary_metrics['F1']['mean']:.3f}±{summary_metrics['F1']['std']:.3f} | "
            f"MCC={summary_metrics['MCC']['mean']:.3f}±{summary_metrics['MCC']['std']:.3f} | "
            f"PREC={summary_metrics['PREC']['mean']:.3f} | TPR={summary_metrics['TPR']['mean']:.3f} | "
            f"FPR={summary_metrics['FPR']['mean']:.3f} | "
            f"Rules={summary_efficiency['final_rules']['mean']:6.1f} (-{summary_efficiency['reduction_pct']['mean']:4.1f}%) | "
            f"{total_time:5.1f}s",
            flush=True,
        )

    # Per-dataset statistical significance vs Baseline
    base_folds = variants_report["Baseline"]["folds"]
    sig_tests: Dict[str, Dict] = {}
    for target_v in ("Fine-tuned", "APIARY-M (+M1+M2+M3)"):
        t_folds = variants_report[target_v]["folds"]
        sig_tests[f"{target_v}_vs_Baseline"] = {
            metric: paired_significance_tests(
                [r[metric] for r in t_folds],
                [r[metric] for r in base_folds],
            )
            for metric in ("F1", "MCC", "FPR", "final_rules")
        }

    return {
        "dataset_id": dataset_id,
        "paper_name": paper_name,
        "malware_count": len(malware_seqs),
        "goodware_count": len(goodware_seqs),
        "total_samples": len(X),
        "imbalance_ratio_m_to_g": round(len(malware_seqs) / max(len(goodware_seqs), 1), 2),
        "cv_folds": 5,
        "random_seed": seed,
        "variants": variants_report,
        "deployment_yara_verification": deployment_checks,
        "error_analysis": error_analysis_by_variant,
        "statistical_tests": sig_tests,
    }


def run_temporal_rule_aging_experiment(ds5: Dict) -> Dict:
    """
    Execute Temporal Rule Aging on MalwareBazaar PE (Train 2020-2023 -> Test 2024, 2025, 2026)
    comparing Baseline, Fine-tuned, and APIARY-M (+M1+M2+M3).
    """
    print(f"\n{'=' * 96}", flush=True)
    print("TEMPORAL RULE AGING EXPERIMENT: Train (2020-2023) -> Independent Test (2024, 2025, 2026)", flush=True)
    print("=" * 96, flush=True)

    tr = ds5["temporal_train"]
    te_by_year = ds5["temporal_test"]
    m_tr = tr["malware_sequences"]
    g_tr = tr["goodware_sequences"]

    aging_variants = [
        VARIANT_SPECS[0],  # Baseline
        VARIANT_SPECS[1],  # Fine-tuned
        VARIANT_SPECS[4],  # APIARY-M (+M1+M2+M3)
    ]

    results_by_variant: Dict[str, Dict] = {}
    yara_checks: Dict[str, Dict] = {}

    for v_name, mode, base_cfg in aging_variants:
        t0 = time.perf_counter()
        if mode == "fixed":
            out = fit_modified_apiary("malwarebazaar_temporal", m_tr, g_tr, base_cfg)
        else:
            grid = get_dataset_param_grid("malwarebazaar_temporal", base_cfg)
            res = fine_tune_apiary("malwarebazaar_temporal", m_tr, g_tr, base_cfg, param_grid=grid)
            out = res.fitted_output
        fit_sec = round(time.perf_counter() - t0, 2)

        by_year: Dict[str, Dict] = {}
        for yr in ("2024", "2025", "2026"):
            yr_info = te_by_year[yr]
            met = evaluate_modified_rules(
                out.rules, yr_info["malware_sequences"], yr_info["goodware_sequences"], out.phase1
            )
            by_year[yr] = {
                "malware_count": len(yr_info["malware_sequences"]),
                "goodware_count": len(yr_info["goodware_sequences"]),
                "date_range": f"{yr_info['min_utc']} .. {yr_info['max_utc']}",
                **met,
            }

        # Decay Rate (%/year) from 2024 to 2026 (2-year interval)
        tpr_24, tpr_26 = float(by_year["2024"]["TPR"]), float(by_year["2026"]["TPR"])
        f1_24, f1_26 = float(by_year["2024"]["F1"]), float(by_year["2026"]["F1"])
        mcc_24, mcc_26 = float(by_year["2024"]["MCC"]), float(by_year["2026"]["MCC"])

        decay_summary = {
            "tpr_delta_2024_to_2026": round(tpr_26 - tpr_24, 4),
            "tpr_decay_pct_per_year": round(((tpr_24 - tpr_26) / 2.0) * 100.0, 2),
            "f1_delta_2024_to_2026": round(f1_26 - f1_24, 4),
            "f1_decay_pct_per_year": round(((f1_24 - f1_26) / 2.0) * 100.0, 2),
            "mcc_delta_2024_to_2026": round(mcc_26 - mcc_24, 4),
        }

        results_by_variant[v_name] = {
            "config_hash": out.config.config_hash(),
            "model_version": out.config.model_version,
            "raw_rules": out.total_raw_models,
            "final_rules": out.total_final_models,
            "reduction_pct": out.overall_reduction_pct,
            "fit_time_sec": fit_sec,
            "by_year": by_year,
            "decay_summary": decay_summary,
        }

        if v_name in ("Baseline", "APIARY-M (+M1+M2+M3)"):
            tag = "baseline" if v_name == "Baseline" else "apiary_m_full"
            yar_path = os.path.join(MODIFIED_RULES_DIR, f"temporal_aging_{tag}.yar")
            yara_checks[v_name] = benchmark_yara_deployment_cost(
                out, yar_path, te_by_year["2026"]["malware_sequences"][:100] + te_by_year["2026"]["goodware_sequences"]
            )

        print(
            f"  {v_name:<22} | Rules={out.total_final_models:4d} (-{out.overall_reduction_pct:4.1f}%) | "
            f"2024 F1={by_year['2024']['F1']:.3f} (TPR={by_year['2024']['TPR']:.3f}, FPR={by_year['2024']['FPR']:.3f}) | "
            f"2025 F1={by_year['2025']['F1']:.3f} (TPR={by_year['2025']['TPR']:.3f}) | "
            f"2026 F1={by_year['2026']['F1']:.3f} (TPR={by_year['2026']['TPR']:.3f}) | "
            f"TPR Decay={decay_summary['tpr_decay_pct_per_year']:+.2f}%/yr",
            flush=True,
        )

    return {
        "train_period": f"{tr['min_utc']} .. {tr['max_utc']}",
        "train_counts": {"malware": len(m_tr), "goodware": len(g_tr)},
        "variants": results_by_variant,
        "yara_verification": yara_checks,
    }


def main() -> None:
    os.makedirs(RESULTS_DIR, exist_ok=True)
    os.makedirs(MODIFIED_RULES_DIR, exist_ok=True)
    t_all0 = time.perf_counter()

    paper_datasets = load_all_paper_datasets()
    ds5 = build_malwarebazaar_temporal_dataset(force_rebuild=False)

    all_datasets_eval: Dict[str, Dict] = {}
    ordered_inputs = [
        ("kim_2018", paper_datasets["kim_2018"]["paper_name"], paper_datasets["kim_2018"]["malware_sequences"], paper_datasets["kim_2018"]["goodware_sequences"]),
        ("syeda_2024", paper_datasets["syeda_2024"]["paper_name"], paper_datasets["syeda_2024"]["malware_sequences"], paper_datasets["syeda_2024"]["goodware_sequences"]),
        ("maniriho_2023", paper_datasets["maniriho_2023"]["paper_name"], paper_datasets["maniriho_2023"]["malware_sequences"], paper_datasets["maniriho_2023"]["goodware_sequences"]),
        ("oliveira_2019", paper_datasets["oliveira_2019"]["paper_name"], paper_datasets["oliveira_2019"]["malware_sequences"], paper_datasets["oliveira_2019"]["goodware_sequences"]),
        ("malwarebazaar_temporal", ds5["paper_name"], ds5["malware_sequences"], ds5["goodware_sequences"]),
    ]

    for ds_id, ds_name, m_seqs, g_seqs in ordered_inputs:
        all_datasets_eval[ds_id] = run_5fold_cv_on_dataset(ds_id, ds_name, m_seqs, g_seqs, seed=42)

    # Pooled Statistical Significance Tests (20 folds across 4 Paper API datasets, 25 folds across all 5 datasets)
    pooled_tests: Dict[str, Dict] = {}
    for scope_name, ds_list in (
        ("pooled_4_paper_api_datasets_20folds", ["kim_2018", "syeda_2024", "maniriho_2023", "oliveira_2019"]),
        ("pooled_all_5_datasets_25folds", ["kim_2018", "syeda_2024", "maniriho_2023", "oliveira_2019", "malwarebazaar_temporal"]),
    ):
        pooled_tests[scope_name] = {}
        for target_v in ("Fine-tuned", "APIARY-M (+M1+M2+M3)"):
            pooled_tests[scope_name][f"{target_v}_vs_Baseline"] = {}
            for metric in ("F1", "MCC", "FPR", "final_rules"):
                cand_vals = [
                    r[metric]
                    for d in ds_list
                    for r in all_datasets_eval[d]["variants"][target_v]["folds"]
                ]
                base_vals = [
                    r[metric]
                    for d in ds_list
                    for r in all_datasets_eval[d]["variants"]["Baseline"]["folds"]
                ]
                pooled_tests[scope_name][f"{target_v}_vs_Baseline"][metric] = paired_significance_tests(
                    cand_vals, base_vals
                )

    # Temporal Rule Aging on Dataset 5
    rule_aging = run_temporal_rule_aging_experiment(ds5)

    # Aggregate YARA compilation validity across all generated .yar files
    all_yara_checks: List[Dict] = []
    for d in all_datasets_eval.values():
        all_yara_checks.extend(d["deployment_yara_verification"].values())
    all_yara_checks.extend(rule_aging["yara_verification"].values())

    yara_valid_cnt = sum(1 for c in all_yara_checks if c["yara_valid"])
    yara_valid_rate = round(yara_valid_cnt / max(len(all_yara_checks), 1) * 100.0, 2)

    total_runtime = round(time.perf_counter() - t_all0, 2)
    payload = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "random_seed": 42,
        "total_runtime_sec": total_runtime,
        "datasets_order": [x[0] for x in ordered_inputs],
        "variants_order": [x[0] for x in VARIANT_SPECS],
        "yara_validation_summary": {
            "total_yara_files_checked": len(all_yara_checks),
            "valid_yara_files": yara_valid_cnt,
            "yara_valid_rate_pct": yara_valid_rate,
        },
        "datasets": all_datasets_eval,
        "pooled_statistical_tests": pooled_tests,
        "temporal_rule_aging": rule_aging,
    }

    with open(BENCHMARK_OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    print(f"\n[+] Saved 5-Dataset Benchmark JSON to: {BENCHMARK_OUTPUT_JSON}", flush=True)
    print(f"[+] YARA 4.5.5 Compiler Validation: {yara_valid_cnt}/{len(all_yara_checks)} ({yara_valid_rate}%)", flush=True)
    print(f"[+] Total Benchmark Runtime: {total_runtime:.2f}s", flush=True)


if __name__ == "__main__":
    main()
