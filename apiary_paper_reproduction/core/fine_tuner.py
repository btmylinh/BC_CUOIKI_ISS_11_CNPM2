"""
Leak-Free Fine-Tuning Engine (`FT-1`, `FT-2`) for APIARY and APIARY-M.

Strict Zero-Data-Leakage Design:
  - `fine_tune_apiary()` accepts ONLY `(malware_train, goodware_train)` - held-out test
    samples and labels are never passed into any tuning or pruning routine.
  - Hyperparameter search evaluates every candidate on a stratified 20% Inner Validation
    split carved exclusively from the training fold, optimizing a constrained objective
    maximizing 0.5 * F1 + 0.5 * MCC subject to FPR <= fpr_budget.
"""

from __future__ import annotations

import itertools
import time
from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Sequence, Tuple

from sklearn.model_selection import train_test_split

from apiary_paper_reproduction.core.baseline_apiary import validate_api_sequences
from apiary_paper_reproduction.core.modified_apiary import (
    ApiaryModifiedConfig,
    ModifiedApiaryOutput,
    ModifiedPhase1Output,
    evaluate_modified_rules_on_ids,
    fit_modified_apiary,
    run_modified_phase1,
)


@dataclass
class FineTuneSearchRecord:
    config_hash: str
    params: Dict[str, object]
    val_metrics: Dict[str, float | int]
    objective_score: float
    final_rules_count: int


@dataclass
class FineTuneResult:
    best_config: ApiaryModifiedConfig
    best_val_metrics: Dict[str, float | int]
    best_objective: float
    fitted_output: ModifiedApiaryOutput
    candidates_evaluated: int
    search_time_sec: float
    search_history: List[FineTuneSearchRecord]


def compute_constrained_objective(
    metrics: Dict[str, float | int],
    fpr_budget: float = 0.08,
) -> float:
    """
    Constrained selection objective: maximize 0.6 * MCC + 0.4 * F1 while applying a
    smooth penalty when FPR exceeds `fpr_budget` (prevents extreme-imbalance collapse).
    """
    f1 = float(metrics.get("F1", 0.0))
    mcc = float(metrics.get("MCC", 0.0))
    fpr = float(metrics.get("FPR", 0.0))

    base_score = 0.6 * mcc + 0.4 * f1
    if fpr > fpr_budget:
        return round(base_score - 0.5 * (fpr - fpr_budget), 6)
    return round(base_score, 6)


def default_param_grid(base_config: ApiaryModifiedConfig) -> Dict[str, List[object]]:
    """Build a compact, principled FT-1 search grid adapted to active ablation modules."""
    has_modified = base_config.use_m1 or base_config.use_m2 or base_config.use_m3
    if not has_modified:
        return {
            "q_pair": [(20.0, 80.0), (25.0, 75.0), (30.0, 70.0)],
            "d_min": [2, 4, 6],
            "v_min_floor": [2, 3],
            "p_gamma": [85.0, 90.0],
            "rule_combination": ["Lambda U Delta", "Lambda U Delta U Gamma"],
            "m1_beta": [base_config.m1_beta],
            "k_ratio": [1.0],
            "coverage_alpha": [1.0],
        }

    return {
        "q_pair": [(20.0, 80.0), (25.0, 75.0)],
        "d_min": [2, 4],
        "v_min_floor": [2],
        "p_gamma": [90.0],
        "rule_combination": ["Lambda U Delta", "Lambda U Delta U Gamma"],
        "m1_beta": [0.0, 0.25, 0.50] if base_config.use_m1 else [base_config.m1_beta],
        "k_ratio": [0.80, 0.90, 1.0] if base_config.use_m2 else [1.0],
        "coverage_alpha": [0.95, 0.98] if base_config.use_m3 else [1.0],
    }


def fine_tune_apiary(
    dataset_id: str,
    malware_train: Sequence[Sequence[str]],
    goodware_train: Sequence[Sequence[str]],
    base_config: Optional[ApiaryModifiedConfig] = None,
    param_grid: Optional[Dict[str, Sequence[object]]] = None,
) -> FineTuneResult:
    """
    Execute FT-1 & FT-2 leak-free hyperparameter search strictly inside the training fold.
    """
    cfg0 = base_config if base_config is not None else ApiaryModifiedConfig()
    cfg0.validate()

    clean_m = validate_api_sequences(malware_train, label="malware_train")
    clean_g = validate_api_sequences(goodware_train, label="goodware_train")

    t0 = time.perf_counter()

    # Stratified 80% Inner-Train / 20% Inner-Validation strictly inside training fold
    if len(clean_m) < 5 or len(clean_g) < 5:
        raise ValueError("Training fold must contain at least 5 malware and 5 goodware samples for Inner Validation.")

    inner_m_tr, inner_m_val = train_test_split(
        clean_m, test_size=cfg0.inner_val_ratio, random_state=cfg0.random_seed
    )
    inner_g_tr, inner_g_val = train_test_split(
        clean_g, test_size=cfg0.inner_val_ratio, random_state=cfg0.random_seed
    )

    grid = dict(default_param_grid(cfg0))
    if param_grid:
        for k, v in param_grid.items():
            if not v:
                raise ValueError(f"param_grid['{k}'] cannot be empty.")
            grid[k] = list(v)

    q_pairs = grid.get("q_pair", [(cfg0.q_low, cfg0.q_high)])
    d_mins = grid.get("d_min", [cfg0.d_min])
    v_floors = grid.get("v_min_floor", [cfg0.v_min_floor])
    p_gammas = grid.get("p_gamma", [cfg0.p_gamma])
    combos = grid.get("rule_combination", [cfg0.rule_combination])
    m1_betas = grid.get("m1_beta", [cfg0.m1_beta])
    k_ratios = grid.get("k_ratio", [cfg0.k_ratio])
    cov_alphas = grid.get("coverage_alpha", [cfg0.coverage_alpha])

    phase1_cache: Dict[Tuple, ModifiedPhase1Output] = {}
    val_ids_cache: Dict[Tuple, Tuple[List[frozenset[int]], List[frozenset[int]]]] = {}

    best_cfg: Optional[ApiaryModifiedConfig] = None
    best_obj = -1e9
    best_metrics: Dict[str, float | int] = {}
    best_fitted_on_inner: Optional[ModifiedApiaryOutput] = None
    history: List[FineTuneSearchRecord] = []

    for q_pair, m1_beta, v_floor, p_gamma in itertools.product(q_pairs, m1_betas, v_floors, p_gammas):
        q_low, q_high = float(q_pair[0]), float(q_pair[1])
        p1_key = (q_low, q_high, float(m1_beta), int(v_floor), float(p_gamma))

        if p1_key not in phase1_cache:
            tmp_cfg = replace(
                cfg0,
                q_low=q_low,
                q_high=q_high,
                m1_beta=float(m1_beta),
                v_min_floor=int(v_floor),
                p_gamma=float(p_gamma),
            )
            p1_out = run_modified_phase1(inner_m_tr, inner_g_tr, tmp_cfg)
            phase1_cache[p1_key] = p1_out
            api_to_id = p1_out.api_to_id
            val_ids_cache[p1_key] = (
                [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in inner_m_val],
                [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in inner_g_val],
            )

        p1_out = phase1_cache[p1_key]
        val_m_ids, val_g_ids = val_ids_cache[p1_key]

        for d_min, combo, k_ratio, cov_alpha in itertools.product(d_mins, combos, k_ratios, cov_alphas):
            cand_cfg = replace(
                cfg0,
                q_low=q_low,
                q_high=q_high,
                m1_beta=float(m1_beta),
                v_min_floor=int(v_floor),
                p_gamma=float(p_gamma),
                d_min=int(d_min),
                rule_combination=str(combo),
                k_ratio=float(k_ratio),
                coverage_alpha=float(cov_alpha),
            )

            out = fit_modified_apiary(
                dataset_id=dataset_id,
                malware_train=inner_m_tr,
                goodware_train=inner_g_tr,
                config=cand_cfg,
                val_malware=inner_m_val,
                val_goodware=inner_g_val,
                precomputed_phase1=p1_out,
            )

            val_metrics = evaluate_modified_rules_on_ids(
                out.rules, val_m_ids, val_g_ids, p1_out.id_to_col
            )
            obj = compute_constrained_objective(val_metrics, fpr_budget=cand_cfg.fpr_budget)

            history.append(
                FineTuneSearchRecord(
                    config_hash=cand_cfg.config_hash(),
                    params={
                        "q_low": q_low,
                        "q_high": q_high,
                        "d_min": int(d_min),
                        "v_min_floor": int(v_floor),
                        "p_gamma": float(p_gamma),
                        "rule_combination": str(combo),
                        "m1_beta": float(m1_beta),
                        "k_ratio": float(k_ratio),
                        "coverage_alpha": float(cov_alpha),
                    },
                    val_metrics=val_metrics,
                    objective_score=obj,
                    final_rules_count=out.total_final_models,
                )
            )

            # Tie-break by lower FP, then fewer rules
            is_better = (
                best_cfg is None
                or obj > best_obj + 1e-9
                or (
                    abs(obj - best_obj) <= 1e-9
                    and (
                        int(val_metrics["FP"]) < int(best_metrics.get("FP", 10**9))
                        or (
                            int(val_metrics["FP"]) == int(best_metrics.get("FP", 10**9))
                            and out.total_final_models < (best_fitted_on_inner.total_final_models if best_fitted_on_inner else 10**9)
                        )
                    )
                )
            )
            if is_better:
                best_cfg = cand_cfg
                best_obj = obj
                best_metrics = val_metrics
                best_fitted_on_inner = out

    assert best_cfg is not None and best_fitted_on_inner is not None

    # Refit final model on 100% of the training fold `(clean_m, clean_g)` so no
    # training malware signatures are discarded after Inner-Validation selection.
    # Passing explicit `val_malware=clean_m, val_goodware=clean_g` ensures M2/M3
    # enforce strict FP guards against 100% of training goodware (zero test leakage).
    final_fitted = fit_modified_apiary(
        dataset_id=dataset_id,
        malware_train=clean_m,
        goodware_train=clean_g,
        config=best_cfg,
        val_malware=clean_m if (best_cfg.use_m2 or best_cfg.use_m3) else None,
        val_goodware=clean_g if (best_cfg.use_m2 or best_cfg.use_m3) else None,
    )

    elapsed = round(time.perf_counter() - t0, 4)
    return FineTuneResult(
        best_config=best_cfg,
        best_val_metrics=best_metrics,
        best_objective=best_obj,
        fitted_output=final_fitted,
        candidates_evaluated=len(history),
        search_time_sec=elapsed,
        search_history=history,
    )
