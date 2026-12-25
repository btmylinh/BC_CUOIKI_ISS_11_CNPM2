"""
Modified APIARY Model (`APIARY-M`) with independently toggleable ablation modules:
  - M1: Class-Balanced Discriminative Scoring (Laplace-smoothed Log-Odds + sigma)
  - M2: Delta Positive Pruning + Soft k-of-n Condition with Inner-Validation FP Guard
  - M3: Validation-Guided Rule Pruning + Cross-Category Subsumption + Greedy Set-Cover
  - M4: YARA 4.5.5 Provenance Export (`meta:` provenance + `k of ($pos*) and not any of ($neg*)`)

Preserves 100% backward compatibility with the original APIARY Algorithm 1 baseline
when `use_m1=False, use_m2=False, use_m3=False` and default hyperparameters are used.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import os
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    cohen_kappa_score,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from apiary_paper_reproduction.core.baseline_apiary import (
    YARA_EXE,
    YARAC_EXE,
    compile_yara_with_yarac,
    validate_api_sequences,
    validate_d_min,
)
from apiary_paper_reproduction.run_apiary_paper import (
    compute_quartiles_paper,
    filter_noisy_apis,
    select_a2_by_eq3,
)

VALID_RULE_COMBINATIONS: Tuple[str, ...] = (
    "Lambda",
    "Lambda U Delta",
    "Lambda U Delta U Gamma",
    "Lambda U Delta U Gamma U Nu",
)


# Configuration & Data Structures
@dataclass(frozen=True)
class ApiaryModifiedConfig:
    """Configuration for Baseline, Fine-tuned, and Modified APIARY-M runs."""

    # Independent Ablation Study flags
    use_m1: bool = False
    use_m2: bool = False
    use_m3: bool = False

    # FT-1 / Phase 1 parameters
    q_low: float = 25.0
    q_high: float = 75.0
    m1_beta: float = 0.40
    m1_laplace_alpha: float = 0.50
    v_min_floor: int = 2
    p_gamma: float = 90.0

    # FT-1 / Phase 2 parameters
    d_min: int = 2
    rule_combination: str = "Lambda U Delta"

    # M2 parameters (Delta pruning & Soft k-of-n)
    delta_keep_ratio: float = 0.65
    max_pos_delta: int = 12
    max_neg_delta: int = 4
    k_ratio: float = 0.85
    soft_min_pos_len: int = 4

    # M3 parameters (Validation-guided pruning & Set-Cover)
    max_rule_val_fpr: float = 0.05
    min_rule_val_precision: float = 0.75
    min_train_support: int = 1
    coverage_alpha: float = 0.98
    set_cover_depth: int = 2

    # Validation & reproducibility
    inner_val_ratio: float = 0.20
    fpr_budget: float = 0.08
    random_seed: int = 42

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Enforce strict Boundary Value Analysis (BVA) invariants on all parameters."""
        for flag_name in ("use_m1", "use_m2", "use_m3"):
            if not isinstance(getattr(self, flag_name), bool):
                raise ValueError(f"{flag_name} must be a boolean.")

        validate_d_min(self.d_min)

        if isinstance(self.v_min_floor, bool) or not isinstance(self.v_min_floor, int) or self.v_min_floor < 1:
            raise ValueError(f"v_min_floor must be an integer >= 1, got {self.v_min_floor}.")

        if not (0.0 < self.q_low < 100.0) or not (0.0 < self.q_high < 100.0) or self.q_low >= self.q_high:
            raise ValueError(
                f"Require 0 < q_low < q_high < 100, got q_low={self.q_low}, q_high={self.q_high}."
            )

        if not (0.0 <= self.m1_beta <= 1.0):
            raise ValueError(f"m1_beta must be in [0, 1], got {self.m1_beta}.")

        if self.m1_laplace_alpha <= 0.0:
            raise ValueError(f"m1_laplace_alpha must be > 0, got {self.m1_laplace_alpha}.")

        if not (0.0 < self.p_gamma < 100.0):
            raise ValueError(f"p_gamma must be in (0, 100), got {self.p_gamma}.")

        if self.rule_combination not in VALID_RULE_COMBINATIONS:
            raise ValueError(
                f"rule_combination must be one of {VALID_RULE_COMBINATIONS}, got '{self.rule_combination}'."
            )

        if not (0.0 < self.delta_keep_ratio <= 1.0):
            raise ValueError(f"delta_keep_ratio must be in (0, 1], got {self.delta_keep_ratio}.")

        if isinstance(self.max_pos_delta, bool) or not isinstance(self.max_pos_delta, int) or self.max_pos_delta < 2:
            raise ValueError(f"max_pos_delta must be an integer >= 2, got {self.max_pos_delta}.")

        if isinstance(self.max_neg_delta, bool) or not isinstance(self.max_neg_delta, int) or self.max_neg_delta < 1:
            raise ValueError(f"max_neg_delta must be an integer >= 1, got {self.max_neg_delta}.")

        if not (0.0 < self.k_ratio <= 1.0):
            raise ValueError(f"k_ratio must be in (0, 1], got {self.k_ratio}.")

        if (
            isinstance(self.soft_min_pos_len, bool)
            or not isinstance(self.soft_min_pos_len, int)
            or self.soft_min_pos_len < 2
        ):
            raise ValueError(f"soft_min_pos_len must be an integer >= 2, got {self.soft_min_pos_len}.")

        if not (0.0 <= self.max_rule_val_fpr <= 1.0):
            raise ValueError(f"max_rule_val_fpr must be in [0, 1], got {self.max_rule_val_fpr}.")

        if not (0.0 <= self.min_rule_val_precision <= 1.0):
            raise ValueError(f"min_rule_val_precision must be in [0, 1], got {self.min_rule_val_precision}.")

        if (
            isinstance(self.min_train_support, bool)
            or not isinstance(self.min_train_support, int)
            or self.min_train_support < 1
        ):
            raise ValueError(f"min_train_support must be an integer >= 1, got {self.min_train_support}.")

        if not (0.0 < self.coverage_alpha <= 1.0):
            raise ValueError(f"coverage_alpha must be in (0, 1], got {self.coverage_alpha}.")

        if (
            isinstance(self.set_cover_depth, bool)
            or not isinstance(self.set_cover_depth, int)
            or self.set_cover_depth < 1
        ):
            raise ValueError(f"set_cover_depth must be an integer >= 1, got {self.set_cover_depth}.")

        if not (0.0 < self.inner_val_ratio < 0.5):
            raise ValueError(f"inner_val_ratio must be in (0, 0.5), got {self.inner_val_ratio}.")

        if not (0.0 <= self.fpr_budget <= 1.0):
            raise ValueError(f"fpr_budget must be in [0, 1], got {self.fpr_budget}.")

    @property
    def model_version(self) -> str:
        active = []
        if self.use_m1:
            active.append("M1")
        if self.use_m2:
            active.append("M2")
        if self.use_m3:
            active.append("M3")
        if not active:
            if (
                self.q_low == 25.0
                and self.q_high == 75.0
                and self.v_min_floor == 2
                and self.p_gamma == 90.0
            ):
                return "APIARY-Baseline"
            return "APIARY-FineTuned"
        return f"APIARY-M ({'+'.join(active)})"

    def config_hash(self) -> str:
        payload = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class ModifiedRuleModel:
    """Single YARA rule candidate with soft k-of-n threshold and provenance stats."""

    category: str  # "Lambda", "Delta", "Gamma", "Nu"
    pos_apis: frozenset[int]
    neg_apis: frozenset[int] = field(default_factory=frozenset)
    k_min: int = 0
    train_support: int = 0
    val_tp: int = 0
    val_fp: int = 0
    val_precision: float = 1.0

    def __post_init__(self) -> None:
        if self.k_min <= 0:
            object.__setattr__(self, "k_min", len(self.pos_apis))

    @property
    def k_ratio(self) -> float:
        return round(self.k_min / max(len(self.pos_apis), 1), 4)

    def matches(self, sample_set: frozenset[int]) -> bool:
        if not self.pos_apis:
            return False
        if self.neg_apis and not self.neg_apis.isdisjoint(sample_set):
            return False
        if self.k_min >= len(self.pos_apis):
            return self.pos_apis <= sample_set
        return len(self.pos_apis & sample_set) >= self.k_min


@dataclass
class ModifiedPhase1Output:
    a0_vocab: Set[str]
    a1_vocab: Set[str]
    api_to_id: Dict[str, int]
    id_to_api: Dict[int, str]
    m_a1: List[frozenset[int]]
    g_a1: List[frozenset[int]]
    sigma_by_id: Dict[int, float]
    score_by_id: Dict[int, float]
    quartiles: Dict[str, float]
    a2_ids: Set[int]
    a2_vocab: Set[str]
    m_a2: List[frozenset[int]]
    g_a2: List[frozenset[int]]
    sorted_a2_ids: List[int]
    id_to_col: Dict[int, int]
    v_min: int
    p_gamma_score: float
    prep_time_sec: float


@dataclass
class ModifiedApiaryOutput:
    dataset_id: str
    config: ApiaryModifiedConfig
    phase1: ModifiedPhase1Output
    raw_counts: Dict[str, int]
    after_phase3_counts: Dict[str, int]
    pruned_by_val_count: int
    subsumed_count: int
    set_cover_dropped_count: int
    softened_rules_count: int
    delta_pruned_count: int
    total_raw_models: int
    total_final_models: int
    overall_reduction_pct: float
    rules: List[ModifiedRuleModel]
    gen_time_sec: float
    synth_time_sec: float


# Fast Vectorized Rule Matching Helpers
def encode_samples_matrix(
    samples: Sequence[frozenset[int]],
    id_to_col: Dict[int, int],
) -> np.ndarray:
    """Encode sample API ID sets into a dense binary float32 matrix (N, C)."""
    n_samples = len(samples)
    n_cols = len(id_to_col)
    mat = np.zeros((n_samples, n_cols), dtype=np.float32)
    for row_idx, s in enumerate(samples):
        for aid in s:
            col = id_to_col.get(aid)
            if col is not None:
                mat[row_idx, col] = 1.0
    return mat


def compute_rule_match_matrix(
    sample_mat: np.ndarray,
    rules: Sequence[ModifiedRuleModel],
    id_to_col: Dict[int, int],
    chunk_size: int = 4096,
) -> np.ndarray:
    """
    Compute boolean match matrix of shape (N_samples, N_rules) using BLAS matmul.
    """
    n_samples = sample_mat.shape[0]
    n_rules = len(rules)
    if n_samples == 0 or n_rules == 0:
        return np.zeros((n_samples, n_rules), dtype=bool)

    n_cols = len(id_to_col)
    pos_mat = np.zeros((n_rules, n_cols), dtype=np.float32)
    neg_mat = np.zeros((n_rules, n_cols), dtype=np.float32)
    k_vec = np.zeros(n_rules, dtype=np.float32)
    has_any_neg = False

    for r_idx, rule in enumerate(rules):
        k_vec[r_idx] = float(rule.k_min)
        for aid in rule.pos_apis:
            col = id_to_col.get(aid)
            if col is not None:
                pos_mat[r_idx, col] = 1.0
        for aid in rule.neg_apis:
            col = id_to_col.get(aid)
            if col is not None:
                neg_mat[r_idx, col] = 1.0
                has_any_neg = True

    out = np.zeros((n_samples, n_rules), dtype=bool)
    pos_t = pos_mat.T
    neg_t = neg_mat.T if has_any_neg else None

    for start in range(0, n_samples, chunk_size):
        end = min(start + chunk_size, n_samples)
        chunk = sample_mat[start:end]
        pos_hits = chunk @ pos_t
        ok = pos_hits >= (k_vec[None, :] - 1e-4)
        if neg_t is not None:
            neg_hits = chunk @ neg_t
            ok &= neg_hits < 0.5
        out[start:end] = ok

    return out


def evaluate_modified_rules(
    rules: Sequence[ModifiedRuleModel],
    test_malware_seqs: Sequence[Sequence[str]],
    test_goodware_seqs: Sequence[Sequence[str]],
    phase1: ModifiedPhase1Output,
) -> Dict[str, float | int]:
    """Evaluate ModifiedRuleModel list on held-out test sequences across 8 metrics."""
    api_to_id = phase1.api_to_id
    test_m_ids = [
        frozenset(api_to_id[str(a).strip()] for a in seq if str(a).strip() in api_to_id)
        for seq in test_malware_seqs
    ]
    test_g_ids = [
        frozenset(api_to_id[str(a).strip()] for a in seq if str(a).strip() in api_to_id)
        for seq in test_goodware_seqs
    ]
    return evaluate_modified_rules_on_ids(rules, test_m_ids, test_g_ids, phase1.id_to_col)


def evaluate_modified_rules_on_ids(
    rules: Sequence[ModifiedRuleModel],
    test_m_ids: Sequence[frozenset[int]],
    test_g_ids: Sequence[frozenset[int]],
    id_to_col: Dict[int, int],
) -> Dict[str, float | int]:
    """Vectorized evaluation on pre-encoded API ID sets returning TP/TN/FP/FN + 8 metrics."""
    n_m = len(test_m_ids)
    n_g = len(test_g_ids)
    if not rules:
        tp, fp = 0, 0
        fn, tn = n_m, n_g
    else:
        m_mat = encode_samples_matrix(test_m_ids, id_to_col)
        g_mat = encode_samples_matrix(test_g_ids, id_to_col)
        m_hits = compute_rule_match_matrix(m_mat, rules, id_to_col)
        g_hits = compute_rule_match_matrix(g_mat, rules, id_to_col)
        tp = int(m_hits.any(axis=1).sum()) if n_m > 0 else 0
        fn = n_m - tp
        fp = int(g_hits.any(axis=1).sum()) if n_g > 0 else 0
        tn = n_g - fp

    y_true = np.array([1] * n_m + [0] * n_g, dtype=np.int32)
    y_pred = np.array([1] * tp + [0] * fn + [1] * fp + [0] * tn, dtype=np.int32)

    acc = float(accuracy_score(y_true, y_pred)) if len(y_true) > 0 else 0.0
    prec = float(precision_score(y_true, y_pred, zero_division=0))
    tpr = float(recall_score(y_true, y_pred, zero_division=0))
    fpr = float(fp / n_g) if n_g > 0 else 0.0
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    try:
        auc = float(roc_auc_score(y_true, y_pred))
    except ValueError:
        auc = 0.5
    mcc = float(matthews_corrcoef(y_true, y_pred)) if len(np.unique(y_true)) > 1 else 0.0
    kappa = float(cohen_kappa_score(y_true, y_pred)) if len(np.unique(y_true)) > 1 else 0.0

    return {
        "TP": int(tp),
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "ACC": round(acc, 4),
        "PREC": round(prec, 4),
        "TPR": round(tpr, 4),
        "FPR": round(fpr, 4),
        "F1": round(f1, 4),
        "AUC": round(auc, 4),
        "MCC": round(mcc, 4),
        "Kappa": round(kappa, 4),
    }


# Phase 1+ (Parameterized Quartiles + M1 Class-Balanced Discriminative Scoring)
def compute_parameterized_quantiles(
    scores: Sequence[float],
    q_low: float,
    q_high: float,
) -> Dict[str, float]:
    """
    Compute (Q0, Q_low, Q2, Q_high, Q4). Uses exact paper median-of-halves when
    (q_low, q_high) == (25.0, 75.0) to preserve exact Baseline reproducibility.
    """
    if abs(q_low - 25.0) < 1e-9 and abs(q_high - 75.0) < 1e-9:
        return compute_quartiles_paper(scores)

    arr = np.sort(np.asarray(list(scores), dtype=np.float64))
    if len(arr) == 0:
        return {"Q0": 0.0, "Q1": 0.0, "Q2": 0.0, "Q3": 0.0, "Q4": 0.0}
    return {
        "Q0": float(arr[0]),
        "Q1": float(np.percentile(arr, q_low)),
        "Q2": float(np.median(arr)),
        "Q3": float(np.percentile(arr, q_high)),
        "Q4": float(arr[-1]),
    }


def run_modified_phase1(
    malware_sequences: Sequence[Sequence[str]],
    goodware_sequences: Sequence[Sequence[str]],
    config: ApiaryModifiedConfig,
) -> ModifiedPhase1Output:
    """Execute Phase 1 with FT-1 parameterized cutoffs and optional M1 scoring."""
    config.validate()
    clean_m = validate_api_sequences(malware_sequences, label="malware_sequences")
    clean_g = validate_api_sequences(goodware_sequences, label="goodware_sequences")

    t0 = time.perf_counter()
    m_sets_raw = [set(seq) for seq in clean_m]
    g_sets_raw = [set(seq) for seq in clean_g]

    a0_vocab: Set[str] = set().union(*m_sets_raw, *g_sets_raw)
    a1_vocab = filter_noisy_apis(a0_vocab)

    sorted_a1 = sorted(a1_vocab)
    api_to_id = {api: idx + 1 for idx, api in enumerate(sorted_a1)}
    id_to_api = {idx + 1: api for idx, api in enumerate(sorted_a1)}

    m_a1: List[frozenset[int]] = list(
        dict.fromkeys(
            frozenset(api_to_id[a] for a in s if a in api_to_id)
            for s in m_sets_raw
            if any(a in api_to_id for a in s)
        )
    )
    g_a1: List[frozenset[int]] = list(
        dict.fromkeys(
            frozenset(api_to_id[a] for a in s if a in api_to_id)
            for s in g_sets_raw
            if any(a in api_to_id for a in s)
        )
    )

    num_m = max(len(m_a1), 1)
    num_g = max(len(g_a1), 1)

    m_freq: Dict[int, int] = {i: 0 for i in id_to_api}
    g_freq: Dict[int, int] = {i: 0 for i in id_to_api}
    for s in m_a1:
        for i in s:
            m_freq[i] += 1
    for s in g_a1:
        for i in s:
            g_freq[i] += 1

    sigma_by_id: Dict[int, float] = {}
    raw_lor_by_id: Dict[int, float] = {}
    score_by_id: Dict[int, float] = {}
    alpha = config.m1_laplace_alpha
    beta = config.m1_beta if config.use_m1 else 0.0

    for i in id_to_api:
        sig = (m_freq[i] / num_m) - (g_freq[i] / num_g)
        sigma_by_id[i] = sig
        if config.use_m1 and beta > 0.0:
            p_m = (m_freq[i] + alpha) / (num_m + 2.0 * alpha)
            p_g = (g_freq[i] + alpha) / (num_g + 2.0 * alpha)
            odds_ratio = (p_m * (1.0 - p_g)) / max(p_g * (1.0 - p_m), 1e-12)
            raw_lor_by_id[i] = math.tanh(0.5 * math.log(max(odds_ratio, 1e-12)))

    if config.use_m1 and beta > 0.0 and raw_lor_by_id:
        # Zero-center normalized log-odds so class imbalance does not shift Q1/Q3 across 0
        lor_med = float(np.median(list(raw_lor_by_id.values())))
        for i in id_to_api:
            lor_centered = max(-1.0, min(1.0, raw_lor_by_id[i] - lor_med))
            score_by_id[i] = (1.0 - beta) * sigma_by_id[i] + beta * lor_centered
    else:
        score_by_id = dict(sigma_by_id)

    quartiles = compute_parameterized_quantiles(
        list(score_by_id.values()),
        q_low=config.q_low,
        q_high=config.q_high,
    )
    a2_ids = select_a2_by_eq3(score_by_id, quartiles)
    a2_vocab = {id_to_api[i] for i in a2_ids}

    m_a2: List[frozenset[int]] = list(
        dict.fromkeys(frozenset(s & a2_ids) for s in m_a1 if len(s & a2_ids) > 0)
    )
    g_a2: List[frozenset[int]] = list(
        dict.fromkeys(frozenset(s & a2_ids) for s in g_a1 if len(s & a2_ids) > 0)
    )

    sorted_a2_ids = sorted(a2_ids)
    id_to_col = {aid: idx for idx, aid in enumerate(sorted_a2_ids)}

    all_lengths = [len(s) for s in m_a2] + [len(s) for s in g_a2]
    v_min = max(min(all_lengths) if all_lengths else config.v_min_floor, config.v_min_floor)

    score_vals = np.asarray(list(score_by_id.values()), dtype=np.float64)
    p_gamma_score = float(np.percentile(score_vals, config.p_gamma)) if len(score_vals) > 0 else 0.0

    prep_time = time.perf_counter() - t0
    return ModifiedPhase1Output(
        a0_vocab=a0_vocab,
        a1_vocab=a1_vocab,
        api_to_id=api_to_id,
        id_to_api=id_to_api,
        m_a1=m_a1,
        g_a1=g_a1,
        sigma_by_id=sigma_by_id,
        score_by_id=score_by_id,
        quartiles=quartiles,
        a2_ids=a2_ids,
        a2_vocab=a2_vocab,
        m_a2=m_a2,
        g_a2=g_a2,
        sorted_a2_ids=sorted_a2_ids,
        id_to_col=id_to_col,
        v_min=v_min,
        p_gamma_score=p_gamma_score,
        prep_time_sec=prep_time,
    )


# Phase 2+ (Model Generation + M2 Delta Pruning & Soft k-of-n)
def _greedy_delta_negations(
    pos_set: frozenset[int],
    superset_goodware: Sequence[frozenset[int]],
    score_by_id: Dict[int, float],
    forbidden_neg: Optional[frozenset[int]] = None,
) -> Tuple[frozenset[int], bool]:
    """
    Greedy set-cover selection of negation APIs blocking all `superset_goodware`.
    Never selects any API in `pos_set` or `forbidden_neg` (guaranteeing the rule
    never self-blocks its own source malware sample).
    Returns `(neg_selected, all_blocked)`.
    """
    blocked_pool = pos_set if forbidden_neg is None else (pos_set | forbidden_neg)
    rem_g = list(superset_goodware)
    neg_selected: Set[int] = set()
    while rem_g:
        freq_map: Dict[int, int] = {}
        for g_sup in rem_g:
            for aid in g_sup:
                if aid not in blocked_pool and aid not in neg_selected:
                    freq_map[aid] = freq_map.get(aid, 0) + 1
        if not freq_map:
            break
        best_neg_api = max(
            freq_map.keys(),
            key=lambda a: (freq_map[a], -score_by_id[a], -a),
        )
        neg_selected.add(best_neg_api)
        rem_g = [g_sup for g_sup in rem_g if best_neg_api not in g_sup]
    return frozenset(neg_selected), (len(rem_g) == 0)


def _prune_delta_rule_m2(
    m_set: frozenset[int],
    orig_neg: frozenset[int],
    g_a2: Sequence[frozenset[int]],
    g_mat: np.ndarray,
    g_lengths: np.ndarray,
    id_to_col: Dict[int, int],
    score_by_id: Dict[int, float],
    v_min: int,
    config: ApiaryModifiedConfig,
) -> Tuple[frozenset[int], frozenset[int], bool]:
    """
    M2 Delta Positive Pruning: trim overly long Delta positive API sets by keeping
    top-scoring APIs while guaranteeing:
      1. 0 training-goodware false positives (`all_blocked == True`),
      2. Negation APIs are strictly disjoint from original `m_set` (never self-blocking),
      3. Negation count does not exceed original negation fragility.
    """
    m_len = len(m_set)
    target_len = max(
        v_min,
        min(m_len, config.max_pos_delta, int(math.ceil(config.delta_keep_ratio * m_len))),
    )
    if target_len >= m_len:
        return m_set, orig_neg, False

    sorted_desc = sorted(m_set, key=lambda a: (-score_by_id[a], a))
    pruned_pos = frozenset(sorted_desc[:target_len])
    pruned_cols = [id_to_col[aid] for aid in pruned_pos]
    overlaps = g_mat[:, pruned_cols].sum(axis=1)
    dists = len(pruned_pos) - overlaps

    # If pruned_pos becomes identical to any goodware sample, no negation can block it
    if np.any((dists == 0) & (g_lengths == len(pruned_pos))):
        return m_set, orig_neg, False

    sup_idx = np.where((dists == 0) & (g_lengths > len(pruned_pos)))[0]
    if len(sup_idx) == 0:
        return pruned_pos, frozenset(), True

    new_neg, all_blocked = _greedy_delta_negations(
        pruned_pos,
        [g_a2[idx] for idx in sup_idx],
        score_by_id,
        forbidden_neg=m_set,
    )
    max_allowed_neg = min(len(orig_neg), config.max_neg_delta)
    if all_blocked and len(new_neg) <= max_allowed_neg:
        return pruned_pos, new_neg, True

    return m_set, orig_neg, False


def _apply_soft_k_of_n_m2(
    candidates: List[ModifiedRuleModel],
    train_g_mat: np.ndarray,
    val_g_mat: np.ndarray,
    id_to_col: Dict[int, int],
    v_min: int,
    config: ApiaryModifiedConfig,
) -> Tuple[List[ModifiedRuleModel], int]:
    """
    M2 Soft k-of-n Relaxation: relax `all of ($pos*)` to `k of ($pos*)` ONLY when
    the softened rule does NOT increase FP on Inner Validation AND does NOT introduce
    new FP on Inner-Train Goodware.
    """
    if not candidates or config.k_ratio >= 1.0 - 1e-9:
        return candidates, 0

    strict_val_g_hits = compute_rule_match_matrix(val_g_mat, candidates, id_to_col)
    strict_tr_g_hits = compute_rule_match_matrix(train_g_mat, candidates, id_to_col)
    strict_val_fps = strict_val_g_hits.sum(axis=0) if val_g_mat.shape[0] > 0 else np.zeros(len(candidates), dtype=int)
    strict_tr_fps = strict_tr_g_hits.sum(axis=0) if train_g_mat.shape[0] > 0 else np.zeros(len(candidates), dtype=int)

    # Identify rules eligible for softening (length >= soft_min_pos_len)
    eligible_idx: List[int] = []
    trial_rules: List[ModifiedRuleModel] = []
    for idx, rule in enumerate(candidates):
        n = len(rule.pos_apis)
        if rule.category == "Nu" or n < config.soft_min_pos_len:
            continue
        k_cand = max(v_min, int(math.ceil(config.k_ratio * n)))
        if k_cand < n:
            eligible_idx.append(idx)
            trial_rules.append(
                ModifiedRuleModel(
                    category=rule.category,
                    pos_apis=rule.pos_apis,
                    neg_apis=rule.neg_apis,
                    k_min=k_cand,
                )
            )

    if not trial_rules:
        return candidates, 0

    soft_val_g_hits = compute_rule_match_matrix(val_g_mat, trial_rules, id_to_col)
    soft_tr_g_hits = compute_rule_match_matrix(train_g_mat, trial_rules, id_to_col)
    soft_val_fps = soft_val_g_hits.sum(axis=0) if val_g_mat.shape[0] > 0 else np.zeros(len(trial_rules), dtype=int)
    soft_tr_fps = soft_tr_g_hits.sum(axis=0) if train_g_mat.shape[0] > 0 else np.zeros(len(trial_rules), dtype=int)

    updated = list(candidates)
    softened_count = 0
    retry_idx: List[int] = []
    retry_rules: List[ModifiedRuleModel] = []

    for t_pos, orig_idx in enumerate(eligible_idx):
        if soft_val_fps[t_pos] <= strict_val_fps[orig_idx] and soft_tr_fps[t_pos] <= strict_tr_fps[orig_idx]:
            updated[orig_idx] = trial_rules[t_pos]
            softened_count += 1
        else:
            # Try tighter midpoint between k_cand and n
            orig_rule = candidates[orig_idx]
            n = len(orig_rule.pos_apis)
            k_mid = (trial_rules[t_pos].k_min + n + 1) // 2
            if k_mid < n:
                retry_idx.append(orig_idx)
                retry_rules.append(
                    ModifiedRuleModel(
                        category=orig_rule.category,
                        pos_apis=orig_rule.pos_apis,
                        neg_apis=orig_rule.neg_apis,
                        k_min=k_mid,
                    )
                )

    if retry_rules:
        mid_val_g_hits = compute_rule_match_matrix(val_g_mat, retry_rules, id_to_col)
        mid_tr_g_hits = compute_rule_match_matrix(train_g_mat, retry_rules, id_to_col)
        mid_val_fps = mid_val_g_hits.sum(axis=0) if val_g_mat.shape[0] > 0 else np.zeros(len(retry_rules), dtype=int)
        mid_tr_fps = mid_tr_g_hits.sum(axis=0) if train_g_mat.shape[0] > 0 else np.zeros(len(retry_rules), dtype=int)
        for t_pos, orig_idx in enumerate(retry_idx):
            if mid_val_fps[t_pos] <= strict_val_fps[orig_idx] and mid_tr_fps[t_pos] <= strict_tr_fps[orig_idx]:
                updated[orig_idx] = retry_rules[t_pos]
                softened_count += 1

    return updated, softened_count


# Phase 3+ (Standard Synthesis OR M3 Validation Pruning + Cross-Category + Set-Cover)
def _is_rule_subsumed_by(existing: ModifiedRuleModel, cand: ModifiedRuleModel) -> bool:
    r"""
    Mathematically sound subsumption check for k-of-n rules:
    `existing` subsumes `cand` iff every sample matching `cand` MUST match `existing`.
    Conditions:
      1. existing.pos_apis <= cand.pos_apis
      2. existing.neg_apis <= cand.neg_apis
      3. cand.k_min - |cand.pos_apis \ existing.pos_apis| >= existing.k_min
    """
    if len(existing.pos_apis) > len(cand.pos_apis) or len(existing.neg_apis) > len(cand.neg_apis):
        return False
    if not (existing.pos_apis <= cand.pos_apis and existing.neg_apis <= cand.neg_apis):
        return False
    extra_pos = len(cand.pos_apis) - len(existing.pos_apis)
    return (cand.k_min - extra_pos) >= existing.k_min


def synthesize_rules_subsumption(
    models: Sequence[ModifiedRuleModel],
    cross_category: bool = False,
) -> List[ModifiedRuleModel]:
    """Remove logically subsumed rules within each category or across all categories."""
    if not models:
        return []

    if not cross_category:
        out: List[ModifiedRuleModel] = []
        for cat in ("Lambda", "Delta", "Gamma", "Nu"):
            cat_models = [m for m in models if m.category == cat]
            out.extend(synthesize_rules_subsumption(cat_models, cross_category=True))
        return out

    # Deduplicate by (pos_apis, neg_apis, k_min) keeping best provenance stats
    best_by_key: Dict[Tuple[frozenset[int], frozenset[int], int], ModifiedRuleModel] = {}
    for m in models:
        key = (m.pos_apis, m.neg_apis, m.k_min)
        prev = best_by_key.get(key)
        if prev is None or (m.val_fp < prev.val_fp) or (m.val_fp == prev.val_fp and m.train_support > prev.train_support):
            best_by_key[key] = m

    unique_models = sorted(
        best_by_key.values(),
        key=lambda r: (len(r.pos_apis) + len(r.neg_apis), r.k_min, r.val_fp, -r.train_support),
    )

    synthesized: List[ModifiedRuleModel] = []
    by_anchor: Dict[int, List[ModifiedRuleModel]] = {}

    for cand in unique_models:
        is_subsumed = False
        for aid in cand.pos_apis:
            bucket = by_anchor.get(aid)
            if not bucket:
                continue
            for existing in bucket:
                if _is_rule_subsumed_by(existing, cand):
                    is_subsumed = True
                    break
            if is_subsumed:
                break

        if not is_subsumed:
            synthesized.append(cand)
            if cand.pos_apis:
                by_anchor.setdefault(min(cand.pos_apis), []).append(cand)

    return synthesized


def greedy_set_cover_consolidate(
    rules: Sequence[ModifiedRuleModel],
    train_m_mat: np.ndarray,
    id_to_col: Dict[int, int],
    coverage_alpha: float,
    cover_depth: int = 2,
) -> List[ModifiedRuleModel]:
    """
    M3 Redundancy-Aware Greedy Set-Cover Consolidation: select a compact subset of
    rules covering at least `coverage_alpha` of coverable training malware up to
    `cover_depth` independent detections per sample (preserving Lambda/Delta diversity
    on unseen variants while removing redundant clusters).
    """
    if not rules or train_m_mat.shape[0] == 0:
        return list(rules)

    cov_mat = compute_rule_match_matrix(train_m_mat, rules, id_to_col)  # (N_m, R)
    max_possible_depth = np.minimum(cov_mat.sum(axis=1), cover_depth)
    total_target_units = int(math.ceil(coverage_alpha * int(max_possible_depth.sum())))
    if total_target_units <= 0:
        return list(rules)

    covered_counts = np.zeros(train_m_mat.shape[0], dtype=np.int32)
    selected_indices: List[int] = []
    available = np.ones(len(rules), dtype=bool)

    penalties = np.array(
        [1.0 + 3.0 * r.val_fp + 0.02 * (len(r.pos_apis) + len(r.neg_apis)) for r in rules],
        dtype=np.float64,
    )

    while int(covered_counts.sum()) < total_target_units:
        needs_more = covered_counts < max_possible_depth
        if not needs_more.any():
            break
        gains = cov_mat[needs_more].sum(axis=0).astype(np.float64)
        gains[~available] = 0.0
        scores = gains / penalties
        best_idx = int(np.argmax(scores))
        if gains[best_idx] <= 0.0:
            break
        selected_indices.append(best_idx)
        available[best_idx] = False
        inc = cov_mat[:, best_idx] & needs_more
        covered_counts[inc] += 1

    return [rules[idx] for idx in selected_indices]


# End-to-End Fit Routine (Strictly Using Training Data Only - Zero Test Leakage)
def _select_categories_by_combo(
    lambda_list: List[ModifiedRuleModel],
    delta_list: List[ModifiedRuleModel],
    gamma_list: List[ModifiedRuleModel],
    nu_list: List[ModifiedRuleModel],
    combo: str,
) -> List[ModifiedRuleModel]:
    if combo == "Lambda":
        return list(lambda_list)
    if combo == "Lambda U Delta":
        return list(lambda_list) + list(delta_list)
    if combo == "Lambda U Delta U Gamma":
        return list(lambda_list) + list(delta_list) + list(gamma_list)
    return list(lambda_list) + list(delta_list) + list(gamma_list) + list(nu_list)


def fit_modified_apiary(
    dataset_id: str,
    malware_train: Sequence[Sequence[str]],
    goodware_train: Sequence[Sequence[str]],
    config: ApiaryModifiedConfig,
    val_malware: Optional[Sequence[Sequence[str]]] = None,
    val_goodware: Optional[Sequence[Sequence[str]]] = None,
    precomputed_phase1: Optional[ModifiedPhase1Output] = None,
) -> ModifiedApiaryOutput:
    """
    Fit APIARY (Baseline / Fine-tuned / APIARY-M) strictly on training data.
    If `use_m2` or `use_m3` is enabled and explicit `(val_malware, val_goodware)`
    are not supplied, an internal stratified Inner Validation split (default 20%)
    is carved out of `(malware_train, goodware_train)` automatically.
    """
    config.validate()
    if not isinstance(dataset_id, str) or not dataset_id.strip():
        raise ValueError("dataset_id must be a non-empty string.")

    clean_m_all = validate_api_sequences(malware_train, label="malware_train")
    clean_g_all = validate_api_sequences(goodware_train, label="goodware_train")

    needs_inner_val = config.use_m2 or config.use_m3
    if val_malware is not None and val_goodware is not None:
        inner_m_train = clean_m_all
        inner_g_train = clean_g_all
        inner_m_val = validate_api_sequences(val_malware, label="val_malware")
        inner_g_val = validate_api_sequences(val_goodware, label="val_goodware")
    elif needs_inner_val and len(clean_m_all) >= 5 and len(clean_g_all) >= 5:
        inner_m_train, inner_m_val = train_test_split(
            clean_m_all, test_size=config.inner_val_ratio, random_state=config.random_seed
        )
        inner_g_train, inner_g_val = train_test_split(
            clean_g_all, test_size=config.inner_val_ratio, random_state=config.random_seed
        )
    else:
        inner_m_train = clean_m_all
        inner_g_train = clean_g_all
        inner_m_val = clean_m_all
        inner_g_val = clean_g_all

    phase1 = (
        precomputed_phase1
        if precomputed_phase1 is not None
        else run_modified_phase1(inner_m_train, inner_g_train, config)
    )

    t_gen0 = time.perf_counter()
    m_a2 = phase1.m_a2
    g_a2 = phase1.g_a2
    score = phase1.score_by_id
    v_min = phase1.v_min
    p_gamma_val = phase1.p_gamma_score
    d_min = config.d_min
    id_to_col = phase1.id_to_col
    num_cols = len(phase1.sorted_a2_ids)
    num_g = len(g_a2)

    g_mat_int = np.zeros((num_g, num_cols), dtype=np.int16)
    g_lengths = np.zeros(num_g, dtype=np.int16)
    g_set_lookup: Set[frozenset[int]] = set(g_a2)

    for g_idx, g_set in enumerate(g_a2):
        g_lengths[g_idx] = len(g_set)
        for aid in g_set:
            g_mat_int[g_idx, id_to_col[aid]] = 1

    lambda_raw: List[ModifiedRuleModel] = []
    delta_raw: List[ModifiedRuleModel] = []
    gamma_raw: List[ModifiedRuleModel] = []
    nu_raw: List[ModifiedRuleModel] = []
    delta_pruned_count = 0

    for m_set in m_a2:
        m_len = len(m_set)
        if m_len == 0:
            continue

        m_cols = [id_to_col[aid] for aid in m_set]
        if num_g > 0:
            overlaps = g_mat_int[:, m_cols].sum(axis=1)
            dists = m_len - overlaps
        else:
            dists = np.zeros(0, dtype=np.int16)

        # 1) Non-regular: m_A2 == g_A2
        if m_set in g_set_lookup:
            chi_sub_cnt = sum(1 for aid in m_set if score[aid] > p_gamma_val)
            if chi_sub_cnt >= v_min:
                gamma_raw.append(ModifiedRuleModel("Gamma", m_set))
            else:
                nu_raw.append(ModifiedRuleModel("Nu", m_set))
            continue

        # 2) Mild-regular: exists at least one superset in goodware (m_A2 < g_A2)
        superset_indices = np.where((dists == 0) & (g_lengths > m_len))[0]
        if len(superset_indices) > 0:
            neg_selected, _ = _greedy_delta_negations(
                m_set,
                [g_a2[idx] for idx in superset_indices],
                score,
            )
            pos_final, neg_final = m_set, neg_selected
            if config.use_m2:
                pos_final, neg_final, was_pruned = _prune_delta_rule_m2(
                    m_set,
                    neg_selected,
                    g_a2,
                    g_mat_int,
                    g_lengths,
                    id_to_col,
                    score,
                    v_min,
                    config,
                )
                if was_pruned:
                    delta_pruned_count += 1
            delta_raw.append(ModifiedRuleModel("Delta", pos_final, neg_final))
            continue

        # 3) Regular model (Lambda)
        if num_g == 0:
            lambda_raw.append(ModifiedRuleModel("Lambda", m_set))
            continue

        min_k = int(np.argmin(dists))
        d0k_len = int(dists[min_k])
        eta = d0k_len - d_min
        if eta > 0 and eta <= (m_len - v_min):
            m_sorted_asc = sorted(m_set, key=lambda a: (score[a], a))
            lam1_set = frozenset(m_sorted_asc[eta:])
        else:
            lam1_set = m_set

        lam1_cols = [id_to_col[aid] for aid in lam1_set]
        lam1_dists = len(lam1_set) - g_mat_int[:, lam1_cols].sum(axis=1)
        min_k1 = int(np.argmin(lam1_dists))

        lam_curr: Set[int] = set(lam1_set - g_a2[min_k1])
        m_sorted_desc = sorted(m_set, key=lambda a: (-score[a], a))

        target_min_len = min(v_min, m_len)
        for aid in m_sorted_desc:
            if len(lam_curr) >= target_min_len:
                break
            lam_curr.add(aid)

        if len(lam_curr) < m_len:
            curr_cols = [id_to_col[aid] for aid in lam_curr]
            curr_dists = len(lam_curr) - g_mat_int[:, curr_cols].sum(axis=1)
            violating = np.where((curr_dists < d_min) & (dists >= d_min))[0]
            while len(violating) > 0 and len(lam_curr) < m_len:
                gk_set = g_a2[int(violating[0])]
                added_any = False
                for aid in m_sorted_desc:
                    if aid not in lam_curr and aid not in gk_set:
                        lam_curr.add(aid)
                        added_any = True
                        break
                if not added_any:
                    break
                curr_cols = [id_to_col[aid] for aid in lam_curr]
                curr_dists = len(lam_curr) - g_mat_int[:, curr_cols].sum(axis=1)
                violating = np.where((curr_dists < d_min) & (dists >= d_min))[0]

        lambda_raw.append(ModifiedRuleModel("Lambda", frozenset(lam_curr)))

    raw_counts = {
        "Lambda": len(lambda_raw),
        "Delta": len(delta_raw),
        "Gamma": len(gamma_raw),
        "Nu": len(nu_raw),
    }

    selected_raw = _select_categories_by_combo(
        lambda_raw, delta_raw, gamma_raw, nu_raw, config.rule_combination
    )
    total_raw_selected = len(selected_raw)
    gen_time = time.perf_counter() - t_gen0

    # Pre-encode train & inner-val matrices for M2/M3 and provenance stats
    api_to_id = phase1.api_to_id
    tr_m_ids = [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in inner_m_train]
    tr_g_ids = [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in inner_g_train]
    val_m_ids = [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in inner_m_val]
    val_g_ids = [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in inner_g_val]

    tr_m_mat = encode_samples_matrix(tr_m_ids, id_to_col)
    tr_g_mat = encode_samples_matrix(tr_g_ids, id_to_col)
    val_m_mat = encode_samples_matrix(val_m_ids, id_to_col)
    val_g_mat = encode_samples_matrix(val_g_ids, id_to_col)

    # Phase 3+
    t_syn0 = time.perf_counter()
    working = list(selected_raw)
    softened_count = 0
    pruned_by_val_count = 0
    subsumed_count = 0
    set_cover_dropped_count = 0

    # Step 3.0: Standard within-category subsumption first (reduces M2/M3 workload identically)
    before_sub0 = len(working)
    working = synthesize_rules_subsumption(working, cross_category=False)
    subsumed_count += before_sub0 - len(working)

    # Step 3.1 (M2): Soft k-of-n relaxation with strict Inner-Validation FP guard
    if config.use_m2 and working:
        working, softened_count = _apply_soft_k_of_n_m2(
            working, tr_g_mat, val_g_mat, id_to_col, v_min, config
        )

    # Annotate provenance metrics (train_support, val_tp, val_fp, val_precision)
    if working:
        tr_hits = compute_rule_match_matrix(tr_m_mat, working, id_to_col)
        val_m_hits = compute_rule_match_matrix(val_m_mat, working, id_to_col)
        val_g_hits = compute_rule_match_matrix(val_g_mat, working, id_to_col)
        tr_sups = tr_hits.sum(axis=0)
        v_tps = val_m_hits.sum(axis=0) if val_m_mat.shape[0] > 0 else np.zeros(len(working), dtype=int)
        v_fps = val_g_hits.sum(axis=0) if val_g_mat.shape[0] > 0 else np.zeros(len(working), dtype=int)

        annotated: List[ModifiedRuleModel] = []
        for idx, r in enumerate(working):
            tp_i = int(v_tps[idx])
            fp_i = int(v_fps[idx])
            prec_i = float(tp_i / (tp_i + fp_i)) if (tp_i + fp_i) > 0 else 1.0
            annotated.append(
                ModifiedRuleModel(
                    category=r.category,
                    pos_apis=r.pos_apis,
                    neg_apis=r.neg_apis,
                    k_min=r.k_min,
                    train_support=int(tr_sups[idx]),
                    val_tp=tp_i,
                    val_fp=fp_i,
                    val_precision=round(prec_i, 4),
                )
            )
        working = annotated

    # Step 3.2 (M3): Validation-Guided Pruning + Cross-Category Subsumption + Greedy Set-Cover
    if config.use_m3 and working:
        n_val_g = max(len(val_g_ids), 1)
        kept: List[ModifiedRuleModel] = []
        for r in working:
            val_fpr = r.val_fp / n_val_g
            is_fp_exploder = (
                r.val_fp > 0
                and (
                    val_fpr > config.max_rule_val_fpr
                    or r.val_precision < config.min_rule_val_precision
                    or r.val_tp == 0
                )
            )
            if is_fp_exploder or r.train_support < config.min_train_support:
                pruned_by_val_count += 1
            else:
                kept.append(r)

        # Safety fallback: if pruning dropped every single rule, keep the safest rules
        if not kept and working:
            kept = sorted(working, key=lambda r: (r.val_fp, -r.val_precision, -r.train_support))[: max(1, len(working) // 4)]
            pruned_by_val_count = len(working) - len(kept)

        working = kept

        # Cross-category subsumption
        before_cross = len(working)
        working = synthesize_rules_subsumption(working, cross_category=True)
        subsumed_count += before_cross - len(working)

        # Greedy Set-Cover consolidation
        before_sc = len(working)
        working = greedy_set_cover_consolidate(
            working,
            tr_m_mat,
            id_to_col,
            config.coverage_alpha,
            cover_depth=config.set_cover_depth,
        )
        set_cover_dropped_count = before_sc - len(working)

    synth_time = time.perf_counter() - t_syn0

    after_counts = {
        cat: sum(1 for r in working if r.category == cat)
        for cat in ("Lambda", "Delta", "Gamma", "Nu")
    }
    total_final = len(working)
    overall_red = (
        round(((total_raw_selected - total_final) / total_raw_selected * 100.0), 2)
        if total_raw_selected > 0
        else 0.0
    )

    return ModifiedApiaryOutput(
        dataset_id=dataset_id.strip(),
        config=config,
        phase1=phase1,
        raw_counts=raw_counts,
        after_phase3_counts=after_counts,
        pruned_by_val_count=pruned_by_val_count,
        subsumed_count=subsumed_count,
        set_cover_dropped_count=set_cover_dropped_count,
        softened_rules_count=softened_count,
        delta_pruned_count=delta_pruned_count,
        total_raw_models=total_raw_selected,
        total_final_models=total_final,
        overall_reduction_pct=overall_red,
        rules=working,
        gen_time_sec=round(gen_time, 4),
        synth_time_sec=round(synth_time, 4),
    )


# Phase 4+ (M4: YARA 4.5.5 Provenance Export & Compiler Validation)
def format_modified_yara_rule(
    rule_idx: int,
    dataset_id: str,
    config: ApiaryModifiedConfig,
    model: ModifiedRuleModel,
    id_to_api: Dict[int, str],
    generated_utc: Optional[str] = None,
) -> str:
    """
    Format a ModifiedRuleModel into valid YARA 4.5.5 syntax with full provenance `meta:`
    and `k of ($pos*) [and not any of ($neg*)]` condition.
    """
    safe_ds = re.sub(r"[^a-zA-Z0-9_]", "_", dataset_id)
    rule_name = f"APIARYM_{safe_ds}_{model.category}_d{config.d_min}_{rule_idx:04d}"
    ts_utc = generated_utc or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    str_lines: List[str] = []
    for p_idx, aid in enumerate(sorted(model.pos_apis)):
        api_lit = id_to_api[aid].replace("\\", "\\\\").replace('"', '\\"')
        str_lines.append(f'        $pos{p_idx} = "{api_lit}" ascii wide fullword')

    for n_idx, aid in enumerate(sorted(model.neg_apis)):
        api_lit = id_to_api[aid].replace("\\", "\\\\").replace('"', '\\"')
        str_lines.append(f'        $neg{n_idx} = "{api_lit}" ascii wide fullword')

    n_pos = len(model.pos_apis)
    if model.k_min >= n_pos:
        pos_expr = "all of ($pos*)"
    else:
        pos_expr = f"{model.k_min} of ($pos*)"

    if model.neg_apis:
        cond_expr = f"{pos_expr} and not any of ($neg*)"
    else:
        cond_expr = pos_expr

    strings_block = "\n".join(str_lines)
    return (
        f"rule {rule_name} {{\n"
        f"    meta:\n"
        f'        source = "{dataset_id}"\n'
        f'        generated_utc = "{ts_utc}"\n'
        f'        model_version = "{config.model_version}"\n'
        f'        category = "{model.category}"\n'
        f"        train_support = {model.train_support}\n"
        f'        val_precision = "{model.val_precision:.4f}"\n'
        f"        val_fp = {model.val_fp}\n"
        f"        d_min = {config.d_min}\n"
        f'        k_ratio = "{model.k_ratio:.4f}"\n'
        f'        config_hash = "{config.config_hash()}"\n'
        f"    strings:\n"
        f"{strings_block}\n"
        f"    condition:\n"
        f"        {cond_expr}\n"
        f"}}\n"
    )


def export_modified_yara_rules(
    output: ModifiedApiaryOutput,
    out_path: str,
    verify_compiler: bool = True,
    yarac_exe: str = YARAC_EXE,
    yara_exe: str = YARA_EXE,
) -> Tuple[str, bool, str]:
    """Export all rules with full provenance metadata and optionally compile via yarac64.exe."""
    parent_dir = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(parent_dir, exist_ok=True)
    ts_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    header = (
        "/*\n"
        f" * {output.config.model_version} Automatic YARA Rule Set (DT135)\n"
        f" * Source Dataset: {output.dataset_id} | Generated UTC: {ts_utc}\n"
        f" * Config Hash: {output.config.config_hash()} | d_MIN = {output.config.d_min} | k_ratio = {output.config.k_ratio}\n"
        f" * Rules: Raw={output.total_raw_models} -> Final={output.total_final_models} (-{output.overall_reduction_pct:.2f}%)\n"
        f" * M2 Softened={output.softened_rules_count}, DeltaPruned={output.delta_pruned_count} | "
        f"M3 ValPruned={output.pruned_by_val_count}, SetCoverDropped={output.set_cover_dropped_count}\n"
        " */\n\n"
    )

    blocks = [header]
    for idx, mdl in enumerate(output.rules, 1):
        blocks.append(
            format_modified_yara_rule(
                idx,
                output.dataset_id,
                output.config,
                mdl,
                output.phase1.id_to_api,
                generated_utc=ts_utc,
            )
        )

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(blocks))

    if not verify_compiler:
        return out_path, True, ""

    comp_rc, scan_rc, stderr = compile_yara_with_yarac(out_path, yarac_exe=yarac_exe, yara_exe=yara_exe)
    return out_path, (comp_rc == 0 and scan_rc == 0), stderr
