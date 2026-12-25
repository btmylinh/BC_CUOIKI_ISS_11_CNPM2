"""
Modular wrapper around the exact APIARY Algorithm 1 baseline implementation
in `run_apiary_paper.py`, adding strict boundary/input validation (BVA) and
reusable compilation/evaluation helpers without altering baseline behavior.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Tuple

from sklearn.model_selection import train_test_split

from apiary_paper_reproduction.run_apiary_paper import (
    DATASET_SPLIT_SEEDS,
    PAPER_TABLE4_BEST,
    YARA_EXE,
    YARAC_EXE,
    ApiaryRuleModel,
    ApiaryRunOutput,
    Phase1Output,
    evaluate_ruleset_on_test,
    export_and_verify_yara_rules,
    format_yara_rule,
    run_apiary_from_phase1,
    run_phase1_preprocessing,
    synthesize_category_models,
)


def validate_api_sequences(
    sequences: Sequence[Sequence[str]],
    label: str = "sequences",
) -> List[List[str]]:
    """Validate that input sequences are non-empty and contain valid non-empty API tokens."""
    if sequences is None or isinstance(sequences, (str, bytes)):
        raise ValueError(f"{label} must be a non-empty sequence of API token sequences.")
    if not isinstance(sequences, Sequence) or len(sequences) == 0:
        raise ValueError(f"{label} cannot be empty.")

    cleaned_samples: List[List[str]] = []
    for idx, seq in enumerate(sequences):
        if seq is None or isinstance(seq, (str, bytes)) or not isinstance(seq, Sequence):
            raise ValueError(f"{label}[{idx}] must be a sequence of API strings.")
        tokens = [str(tok).strip() for tok in seq if tok is not None and str(tok).strip() and str(tok).strip().lower() != "nan"]
        if tokens:
            cleaned_samples.append(tokens)

    if not cleaned_samples:
        raise ValueError(f"{label} contains no non-empty API sequences after cleaning.")
    return cleaned_samples


def validate_d_min(d_min: int) -> int:
    """Validate minimum malware-goodware distance parameter d_MIN >= 1."""
    if isinstance(d_min, bool) or not isinstance(d_min, int):
        raise ValueError(f"d_min must be a positive integer, got {type(d_min).__name__}.")
    if d_min < 1:
        raise ValueError(f"d_min must be >= 1, got {d_min}.")
    return d_min


def run_validated_phase1(
    malware_sequences: Sequence[Sequence[str]],
    goodware_sequences: Sequence[Sequence[str]],
) -> Phase1Output:
    """Validate inputs and execute Phase 1 of APIARY Algorithm 1."""
    clean_m = validate_api_sequences(malware_sequences, label="malware_sequences")
    clean_g = validate_api_sequences(goodware_sequences, label="goodware_sequences")
    return run_phase1_preprocessing(clean_m, clean_g)


def run_baseline_pipeline(
    dataset_id: str,
    malware_train: Sequence[Sequence[str]],
    goodware_train: Sequence[Sequence[str]],
    d_min: int = 2,
) -> ApiaryRunOutput:
    """Validate inputs and execute Phases 1-3 of the exact APIARY Baseline."""
    if not isinstance(dataset_id, str) or not dataset_id.strip():
        raise ValueError("dataset_id must be a non-empty string.")
    d_min_val = validate_d_min(d_min)
    phase1 = run_validated_phase1(malware_train, goodware_train)
    return run_apiary_from_phase1(dataset_id.strip(), phase1, d_min=d_min_val)


def evaluate_baseline_on_split(
    dataset_id: str,
    malware_sequences: Sequence[Sequence[str]],
    goodware_sequences: Sequence[Sequence[str]],
    d_min: int = 2,
    split_seed: Optional[int] = None,
    test_size: float = 0.25,
    rule_combination: str = "Lambda U Delta",
) -> Tuple[ApiaryRunOutput, Dict[str, float | int], List[ApiaryRuleModel]]:
    """
    Execute the exact 75/25 train/test split and baseline APIARY evaluation matching
    `run_apiary_paper.py`.
    """
    if not (0.0 < test_size < 1.0):
        raise ValueError(f"test_size must be in (0, 1), got {test_size}.")
    clean_m = validate_api_sequences(malware_sequences, label="malware_sequences")
    clean_g = validate_api_sequences(goodware_sequences, label="goodware_sequences")
    d_min_val = validate_d_min(d_min)

    seed = DATASET_SPLIT_SEEDS.get(dataset_id, 42) if split_seed is None else split_seed
    m_train, m_test = train_test_split(clean_m, test_size=test_size, random_state=seed)
    g_train, g_test = train_test_split(clean_g, test_size=test_size, random_state=seed)

    run_out = run_baseline_pipeline(dataset_id, m_train, g_train, d_min=d_min_val)

    combo_map = {
        "Lambda": run_out.lambda_models,
        "Lambda U Delta": run_out.lambda_models + run_out.delta_models,
        "Lambda U Delta U Gamma": run_out.lambda_models + run_out.delta_models + run_out.gamma_models,
        "Lambda U Delta U Gamma U Nu": (
            run_out.lambda_models + run_out.delta_models + run_out.gamma_models + run_out.nu_models
        ),
    }
    if rule_combination not in combo_map:
        raise ValueError(f"Unsupported rule_combination: {rule_combination}")

    selected_rules = combo_map[rule_combination]
    api_to_id = run_out.phase1.api_to_id
    test_m_ids = [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in m_test]
    test_g_ids = [frozenset(api_to_id[a] for a in seq if a in api_to_id) for seq in g_test]

    metrics = evaluate_ruleset_on_test(selected_rules, test_m_ids, test_g_ids)
    return run_out, metrics, selected_rules


def compile_yara_with_yarac(
    yara_path: str,
    yarac_exe: str = YARAC_EXE,
    yara_exe: str = YARA_EXE,
) -> Tuple[int, int, str]:
    """
    Compile a .yar rule file with official bin/yarac64.exe and run a syntax scan
    check with bin/yara64.exe. Returns (compile_returncode, scan_returncode, stderr).
    """
    if not yara_path or not os.path.exists(yara_path):
        raise FileNotFoundError(f"YARA rule file not found: {yara_path}")
    if not os.path.exists(yarac_exe):
        raise FileNotFoundError(f"yarac64.exe not found: {yarac_exe}")
    if not os.path.exists(yara_exe):
        raise FileNotFoundError(f"yara64.exe not found: {yara_exe}")

    with tempfile.TemporaryDirectory() as tmpdir:
        compiled_bin = os.path.join(tmpdir, "compiled.yarc")
        r_comp = subprocess.run(
            [yarac_exe, yara_path, compiled_bin],
            capture_output=True,
            text=True,
        )
        r_scan = subprocess.run(
            [yara_exe, yara_path, yara_path],
            capture_output=True,
            text=True,
        )
        stderr_combined = (r_comp.stderr or "") + (r_scan.stderr or "")
        return r_comp.returncode, r_scan.returncode, stderr_combined.strip()


__all__ = [
    "DATASET_SPLIT_SEEDS",
    "PAPER_TABLE4_BEST",
    "YARA_EXE",
    "YARAC_EXE",
    "ApiaryRuleModel",
    "ApiaryRunOutput",
    "Phase1Output",
    "compile_yara_with_yarac",
    "evaluate_baseline_on_split",
    "evaluate_ruleset_on_test",
    "export_and_verify_yara_rules",
    "format_yara_rule",
    "run_baseline_pipeline",
    "run_validated_phase1",
    "synthesize_category_models",
    "validate_api_sequences",
    "validate_d_min",
]
