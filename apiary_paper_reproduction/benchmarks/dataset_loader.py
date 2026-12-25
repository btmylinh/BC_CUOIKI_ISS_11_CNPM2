"""
Modular dataset loader for the 4 APIARY Paper Table 3 benchmark datasets
stored in `apiary_paper_reproduction/datasets/`.
"""

from __future__ import annotations

import os
from typing import Dict, List, Tuple

import pandas as pd

from apiary_paper_reproduction.run_apiary_paper import DATASETS_DIR

PAPER_BENCHMARK_IDS: Tuple[str, ...] = (
    "kim_2018",
    "syeda_2024",
    "maniriho_2023",
    "oliveira_2019",
)


def load_paper_dataset(dataset_id: str, datasets_dir: str = DATASETS_DIR) -> Dict:
    """Load a single Table 3 benchmark dataset without mutating files on disk."""
    if dataset_id not in PAPER_BENCHMARK_IDS:
        raise ValueError(
            f"Unknown dataset_id '{dataset_id}'. Expected one of {PAPER_BENCHMARK_IDS}."
        )

    if dataset_id == "kim_2018":
        path = os.path.join(datasets_dir, "kim_2018_ntmaldetect", "kim_2018_sequences.csv")
        if not os.path.exists(path):
            raise FileNotFoundError(f"Dataset file not found: {path}")
        df = pd.read_csv(path)
        m_seqs = [
            list(dict.fromkeys(str(r["api_sequence"]).split()))
            for _, r in df[df["label"] == 1].iterrows()
        ]
        g_seqs = [
            list(dict.fromkeys(str(r["api_sequence"]).split()))
            for _, r in df[df["label"] == 0].iterrows()
        ]
        return {
            "dataset_id": "kim_2018",
            "paper_name": "Kim (2018)",
            "table3_malware": 151,
            "table3_goodware": 69,
            "malware_sequences": m_seqs,
            "goodware_sequences": g_seqs,
        }

    if dataset_id == "syeda_2024":
        syeda_dir = os.path.join(datasets_dir, "syeda_2024_windows_pe")
        m_path = os.path.join(syeda_dir, "malware_dataset.csv")
        g_path = os.path.join(syeda_dir, "goodware_dataset.csv")
        if not os.path.exists(m_path) or not os.path.exists(g_path):
            raise FileNotFoundError(f"Syeda dataset files not found in: {syeda_dir}")
        df_m = pd.read_csv(m_path)
        df_g = pd.read_csv(g_path)
        api_cols = [c for c in df_m.columns if c not in ("sha256", "malware", "col_272")]

        m_active = df_m[df_m[api_cols].fillna(0).sum(axis=1) > 0]
        g_active = df_g[df_g[api_cols].fillna(0).sum(axis=1) > 0]

        m_seqs: List[List[str]] = [
            [col for col in api_cols if float(row[col]) > 0]
            for _, row in m_active.iterrows()
        ]
        g_seqs: List[List[str]] = [
            [col for col in api_cols if float(row[col]) > 0]
            for _, row in g_active.iterrows()
        ]
        return {
            "dataset_id": "syeda_2024",
            "paper_name": "Syeda and Asghar (2024)",
            "table3_malware": 574,
            "table3_goodware": 229,
            "malware_sequences": [s for s in m_seqs if s],
            "goodware_sequences": [s for s in g_seqs if s],
        }

    if dataset_id == "maniriho_2023":
        path = os.path.join(datasets_dir, "maniriho_2023_malbehavd_v1", "MalBehavD-V1-dataset.csv")
        if not os.path.exists(path):
            raise FileNotFoundError(f"Dataset file not found: {path}")
        df = pd.read_csv(path, low_memory=False)
        seq_cols = [c for c in df.columns if c not in ("sha256", "labels")]
        m_seqs = [
            list(dict.fromkeys(str(row[c]).strip() for c in seq_cols if pd.notna(row[c]) and str(row[c]).strip()))
            for _, row in df[df["labels"] == 1].iterrows()
        ]
        g_seqs = [
            list(dict.fromkeys(str(row[c]).strip() for c in seq_cols if pd.notna(row[c]) and str(row[c]).strip()))
            for _, row in df[df["labels"] == 0].iterrows()
        ]
        return {
            "dataset_id": "maniriho_2023",
            "paper_name": "Maniriho et al. (2023)",
            "table3_malware": 1285,
            "table3_goodware": 1285,
            "malware_sequences": m_seqs,
            "goodware_sequences": g_seqs,
        }

    # oliveira_2019
    path = os.path.join(
        datasets_dir,
        "oliveira_2019_cuckoo",
        "dynamic_api_call_sequence_per_malware_100_0_306.csv",
    )
    if not os.path.exists(path):
        raise FileNotFoundError(f"Dataset file not found: {path}")
    df = pd.read_csv(path, low_memory=False)
    t_cols = [c for c in df.columns if c.startswith("t_")]
    vals = df[t_cols].astype(str).to_numpy()
    labels = df["malware"].to_numpy()
    m_seqs = [list(dict.fromkeys(vals[i])) for i in range(len(df)) if labels[i] == 1]
    g_seqs = [list(dict.fromkeys(vals[i])) for i in range(len(df)) if labels[i] == 0]
    return {
        "dataset_id": "oliveira_2019",
        "paper_name": "Oliveira (2019)",
        "table3_malware": 42797,
        "table3_goodware": 1079,
        "malware_sequences": m_seqs,
        "goodware_sequences": g_seqs,
    }


def load_all_paper_datasets(datasets_dir: str = DATASETS_DIR) -> Dict[str, Dict]:
    """Load all 4 Table 3 benchmark datasets."""
    return {ds_id: load_paper_dataset(ds_id, datasets_dir=datasets_dir) for ds_id in PAPER_BENCHMARK_IDS}
