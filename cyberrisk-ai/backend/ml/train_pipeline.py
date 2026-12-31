"""CICIDS2017 ML training and evaluation pipeline for CyberRisk AI.

Supports two strictly separated, explicitly labeled modes:
1. Real CICIDS2017 mode (default):
   Loads CSV files placed in data/cicids2017/ (one or multiple day files).
   Performs full inspection, cleaning, duplicate removal, label encoding,
   stratified train/test split WITHOUT data leakage, fits preprocessing ONLY
   on training data, trains Random Forest, XGBoost, and Isolation Forest
   (fit strictly on BENIGN training flows), evaluates on the held-out test set,
   and persists Joblib artifacts + feature_schema.json + evaluation_metrics.json.

2. Synthetic validation/demo mode (--demo-synthetic):
   Only used when real CICIDS2017 CSVs have not been downloaded yet, so the
   application pipeline can be tested end-to-end. Every artifact and metric is
   explicitly tagged `data_origin = "synthetic_demo"` and clearly distinguished
   from real CICIDS2017 benchmarks in the UI and API.

Usage:
  python -m backend.ml.train_pipeline                 # Real CICIDS2017 CSVs
  python -m backend.ml.train_pipeline --demo-synthetic  # Explicit demo/validation profile
  python -m backend.ml.train_pipeline --feature-set all # Train on all numeric CSV columns (triggers live mismatch guard!)
"""
from __future__ import annotations

import argparse
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, RobustScaler
from xgboost import XGBClassifier

from backend.config import Config
from backend.logger import get_logger
from backend.ml.feature_mapping import (
    LIVE_COMPATIBLE_FEATURES,
    canonicalize_column_name,
    canonicalize_label,
    check_schema_compatibility,
)

logger = get_logger("ml.train")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_cicids2017_csvs(
    dataset_dir: Path,
    max_rows_per_file: int | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load and inspect one or more CICIDS2017 CSV files."""
    csv_files = sorted(dataset_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(
            f"No CICIDS2017 CSV files found in {dataset_dir}. "
            "Place CSV files there or run with --demo-synthetic for pipeline testing."
        )

    frames: list[pd.DataFrame] = []
    file_reports: list[dict[str, Any]] = []

    for csv_path in csv_files:
        logger.info("Loading dataset file: %s", csv_path.name)
        df = pd.read_csv(
            csv_path,
            encoding="latin1",
            low_memory=False,
            nrows=max_rows_per_file,
        )
        raw_rows = len(df)
        df.columns = [canonicalize_column_name(c) for c in df.columns]
        # Drop duplicate columns if aliases collapsed
        df = df.loc[:, ~df.columns.duplicated()]
        frames.append(df)
        file_reports.append({"file": csv_path.name, "rows_loaded": raw_rows, "columns": len(df.columns)})

    combined = pd.concat(frames, ignore_index=True, sort=False)
    if "Label" not in combined.columns:
        raise ValueError("Dataset is missing a 'Label' column after header canonicalization.")

    inspection = {
        "files": file_reports,
        "raw_total_rows": int(len(combined)),
        "raw_columns": int(len(combined.columns)),
    }
    return combined, inspection


def clean_dataset(
    df: pd.DataFrame,
    feature_set: str = "live_compatible",
    min_class_count: int = 25,
) -> tuple[pd.DataFrame, list[str], dict[str, Any]]:
    """Clean missing/infinite values, remove duplicates, select features, normalize labels."""
    initial_rows = len(df)
    df = df.copy()
    df["Label"] = df["Label"].astype(str).map(canonicalize_label)

    # Identify feature columns
    exclude = {"Label", "Flow ID", "Source IP", "Destination IP", "Timestamp", "Src IP", "Dst IP"}
    if feature_set == "live_compatible":
        available = [f for f in LIVE_COMPATIBLE_FEATURES if f in df.columns]
        missing = [f for f in LIVE_COMPATIBLE_FEATURES if f not in df.columns]
        if missing:
            raise ValueError(
                f"CICIDS2017 CSV is missing {len(missing)} required live-compatible feature(s): {missing}. "
                "Verify CSV format or use --feature-set all."
            )
        selected_features = available
    else:
        selected_features = [c for c in df.columns if c not in exclude]

    # Coerce features strictly to numeric
    for col in selected_features:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # Replace inf/-inf with NaN and drop rows with missing feature values
    df[selected_features] = df[selected_features].replace([np.inf, -np.inf], np.nan)
    nan_count = int(df[selected_features].isna().sum().sum())
    df = df.dropna(subset=selected_features + ["Label"])
    rows_after_nan = len(df)

    # Remove duplicates
    before_dup = len(df)
    df = df.drop_duplicates(subset=selected_features + ["Label"])
    duplicates_removed = before_dup - len(df)

    # Filter extremely rare classes that cannot stratify cleanly
    class_counts = df["Label"].value_counts()
    keep_classes = class_counts[class_counts >= min_class_count].index.tolist()
    dropped_classes = {k: int(v) for k, v in class_counts[class_counts < min_class_count].items()}
    df = df[df["Label"].isin(keep_classes)].reset_index(drop=True)

    quality_report = {
        "initial_rows": int(initial_rows),
        "nan_or_inf_cells_detected": nan_count,
        "rows_dropped_invalid": int(initial_rows - rows_after_nan),
        "duplicates_removed": int(duplicates_removed),
        "dropped_rare_classes": dropped_classes,
        "final_rows": int(len(df)),
        "feature_count": int(len(selected_features)),
        "class_distribution": {k: int(v) for k, v in df["Label"].value_counts().items()},
    }
    return df, selected_features, quality_report


def generate_synthetic_demo_dataset(n_samples: int = 8400, seed: int = 42) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Generate explicitly labeled synthetic flow data mirroring the CICIDS2017 schema.

    THIS IS NOT REAL CICIDS2017 DATA. Used solely to validate the end-to-end
    pipeline and demonstrate model evaluation UI when real CSVs are absent.
    """
    rng = np.random.default_rng(seed)

    profiles: dict[str, dict[str, Any]] = {
        "BENIGN": {
            "weight": 0.48,
            "ports": [443, 80, 53, 8080, 22, 123, 5228],
            "proto": [6, 17, 6, 6, 6, 17, 6],
            "dur": (15000, 450000), "fwd_p": (4, 30), "bwd_p": (3, 35),
            "fwd_len": (40, 220), "bwd_len": (80, 720),
            "iat_mean": (4000, 45000), "syn": (0.2, 1.5), "rst": (0.0, 0.4),
            "fin": (0.2, 1.4), "psh": (0.5, 4.0), "ack": (2.0, 22.0),
        },
        "PortScan": {
            "weight": 0.12,
            "ports": [21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 3306, 3389, 8080],
            "proto": [6],
            "dur": (150, 9000), "fwd_p": (1, 3), "bwd_p": (0, 2),
            "fwd_len": (0, 44), "bwd_len": (0, 28),
            "iat_mean": (50, 2500), "syn": (1.0, 2.2), "rst": (0.6, 1.5),
            "fin": (0.0, 0.2), "psh": (0.0, 0.2), "ack": (0.0, 1.2),
        },
        "DoS Hulk": {
            "weight": 0.10,
            "ports": [80, 443, 8080],
            "proto": [6],
            "dur": (120000, 2500000), "fwd_p": (8, 45), "bwd_p": (4, 30),
            "fwd_len": (200, 620), "bwd_len": (900, 3200),
            "iat_mean": (18000, 260000), "syn": (0.8, 2.0), "rst": (0.1, 0.6),
            "fin": (0.5, 1.8), "psh": (1.5, 6.0), "ack": (4.0, 25.0),
        },
        "DDoS": {
            "weight": 0.10,
            "ports": [80, 443],
            "proto": [6, 17],
            "dur": (80000, 1800000), "fwd_p": (25, 110), "bwd_p": (0, 12),
            "fwd_len": (18, 95), "bwd_len": (0, 450),
            "iat_mean": (1500, 32000), "syn": (1.0, 4.0), "rst": (0.2, 1.2),
            "fin": (0.0, 1.0), "psh": (0.0, 1.5), "ack": (0.5, 8.0),
        },
        "SSH-Patator": {
            "weight": 0.07,
            "ports": [22],
            "proto": [6],
            "dur": (300000, 1600000), "fwd_p": (12, 32), "bwd_p": (10, 32),
            "fwd_len": (65, 190), "bwd_len": (85, 240),
            "iat_mean": (15000, 95000), "syn": (0.8, 1.8), "rst": (0.0, 0.5),
            "fin": (0.6, 1.6), "psh": (5.0, 16.0), "ack": (10.0, 28.0),
        },
        "Web Attack - Brute Force": {
            "weight": 0.06,
            "ports": [80, 443, 8080],
            "proto": [6],
            "dur": (40000, 650000), "fwd_p": (5, 18), "bwd_p": (4, 16),
            "fwd_len": (120, 420), "bwd_len": (140, 560),
            "iat_mean": (6000, 75000), "syn": (0.6, 1.8), "rst": (0.0, 0.4),
            "fin": (0.4, 1.5), "psh": (2.0, 7.0), "ack": (4.0, 14.0),
        },
        "Bot": {
            "weight": 0.07,
            "ports": [8080, 443, 6667, 8443],
            "proto": [6],
            "dur": (20000, 240000), "fwd_p": (3, 10), "bwd_p": (2, 8),
            "fwd_len": (45, 130), "bwd_len": (30, 160),
            "iat_mean": (9000, 52000), "syn": (0.8, 1.5), "rst": (0.3, 1.4),
            "fin": (0.3, 1.2), "psh": (1.0, 3.0), "ack": (2.0, 8.0),
        },
    }

    rows: list[dict[str, Any]] = []
    for label, p in profiles.items():
        count = int(round(n_samples * p["weight"]))
        for _ in range(count):
            port_idx = int(rng.integers(0, len(p["ports"])))
            dst_port = int(p["ports"][port_idx])
            proto = int(p["proto"][port_idx % len(p["proto"])])
            dur = float(np.clip(rng.uniform(*p["dur"]) * rng.lognormal(0, 0.25), 50.0, 120_000_000.0))
            fwd_p = max(1, int(round(rng.uniform(*p["fwd_p"]) * rng.lognormal(0, 0.2))))
            bwd_p = max(0, int(round(rng.uniform(*p["bwd_p"]) * rng.lognormal(0, 0.25))))
            fwd_mean = float(np.clip(rng.uniform(*p["fwd_len"]) * rng.normal(1.0, 0.18), 0.0, 1460.0))
            bwd_mean = float(np.clip(rng.uniform(*p["bwd_len"]) * rng.normal(1.0, 0.18), 0.0, 4500.0)) if bwd_p > 0 else 0.0

            fwd_total_len = max(0.0, fwd_mean * fwd_p)
            bwd_total_len = max(0.0, bwd_mean * bwd_p)
            fwd_max = fwd_mean * float(rng.uniform(1.0, 2.1))
            fwd_min = max(0.0, fwd_mean * float(rng.uniform(0.15, 0.85)))
            bwd_max = bwd_mean * float(rng.uniform(1.0, 2.4)) if bwd_p > 0 else 0.0
            bwd_min = max(0.0, bwd_mean * float(rng.uniform(0.1, 0.8))) if bwd_p > 0 else 0.0

            dur_sec = max(dur / 1_000_000.0, 1e-4)
            total_p = fwd_p + bwd_p
            total_len = fwd_total_len + bwd_total_len

            iat_mean = float(max(1.0, rng.uniform(*p["iat_mean"]) * rng.normal(1.0, 0.22)))
            iat_std = float(max(0.0, iat_mean * rng.uniform(0.25, 1.35)))
            iat_max = float(max(iat_mean, iat_mean + iat_std * rng.uniform(0.8, 2.5)))
            iat_min = float(max(0.0, iat_mean * rng.uniform(0.02, 0.45)))

            is_tcp = proto == 6
            rows.append({
                "Destination Port": dst_port,
                "Protocol": proto,
                "Flow Duration": round(dur, 2),
                "Total Fwd Packets": fwd_p,
                "Total Backward Packets": bwd_p,
                "Total Length of Fwd Packets": round(fwd_total_len, 2),
                "Total Length of Bwd Packets": round(bwd_total_len, 2),
                "Fwd Packet Length Max": round(fwd_max, 2),
                "Fwd Packet Length Min": round(fwd_min, 2),
                "Fwd Packet Length Mean": round(fwd_mean, 2),
                "Bwd Packet Length Max": round(bwd_max, 2),
                "Bwd Packet Length Min": round(bwd_min, 2),
                "Bwd Packet Length Mean": round(bwd_mean, 2),
                "Flow Bytes/s": round(total_len / dur_sec, 2),
                "Flow Packets/s": round(total_p / dur_sec, 2),
                "Flow IAT Mean": round(iat_mean, 2),
                "Flow IAT Std": round(iat_std, 2),
                "Flow IAT Max": round(iat_max, 2),
                "Flow IAT Min": round(iat_min, 2),
                "FIN Flag Count": int(round(max(0, rng.normal(p["fin"][0] + (p["fin"][1] - p["fin"][0]) * 0.5, 0.45)))) if is_tcp else 0,
                "SYN Flag Count": int(round(max(0, rng.normal(p["syn"][0] + (p["syn"][1] - p["syn"][0]) * 0.5, 0.45)))) if is_tcp else 0,
                "RST Flag Count": int(round(max(0, rng.normal(p["rst"][0] + (p["rst"][1] - p["rst"][0]) * 0.5, 0.35)))) if is_tcp else 0,
                "PSH Flag Count": int(round(max(0, rng.normal(p["psh"][0] + (p["psh"][1] - p["psh"][0]) * 0.5, 0.8)))) if is_tcp else 0,
                "ACK Flag Count": int(round(max(0, rng.normal(p["ack"][0] + (p["ack"][1] - p["ack"][0]) * 0.5, 1.8)))) if is_tcp else 0,
                "Average Packet Size": round(total_len / max(1, total_p), 2),
                "Down/Up Ratio": round(bwd_p / max(1, fwd_p), 3),
                "Label": label,
            })

    df = pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    # Add realistic overlap noise so accuracy is realistic rather than trivially 100%
    numeric_cols = [c for c in LIVE_COMPATIBLE_FEATURES if c not in ("Destination Port", "Protocol", "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count")]
    for col in numeric_cols:
        std = float(df[col].std())
        if std > 0:
            df[col] = np.maximum(0.0, df[col] + rng.normal(0.0, std * 0.08, size=len(df)))

    inspection = {
        "files": [{"file": "SYNTHETIC_DEMO_PROFILE (NOT real CICIDS2017 CSV)", "rows_loaded": int(len(df)), "columns": int(len(df.columns))}],
        "raw_total_rows": int(len(df)),
        "raw_columns": int(len(df.columns)),
    }
    return df, inspection


def _evaluate_supervised(
    name: str,
    model: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    class_names: list[str],
) -> dict[str, Any]:
    y_pred = model.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    prec_w = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))
    rec_w = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))
    f1_w = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))
    f1_m = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

    p_cls, r_cls, f_cls, s_cls = precision_recall_fscore_support(
        y_test, y_pred, labels=list(range(len(class_names))), zero_division=0
    )
    per_class = [
        {
            "label": class_names[i],
            "precision": round(float(p_cls[i]), 4),
            "recall": round(float(r_cls[i]), 4),
            "f1": round(float(f_cls[i]), 4),
            "support": int(s_cls[i]),
        }
        for i in range(len(class_names))
    ]
    cm = confusion_matrix(y_test, y_pred, labels=list(range(len(class_names)))).tolist()

    return {
        "model": name,
        "accuracy": round(acc, 4),
        "precision_weighted": round(prec_w, 4),
        "recall_weighted": round(rec_w, 4),
        "f1_weighted": round(f1_w, 4),
        "f1_macro": round(f1_m, 4),
        "per_class": per_class,
        "confusion_matrix": cm,
        "class_names": class_names,
    }


def _evaluate_isolation_forest(
    iso: IsolationForest,
    X_test: np.ndarray,
    y_test_raw: np.ndarray,
    benign_label: str = "BENIGN",
) -> dict[str, Any]:
    """Evaluate Isolation Forest treating non-BENIGN flows as ground-truth anomalies."""
    y_true_bin = (y_test_raw != benign_label).astype(int)
    raw_pred = iso.predict(X_test)  # -1 anomaly, +1 normal
    y_pred_bin = (raw_pred == -1).astype(int)
    # Higher decision_function = more normal; invert for anomaly score
    raw_scores = -iso.decision_function(X_test)

    acc = float(accuracy_score(y_true_bin, y_pred_bin))
    prec = float(precision_score(y_true_bin, y_pred_bin, zero_division=0))
    rec = float(recall_score(y_true_bin, y_pred_bin, zero_division=0))
    f1 = float(f1_score(y_true_bin, y_pred_bin, zero_division=0))
    try:
        roc_auc = float(roc_auc_score(y_true_bin, raw_scores)) if len(np.unique(y_true_bin)) > 1 else 0.0
    except ValueError:
        roc_auc = 0.0

    cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).tolist()
    tn, fp = cm[0][0], cm[0][1]
    fpr = float(fp / max(1, tn + fp))

    return {
        "model": "Isolation Forest",
        "training_strategy": "Unsupervised — fit exclusively on BENIGN training flows",
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4),
        "false_positive_rate": round(fpr, 4),
        "flagged_anomalies_test": int(y_pred_bin.sum()),
        "total_test_samples": int(len(y_true_bin)),
        "score_stats": {
            "min": round(float(np.min(raw_scores)), 4),
            "max": round(float(np.max(raw_scores)), 4),
            "p50": round(float(np.percentile(raw_scores, 50)), 4),
            "p95": round(float(np.percentile(raw_scores, 95)), 4),
        },
        "confusion_matrix": cm,
        "class_names": ["Normal (BENIGN)", "Suspicious (Non-BENIGN)"],
    }


def train_and_evaluate(
    demo_synthetic: bool = False,
    feature_set: str = "live_compatible",
    dataset_dir: Path | None = None,
    max_rows_per_file: int | None = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    """Run the full training, evaluation, and Joblib persistence pipeline."""
    dataset_path = dataset_dir or Config.CICIDS_DIR
    if demo_synthetic:
        logger.warning("Training in EXPLICIT SYNTHETIC DEMO MODE (NOT real CICIDS2017 data).")
        raw_df, inspection = generate_synthetic_demo_dataset()
        data_origin = "synthetic_demo"
        data_origin_label = "DEMO / Synthetic Profile (Not real CICIDS2017 CSV)"
    else:
        raw_df, inspection = load_cicids2017_csvs(dataset_path, max_rows_per_file=max_rows_per_file)
        data_origin = "real_cicids2017"
        data_origin_label = "Official CICIDS2017 CSV Dataset"

    df, selected_features, quality_report = clean_dataset(raw_df, feature_set=feature_set)
    if len(df) < 100:
        raise ValueError(f"Insufficient cleaned rows ({len(df)}) to train models reliably.")

    X = df[selected_features].to_numpy(dtype=np.float64)
    y_raw = df["Label"].to_numpy()

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)
    class_names = [str(c) for c in label_encoder.classes_]

    # Stratified split BEFORE any preprocessing to prevent data leakage
    X_train_raw, X_test_raw, y_train, y_test, y_train_raw, y_test_raw = train_test_split(
        X, y, y_raw, test_size=test_size, random_state=random_state, stratify=y
    )

    preprocessor = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", RobustScaler()),
        ]
    )
    X_train = preprocessor.fit_transform(X_train_raw)
    X_test = preprocessor.transform(X_test_raw)

    # 1. Random Forest
    logger.info("Training Random Forest on %d samples x %d features...", len(X_train), len(selected_features))
    rf = RandomForestClassifier(
        n_estimators=180,
        max_depth=22,
        min_samples_split=4,
        class_weight="balanced_subsample",
        random_state=random_state,
        n_jobs=-1,
    )
    rf.fit(X_train, y_train)
    rf_metrics = _evaluate_supervised("Random Forest", rf, X_test, y_test, class_names)

    # 2. XGBoost
    logger.info("Training XGBoost on %d samples x %d features...", len(X_train), len(selected_features))
    num_classes = len(class_names)
    xgb = XGBClassifier(
        n_estimators=180,
        max_depth=7,
        learning_rate=0.08,
        subsample=0.85,
        colsample_bytree=0.85,
        objective="multi:softprob" if num_classes > 2 else "binary:logistic",
        eval_metric="mlogloss" if num_classes > 2 else "logloss",
        random_state=random_state,
        n_jobs=-1,
        tree_method="hist",
    )
    xgb.fit(X_train, y_train)
    xgb_metrics = _evaluate_supervised("XGBoost", xgb, X_test, y_test, class_names)

    # 3. Isolation Forest (fit strictly on BENIGN training flows)
    benign_mask = y_train_raw == "BENIGN"
    if benign_mask.sum() >= 50:
        X_train_iso = X_train[benign_mask]
    else:
        X_train_iso = X_train
    logger.info("Training Isolation Forest on %d baseline normal samples...", len(X_train_iso))
    iso = IsolationForest(
        n_estimators=150,
        contamination=0.04,
        random_state=random_state,
        n_jobs=-1,
    )
    iso.fit(X_train_iso)
    iso_metrics = _evaluate_isolation_forest(iso, X_test, y_test_raw, benign_label="BENIGN")

    # Feature importances from RF (top 12)
    importances = sorted(
        [
            {"feature": selected_features[i], "importance": round(float(val), 4)}
            for i, val in enumerate(rf.feature_importances_)
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )

    # Compute raw anomaly score normalization bounds from training normal samples
    train_iso_scores = -iso.decision_function(X_train_iso)
    iso_score_bounds = {
        "p05": float(np.percentile(train_iso_scores, 5)),
        "p99": float(np.percentile(train_iso_scores, 99)),
    }

    # Compatibility report against live capture capabilities
    compat = check_schema_compatibility(selected_features)

    # Persist artifacts
    Config.MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(rf, Config.RF_MODEL_PATH)
    joblib.dump(xgb, Config.XGB_MODEL_PATH)
    joblib.dump(iso, Config.ISO_MODEL_PATH)
    joblib.dump(preprocessor, Config.PREPROCESSOR_PATH)
    joblib.dump(label_encoder, Config.LABEL_ENCODER_PATH)

    schema_doc = {
        "feature_names": selected_features,
        "feature_count": len(selected_features),
        "feature_set_mode": feature_set,
        "class_names": class_names,
        "data_origin": data_origin,
        "data_origin_label": data_origin_label,
        "trained_at": _utc_now(),
        "iso_score_bounds": iso_score_bounds,
        "live_compatibility": compat,
    }
    Config.FEATURE_SCHEMA_PATH.write_text(json.dumps(schema_doc, indent=2), encoding="utf-8")

    metrics_doc = {
        "evaluation_scope": "OFFLINE_DATASET_EVALUATION",
        "disclaimer": (
            "Metrics below reflect offline evaluation on a held-out test split, NOT live network performance."
        ),
        "trained_at": schema_doc["trained_at"],
        "data_origin": data_origin,
        "data_origin_label": data_origin_label,
        "dataset_inspection": inspection,
        "data_quality": quality_report,
        "split": {
            "strategy": "Stratified train/test split before fitting preprocessor (zero data leakage)",
            "test_size": test_size,
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "random_state": random_state,
        },
        "models": {
            "random_forest": rf_metrics,
            "xgboost": xgb_metrics,
            "isolation_forest": iso_metrics,
        },
        "feature_importance": importances[:15],
        "live_compatibility": compat,
    }
    Config.METRICS_PATH.write_text(json.dumps(metrics_doc, indent=2), encoding="utf-8")

    logger.info(
        "Training complete (%s) | RF Acc=%.4f F1=%.4f | XGB Acc=%.4f F1=%.4f | ISO AUC=%.4f",
        data_origin,
        rf_metrics["accuracy"],
        rf_metrics["f1_weighted"],
        xgb_metrics["accuracy"],
        xgb_metrics["f1_weighted"],
        iso_metrics["roc_auc"],
    )
    return metrics_doc


def main() -> None:
    parser = argparse.ArgumentParser(description="Train CyberRisk AI ML models on CICIDS2017.")
    parser.add_argument(
        "--demo-synthetic",
        action="store_true",
        help="Train on explicitly labeled synthetic flow profile (NOT real CICIDS2017) for pipeline testing.",
    )
    parser.add_argument(
        "--feature-set",
        choices=("live_compatible", "all"),
        default="live_compatible",
        help="Use 26 live-compatible flow features (default) or all numeric CICIDS2017 CSV columns.",
    )
    parser.add_argument(
        "--max-rows-per-file",
        type=int,
        default=None,
        help="Optional row cap per CSV file for faster local experimentation.",
    )
    args = parser.parse_args()
    train_and_evaluate(
        demo_synthetic=args.demo_synthetic,
        feature_set=args.feature_set,
        max_rows_per_file=args.max_rows_per_file,
    )


if __name__ == "__main__":
    main()
