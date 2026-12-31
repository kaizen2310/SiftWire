"""Train or retrain the SiftWire 31-feature XGBoost flow classifier.

Usage:
    # 1) Create a synthetic bootstrap model for immediate end-to-end smoke testing:
    python model_training/retrain_model.py --bootstrap

    # 2) Train on real CICIDS2017 CSVs and any staged pseudo-labeled CSVs:
    python model_training/retrain_model.py --data-dir ./CICIDS2017

    # 3) Retrain automatically from training_data/ (invoked by Scheduler):
    python model_training/retrain_model.py
"""

import argparse
import glob
import json
import os
import shutil
import sys
from datetime import datetime

import numpy as np
import pandas as pd

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import config  # noqa: E402

NFSTREAM_FEATURE_COLUMNS = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Mean", "Fwd Packet Length Max", "Fwd Packet Length Min",
    "Bwd Packet Length Mean", "Bwd Packet Length Max", "Bwd Packet Length Min",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Mean", "Bwd IAT Mean",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "Average Packet Size", "Fwd Avg Bytes/Bulk", "Bwd Avg Bytes/Bulk",
    "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Subflow Bwd Packets", "Subflow Bwd Bytes",
]


def _normalize_label(series):
    cleaned = series.astype(str).str.strip().str.lower()
    return np.where(cleaned == "benign", 0, 1).astype(np.int32)


def _prepare_features(df):
    df = df.copy()
    df.columns = [str(c).strip() for c in df.columns]
    for col in NFSTREAM_FEATURE_COLUMNS:
        if col not in df.columns:
            df[col] = 0.0
    X = df[NFSTREAM_FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    X.replace([np.inf, -np.inf], 0.0, inplace=True)
    return X.astype(np.float32)


def _load_csv_files(patterns):
    files = []
    for pattern in patterns:
        files.extend(sorted(glob.glob(pattern)))
    dfs = []
    used = []
    for path in files:
        try:
            df = pd.read_csv(path, low_memory=False)
            df.columns = [str(c).strip() for c in df.columns]
            df = df.loc[:, ~df.columns.duplicated()].copy()
            if "Label" not in df.columns:
                continue
            keep_cols = [c for c in NFSTREAM_FEATURE_COLUMNS if c in df.columns] + ["Label"]
            dfs.append(df[keep_cols])
            used.append(os.path.basename(path))
        except Exception as exc:
            print(f"[RETRAIN] Skipping unreadable CSV {path}: {exc}")
    return dfs, used


def _build_synthetic_dataset(n_per_class=500, seed=42):
    rng = np.random.default_rng(seed)
    n_feat = len(NFSTREAM_FEATURE_COLUMNS)
    benign = rng.normal(loc=10.0, scale=4.0, size=(n_per_class, n_feat)).clip(min=0.0)
    attack = rng.normal(loc=80.0, scale=20.0, size=(n_per_class, n_feat)).clip(min=0.0)
    X = np.vstack([benign, attack]).astype(np.float32)
    y = np.concatenate([np.zeros(n_per_class, dtype=np.int32), np.ones(n_per_class, dtype=np.int32)])
    return pd.DataFrame(X, columns=NFSTREAM_FEATURE_COLUMNS), y


def _balance_rows(X, y, max_per_class, seed=42):
    rng = np.random.default_rng(seed)
    idx_b = np.where(y == 0)[0]
    idx_a = np.where(y == 1)[0]
    if len(idx_b) == 0 or len(idx_a) == 0:
        raise ValueError("Training data must contain both Benign (0) and Attack (1) rows.")
    target = min(max_per_class, max(len(idx_b), len(idx_a)))
    sel_b = rng.choice(idx_b, size=min(len(idx_b), target), replace=False)
    sel_a = rng.choice(idx_a, size=min(len(idx_a), target), replace=False)
    keep = np.concatenate([sel_b, sel_a])
    rng.shuffle(keep)
    return X.iloc[keep].reset_index(drop=True), y[keep]


def _metric_value(metadata, key):
    if not metadata:
        return None
    if key == "attack_f1":
        report = metadata.get("classification_report") or {}
        attack = report.get("Attack") or {}
        if "f1-score" in attack:
            return float(attack["f1-score"])
        return None
    if key == "accuracy":
        report = metadata.get("classification_report") or {}
        if "accuracy" in report:
            return float(report["accuracy"])
        if "accuracy" in metadata:
            return float(metadata["accuracy"])
    return None


def _should_promote_model(new_metrics, prev_metrics, active_model_exists=True, force=False):
    """Decide whether a newly trained model should replace the active model."""
    if force:
        return True, "forced by --force-promote"
    if not active_model_exists or not prev_metrics:
        return True, "no active model metadata found"
    if prev_metrics.get("synthetic_bootstrap") and not new_metrics.get("synthetic_bootstrap"):
        return True, "replacing synthetic bootstrap model with real model"
    if new_metrics.get("synthetic_bootstrap") and not prev_metrics.get("synthetic_bootstrap"):
        return False, "refusing to overwrite real model with synthetic bootstrap"

    new_f1 = _metric_value(new_metrics, "attack_f1")
    prev_f1 = _metric_value(prev_metrics, "attack_f1")
    new_acc = _metric_value(new_metrics, "accuracy")
    prev_acc = _metric_value(prev_metrics, "accuracy")

    if new_f1 is not None and prev_f1 is not None:
        if new_f1 > prev_f1:
            return True, f"attack F1 improved ({prev_f1:.4f} -> {new_f1:.4f})"
        if new_f1 < prev_f1:
            return False, f"attack F1 regressed ({prev_f1:.4f} -> {new_f1:.4f})"

    if new_acc is not None and prev_acc is not None:
        if new_acc >= prev_acc:
            return True, f"accuracy maintained/improved ({prev_acc:.4f} -> {new_acc:.4f})"
        return False, f"accuracy regressed ({prev_acc:.4f} -> {new_acc:.4f})"

    return True, "no comparable previous metrics available"


def train(data_dir=None, bootstrap=False, max_per_class=200000, random_state=42, force_promote=False):
    from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
    from sklearn.model_selection import train_test_split
    from xgboost import XGBClassifier

    os.makedirs(config.ACTIVE_MODEL_DIR, exist_ok=True)
    os.makedirs(config.VERSIONED_MODELS_DIR, exist_ok=True)

    historical_files = []
    new_files = []
    synthetic_bootstrap = False

    if bootstrap:
        print("[RETRAIN] Generating synthetic bootstrap dataset (smoke testing only)...")
        X, y = _build_synthetic_dataset(n_per_class=500, seed=random_state)
        synthetic_bootstrap = True
    else:
        hist_patterns = []
        if data_dir and os.path.isdir(data_dir):
            hist_patterns.append(os.path.join(data_dir, "*.csv"))
        else:
            default_cicids = os.path.join(config.BASE_DIR, "CICIDS2017")
            if os.path.isdir(default_cicids):
                hist_patterns.append(os.path.join(default_cicids, "*.csv"))

        new_patterns = [
            os.path.join(config.STAGING_DIR, "*.csv"),
            os.path.join(config.TRAINING_DATA_DIR, "*", "merged_training.csv"),
        ]

        hist_dfs, historical_files = _load_csv_files(hist_patterns)
        new_dfs, new_files = _load_csv_files(new_patterns)
        all_dfs = hist_dfs + new_dfs

        if not all_dfs:
            print("[RETRAIN] No training CSVs found. Falling back to synthetic bootstrap? No.")
            print("[RETRAIN] Pass --data-dir <CICIDS2017_dir> or --bootstrap for smoke testing.")
            return 1

        combined = pd.concat(all_dfs, ignore_index=True)
        X = _prepare_features(combined)
        y = _normalize_label(combined["Label"])
        X, y = _balance_rows(X, y, max_per_class=max_per_class, seed=random_state)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=random_state, stratify=y
    )

    model = XGBClassifier(
        n_estimators=200,
        max_depth=8,
        learning_rate=0.1,
        subsample=0.8,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)

    acc = float(accuracy_score(y_test, y_pred))
    report = classification_report(
        y_test, y_pred, target_names=["Benign", "Attack"], output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_test, y_pred).tolist()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    version_model_path = os.path.join(
        config.VERSIONED_MODELS_DIR, f"model_nfstream_features_{ts}.json"
    )
    version_meta_path = os.path.join(
        config.VERSIONED_MODELS_DIR, f"model_nfstream_features_{ts}.metrics.json"
    )
    active_model_path = config.MODEL_PATH
    active_meta_path = config.ACTIVE_METADATA_PATH

    model.save_model(version_model_path)

    prev_meta = None
    if os.path.exists(active_meta_path):
        try:
            with open(active_meta_path, "r", encoding="utf-8") as f:
                prev_meta = json.load(f)
        except Exception:
            prev_meta = None

    metadata = {
        "model_name": "model_nfstream_features",
        "version": ts,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "model_type": "xgboost.XGBClassifier",
        "model_format": "xgboost_json",
        "model_path": os.path.relpath(version_model_path, PROJECT_ROOT),
        "active_model_path": os.path.relpath(active_model_path, PROJECT_ROOT),
        "promoted_to_active": False,
        "promotion_reason": "",
        "synthetic_bootstrap": synthetic_bootstrap,
        "random_state": random_state,
        "features_used_count": len(NFSTREAM_FEATURE_COLUMNS),
        "features_used": NFSTREAM_FEATURE_COLUMNS,
        "missing_features": [],
        "target_benign_rows": max_per_class,
        "target_attack_rows": max_per_class,
        "final_benign_rows": int((y == 0).sum()),
        "final_attack_rows": int((y == 1).sum()),
        "training_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "accuracy": round(acc, 4),
        "classification_report": report,
        "confusion_matrix": {"labels": ["Benign", "Attack"], "matrix": cm},
        "new_training_files": new_files,
        "historical_files_used": historical_files,
    }

    promote, reason = _should_promote_model(
        metadata,
        prev_meta,
        active_model_exists=os.path.exists(active_model_path),
        force=force_promote,
    )
    metadata["promoted_to_active"] = promote
    metadata["promotion_reason"] = reason

    with open(version_meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    if promote:
        shutil.copy2(version_model_path, active_model_path)
        with open(active_meta_path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)
        print(f"[RETRAIN] Promoted active model: {active_model_path} ({reason})")
    else:
        print(f"[RETRAIN] Kept existing active model ({reason})")

    print(f"[RETRAIN] Saved versioned model: {version_model_path}")
    print(f"[RETRAIN] Accuracy: {acc * 100:.2f}% | synthetic_bootstrap={synthetic_bootstrap}")
    return 0


def build_arg_parser():
    parser = argparse.ArgumentParser(description="Train or retrain SafeBrowse XGBoost model.")
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Path to directory containing historical labeled CSVs (e.g., CICIDS2017/).",
    )
    parser.add_argument(
        "--bootstrap",
        action="store_true",
        help="Generate a synthetic placeholder model for local end-to-end smoke testing.",
    )
    parser.add_argument(
        "--max-per-class",
        type=int,
        default=200000,
        help="Maximum rows per class (Benign / Attack) used during real training.",
    )
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument(
        "--force-promote",
        action="store_true",
        help="Promote the trained model even if metrics do not beat the active model.",
    )
    return parser


if __name__ == "__main__":
    args = build_arg_parser().parse_args()
    raise SystemExit(
        train(
            data_dir=args.data_dir,
            bootstrap=args.bootstrap,
            max_per_class=args.max_per_class,
            random_state=args.random_state,
            force_promote=args.force_promote,
        )
    )
