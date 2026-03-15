"""
ML Training Pipeline - Threat Detection Models
Trains Isolation Forest (anomaly detection) + Random Forest (classifier)
Uses CICIDS2017/NSL-KDD format or synthetic data fallback
"""
import os
import json
import pickle
import logging
import numpy as np
import pandas as pd
from datetime import datetime
from pathlib import Path
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    precision_score, recall_score, f1_score,
    roc_auc_score, classification_report, confusion_matrix
)
from sklearn.pipeline import Pipeline
import joblib

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

MODEL_DIR = Path(os.getenv("MODEL_DIR", "/app/mlops/model_registry"))
MODEL_DIR.mkdir(parents=True, exist_ok=True)

FEATURE_COLUMNS = [
    "failed_login_attempts_5m",
    "event_count_5m",
    "event_count_1m",
    "unique_ports_accessed",
    "failure_rate",
    "request_rate_per_sec",
    "avg_bytes_sent",
    "bytes_sent",
    "byte_rate",
    "duration",
    "port",
    "event_type_code",
    "is_high_risk_port",
    "is_failure",
    "is_known_threat_ip",
]

ATTACK_TYPES = ["normal", "brute_force", "port_scan", "web_attack", "ddos", "credential_stuffing"]


def generate_synthetic_dataset(n_samples=10000) -> pd.DataFrame:
    """Generate synthetic labeled training data."""
    rng = np.random.default_rng(42)
    records = []

    attack_ratio = 0.3
    n_attacks = int(n_samples * attack_ratio)
    n_normal = n_samples - n_attacks

    # Normal traffic
    for _ in range(n_normal):
        records.append({
            "failed_login_attempts_5m": rng.integers(0, 3),
            "event_count_5m": rng.integers(1, 30),
            "event_count_1m": rng.integers(1, 10),
            "unique_ports_accessed": rng.integers(1, 5),
            "failure_rate": rng.uniform(0, 0.2),
            "request_rate_per_sec": rng.uniform(0, 0.5),
            "avg_bytes_sent": rng.uniform(100, 5000),
            "bytes_sent": rng.integers(100, 50000),
            "byte_rate": rng.uniform(50, 5000),
            "duration": rng.uniform(1.0, 300.0),
            "port": rng.choice([80, 443, 22, 8080, 3306]),
            "event_type_code": rng.integers(0, 7),
            "is_high_risk_port": 0,
            "is_failure": rng.integers(0, 2, p=[0.85, 0.15]),
            "is_known_threat_ip": 0,
            "attack_type": "normal",
            "label": 0
        })

    # Attack traffic
    attacks_per_type = n_attacks // 5
    for attack in ["brute_force", "port_scan", "web_attack", "ddos", "credential_stuffing"]:
        for _ in range(attacks_per_type):
            if attack == "brute_force":
                rec = {
                    "failed_login_attempts_5m": rng.integers(10, 100),
                    "event_count_5m": rng.integers(50, 200),
                    "event_count_1m": rng.integers(10, 50),
                    "unique_ports_accessed": rng.integers(1, 3),
                    "failure_rate": rng.uniform(0.7, 1.0),
                    "request_rate_per_sec": rng.uniform(1.0, 5.0),
                    "avg_bytes_sent": rng.uniform(200, 800),
                    "bytes_sent": rng.integers(200, 2000),
                    "byte_rate": rng.uniform(100, 1000),
                    "duration": rng.uniform(0.1, 2.0),
                    "port": 22,
                    "event_type_code": 0,
                    "is_high_risk_port": 1,
                    "is_failure": 1,
                    "is_known_threat_ip": rng.integers(0, 2, p=[0.3, 0.7]),
                }
            elif attack == "port_scan":
                rec = {
                    "failed_login_attempts_5m": rng.integers(0, 5),
                    "event_count_5m": rng.integers(100, 500),
                    "event_count_1m": rng.integers(20, 100),
                    "unique_ports_accessed": rng.integers(50, 1000),
                    "failure_rate": rng.uniform(0.5, 0.9),
                    "request_rate_per_sec": rng.uniform(2.0, 20.0),
                    "avg_bytes_sent": rng.uniform(40, 200),
                    "bytes_sent": rng.integers(40, 500),
                    "byte_rate": rng.uniform(1000, 100000),
                    "duration": rng.uniform(0.001, 0.1),
                    "port": rng.integers(1, 65535),
                    "event_type_code": 2,
                    "is_high_risk_port": rng.integers(0, 2),
                    "is_failure": 1,
                    "is_known_threat_ip": rng.integers(0, 2, p=[0.4, 0.6]),
                }
            elif attack == "web_attack":
                rec = {
                    "failed_login_attempts_5m": rng.integers(5, 50),
                    "event_count_5m": rng.integers(30, 150),
                    "event_count_1m": rng.integers(5, 30),
                    "unique_ports_accessed": rng.integers(1, 3),
                    "failure_rate": rng.uniform(0.4, 0.8),
                    "request_rate_per_sec": rng.uniform(0.5, 3.0),
                    "avg_bytes_sent": rng.uniform(300, 2000),
                    "bytes_sent": rng.integers(300, 5000),
                    "byte_rate": rng.uniform(300, 5000),
                    "duration": rng.uniform(0.5, 5.0),
                    "port": rng.choice([80, 443]),
                    "event_type_code": 1,
                    "is_high_risk_port": 0,
                    "is_failure": rng.integers(0, 2, p=[0.4, 0.6]),
                    "is_known_threat_ip": rng.integers(0, 2, p=[0.5, 0.5]),
                }
            elif attack == "ddos":
                rec = {
                    "failed_login_attempts_5m": rng.integers(0, 5),
                    "event_count_5m": rng.integers(500, 2000),
                    "event_count_1m": rng.integers(100, 500),
                    "unique_ports_accessed": rng.integers(1, 5),
                    "failure_rate": rng.uniform(0.1, 0.5),
                    "request_rate_per_sec": rng.uniform(10.0, 100.0),
                    "avg_bytes_sent": rng.uniform(500000, 5000000),
                    "bytes_sent": rng.integers(1000000, 10000000),
                    "byte_rate": rng.uniform(100000, 10000000),
                    "duration": rng.uniform(0.1, 1.0),
                    "port": rng.choice([80, 443, 53]),
                    "event_type_code": 3,
                    "is_high_risk_port": 0,
                    "is_failure": rng.integers(0, 2),
                    "is_known_threat_ip": rng.integers(0, 2, p=[0.3, 0.7]),
                }
            else:  # credential_stuffing
                rec = {
                    "failed_login_attempts_5m": rng.integers(15, 80),
                    "event_count_5m": rng.integers(40, 160),
                    "event_count_1m": rng.integers(8, 35),
                    "unique_ports_accessed": rng.integers(1, 2),
                    "failure_rate": rng.uniform(0.6, 0.95),
                    "request_rate_per_sec": rng.uniform(0.5, 4.0),
                    "avg_bytes_sent": rng.uniform(400, 1500),
                    "bytes_sent": rng.integers(400, 3000),
                    "byte_rate": rng.uniform(200, 3000),
                    "duration": rng.uniform(0.3, 3.0),
                    "port": rng.choice([443, 80]),
                    "event_type_code": 1,
                    "is_high_risk_port": 0,
                    "is_failure": 1,
                    "is_known_threat_ip": rng.integers(0, 2, p=[0.4, 0.6]),
                }

            rec["attack_type"] = attack
            rec["label"] = 1
            records.append(rec)

    df = pd.DataFrame(records)
    return df.sample(frac=1, random_state=42).reset_index(drop=True)


def load_dataset(dataset_path: str | None = None) -> pd.DataFrame:
    """Load dataset from file or generate synthetic data."""
    if dataset_path and os.path.exists(dataset_path):
        logger.info(f"Loading dataset from {dataset_path}")
        if dataset_path.endswith(".csv"):
            return pd.read_csv(dataset_path)
        elif dataset_path.endswith(".parquet"):
            return pd.read_parquet(dataset_path)

    logger.info("Generating synthetic training dataset...")
    df = generate_synthetic_dataset(10000)
    os.makedirs("/app/datasets", exist_ok=True)
    df.to_csv("/app/datasets/synthetic_training_data.csv", index=False)
    logger.info(f"Synthetic dataset saved: {len(df)} samples")
    return df


def train_models(dataset_path: str | None = None) -> dict:
    """Full training pipeline."""
    logger.info("=== Starting ML Training Pipeline ===")
    start_time = datetime.now()

    # Load data
    df = load_dataset(dataset_path)
    logger.info(f"Dataset shape: {df.shape}")
    logger.info(f"Label distribution:\n{df['label'].value_counts()}")

    X = df[FEATURE_COLUMNS].fillna(0)
    y = df["label"]
    y_attack_type = df["attack_type"]

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    _, _, yt_train, yt_test = train_test_split(X, y_attack_type, test_size=0.2, random_state=42, stratify=y)

    results = {}

    # --- Isolation Forest (unsupervised anomaly detection) ---
    logger.info("Training Isolation Forest...")
    X_normal = X_train[y_train == 0]
    iso_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("model", IsolationForest(n_estimators=200, contamination=0.3, random_state=42, n_jobs=-1))
    ])
    iso_pipeline.fit(X_normal)

    iso_preds = iso_pipeline.predict(X_test)
    iso_preds_bin = (iso_preds == -1).astype(int)
    iso_scores = -iso_pipeline.named_steps["model"].score_samples(
        iso_pipeline.named_steps["scaler"].transform(X_test)
    )

    results["isolation_forest"] = {
        "precision": round(precision_score(y_test, iso_preds_bin, zero_division=0), 4),
        "recall": round(recall_score(y_test, iso_preds_bin, zero_division=0), 4),
        "f1": round(f1_score(y_test, iso_preds_bin, zero_division=0), 4),
        "roc_auc": round(roc_auc_score(y_test, iso_scores), 4),
    }
    logger.info(f"Isolation Forest metrics: {results['isolation_forest']}")

    # --- Random Forest Classifier ---
    logger.info("Training Random Forest Classifier...")
    rf_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("model", RandomForestClassifier(n_estimators=200, max_depth=15, random_state=42, n_jobs=-1))
    ])
    rf_pipeline.fit(X_train, y_train)

    rf_preds = rf_pipeline.predict(X_test)
    rf_proba = rf_pipeline.predict_proba(X_test)[:, 1]

    results["random_forest"] = {
        "precision": round(precision_score(y_test, rf_preds, zero_division=0), 4),
        "recall": round(recall_score(y_test, rf_preds, zero_division=0), 4),
        "f1": round(f1_score(y_test, rf_preds, zero_division=0), 4),
        "roc_auc": round(roc_auc_score(y_test, rf_proba), 4),
    }
    logger.info(f"Random Forest metrics: {results['random_forest']}")
    logger.info(f"\nClassification Report:\n{classification_report(y_test, rf_preds)}")

    # --- Attack Type Classifier ---
    logger.info("Training Attack Type Classifier...")
    le = LabelEncoder()
    yt_train_enc = le.fit_transform(yt_train)
    yt_test_enc = le.transform(yt_test)

    attack_clf = Pipeline([
        ("scaler", StandardScaler()),
        ("model", RandomForestClassifier(n_estimators=150, max_depth=12, random_state=42, n_jobs=-1))
    ])
    attack_clf.fit(X_train, yt_train_enc)
    attack_preds = attack_clf.predict(X_test)
    results["attack_classifier"] = {
        "f1_macro": round(f1_score(yt_test_enc, attack_preds, average="macro", zero_division=0), 4),
        "accuracy": round((attack_preds == yt_test_enc).mean(), 4),
    }
    logger.info(f"Attack type classifier: {results['attack_classifier']}")

    # Save models
    version = datetime.now().strftime("%Y%m%d_%H%M%S")
    model_paths = {
        "isolation_forest": MODEL_DIR / f"isolation_forest_{version}.pkl",
        "random_forest": MODEL_DIR / f"random_forest_{version}.pkl",
        "attack_classifier": MODEL_DIR / f"attack_classifier_{version}.pkl",
        "label_encoder": MODEL_DIR / f"label_encoder_{version}.pkl",
    }

    joblib.dump(iso_pipeline, model_paths["isolation_forest"])
    joblib.dump(rf_pipeline, model_paths["random_forest"])
    joblib.dump(attack_clf, model_paths["attack_classifier"])
    joblib.dump(le, model_paths["label_encoder"])

    # Save latest symlinks
    for name, path in model_paths.items():
        latest = MODEL_DIR / f"{name}_latest.pkl"
        if latest.exists():
            latest.unlink()
        latest.symlink_to(path.name)

    # Save metadata
    metadata = {
        "version": version,
        "trained_at": start_time.isoformat(),
        "training_samples": len(X_train),
        "test_samples": len(X_test),
        "features": FEATURE_COLUMNS,
        "metrics": results,
        "model_paths": {k: str(v) for k, v in model_paths.items()},
    }
    with open(MODEL_DIR / f"metadata_{version}.json", "w") as f:
        json.dump(metadata, f, indent=2)
    with open(MODEL_DIR / "latest_metadata.json", "w") as f:
        json.dump(metadata, f, indent=2)

    duration = (datetime.now() - start_time).total_seconds()
    logger.info(f"=== Training complete in {duration:.1f}s. Version: {version} ===")
    return metadata


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=str, default=None)
    args = parser.parse_args()
    train_models(args.dataset)
