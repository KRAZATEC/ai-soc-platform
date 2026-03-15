"""
MLOps Pipeline - MLflow Experiment Tracking + Model Registry
Wraps the training pipeline with full experiment logging
"""
import os
import sys
import json
import logging
from datetime import datetime
from pathlib import Path

import mlflow
import mlflow.sklearn
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent.parent))
from services.threat_detection.training import (
    load_dataset, FEATURE_COLUMNS, generate_synthetic_dataset
)

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

MLFLOW_URI = os.getenv("MLFLOW_TRACKING_URI", "http://mlflow:5000")
EXPERIMENT_NAME = "soc-threat-detection"


def run_mlflow_pipeline(dataset_path: str | None = None):
    """Run full ML pipeline with MLflow tracking."""
    mlflow.set_tracking_uri(MLFLOW_URI)
    mlflow.set_experiment(EXPERIMENT_NAME)

    logger.info(f"MLflow tracking URI: {MLFLOW_URI}")
    logger.info(f"Experiment: {EXPERIMENT_NAME}")

    with mlflow.start_run(run_name=f"training_{datetime.now().strftime('%Y%m%d_%H%M%S')}") as run:
        logger.info(f"MLflow run ID: {run.info.run_id}")

        # Log parameters
        mlflow.log_params({
            "dataset": dataset_path or "synthetic",
            "n_samples": 10000,
            "iso_n_estimators": 200,
            "iso_contamination": 0.3,
            "rf_n_estimators": 200,
            "rf_max_depth": 15,
            "attack_clf_estimators": 150,
            "test_size": 0.2,
            "random_state": 42,
        })

        # Load data
        df = load_dataset(dataset_path)
        mlflow.log_metric("dataset_size", len(df))
        mlflow.log_metric("positive_rate", df["label"].mean())

        logger.info(f"Dataset: {len(df)} rows, {df['label'].mean():.2%} attack rate")

        # Run training
        from services.threat_detection.training import train_models
        metadata = train_models(dataset_path)

        # Log all metrics from training
        metrics = metadata.get("metrics", {})

        for model_name, model_metrics in metrics.items():
            for metric_name, value in model_metrics.items():
                mlflow.log_metric(f"{model_name}_{metric_name}", value)

        # Log artifacts
        model_dir = Path(os.getenv("MODEL_DIR", "/app/mlops/model_registry"))
        version = metadata.get("version", "unknown")

        for model_file in ["isolation_forest", "random_forest", "attack_classifier"]:
            path = model_dir / f"{model_file}_{version}.pkl"
            if path.exists():
                mlflow.log_artifact(str(path), artifact_path="models")

        # Log metadata file
        meta_path = model_dir / f"metadata_{version}.json"
        if meta_path.exists():
            mlflow.log_artifact(str(meta_path))

        # Register best model in MLflow registry
        rf_f1 = metrics.get("random_forest", {}).get("f1", 0)
        if rf_f1 > 0.7:
            try:
                model_path = model_dir / f"random_forest_{version}.pkl"
                mlflow.sklearn.log_model(
                    sk_model=__import__("joblib").load(model_path),
                    artifact_path="rf_model",
                    registered_model_name="soc-threat-detector",
                )
                logger.info(f"Model registered in MLflow: soc-threat-detector (F1={rf_f1:.4f})")
            except Exception as e:
                logger.warning(f"Model registration failed: {e}")

        mlflow.log_metric("training_duration_s",
            (datetime.now() - datetime.fromisoformat(metadata["trained_at"])).total_seconds()
        )

        logger.info(f"MLflow run complete. Metrics: {json.dumps(metrics, indent=2)}")
        return metadata


def get_best_model_version(metric: str = "random_forest_f1") -> str | None:
    """Retrieve the best model version from MLflow."""
    try:
        mlflow.set_tracking_uri(MLFLOW_URI)
        client = mlflow.tracking.MlflowClient()
        experiment = client.get_experiment_by_name(EXPERIMENT_NAME)
        if not experiment:
            return None

        runs = client.search_runs(
            experiment_ids=[experiment.experiment_id],
            order_by=[f"metrics.{metric} DESC"],
            max_results=1,
        )
        if runs:
            return runs[0].info.run_id
    except Exception as e:
        logger.warning(f"Failed to query MLflow: {e}")
    return None


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=str, default=None)
    args = parser.parse_args()

    try:
        run_mlflow_pipeline(args.dataset)
    except Exception as e:
        logger.warning(f"MLflow pipeline failed (running without tracking): {e}")
        from services.threat_detection.training import train_models
        train_models(args.dataset)
