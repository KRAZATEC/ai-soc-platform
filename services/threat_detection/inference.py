"""
ML Inference Service - Real-time Threat Scoring
Loads trained models and returns threat predictions for feature vectors
"""
import os
import json
import logging
import numpy as np
from pathlib import Path
from typing import Optional
import joblib

logger = logging.getLogger(__name__)

MODEL_DIR = Path(os.getenv("MODEL_DIR", "/app/mlops/model_registry"))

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

ATTACK_LABEL_MAP = {
    0: "brute_force",
    1: "credential_stuffing",
    2: "ddos",
    3: "normal",
    4: "port_scan",
    5: "web_attack",
}

THREAT_THRESHOLDS = {
    "low": 0.3,
    "medium": 0.5,
    "high": 0.7,
    "critical": 0.9,
}


class ThreatDetector:
    def __init__(self):
        self.iso_model = None
        self.rf_model = None
        self.attack_clf = None
        self.label_encoder = None
        self.model_version = "none"
        self.loaded = False
        self.load_models()

    def load_models(self) -> bool:
        """Load latest trained models."""
        try:
            iso_path = MODEL_DIR / "isolation_forest_latest.pkl"
            rf_path = MODEL_DIR / "random_forest_latest.pkl"
            atk_path = MODEL_DIR / "attack_classifier_latest.pkl"
            le_path = MODEL_DIR / "label_encoder_latest.pkl"

            if not all(p.exists() for p in [iso_path, rf_path, atk_path]):
                logger.warning("Models not found. Running training first...")
                self._run_training()
                if not all(p.exists() for p in [iso_path, rf_path, atk_path]):
                    logger.error("Training failed, models unavailable")
                    return False

            self.iso_model = joblib.load(iso_path)
            self.rf_model = joblib.load(rf_path)
            self.attack_clf = joblib.load(atk_path)
            if le_path.exists():
                self.label_encoder = joblib.load(le_path)

            metadata_path = MODEL_DIR / "latest_metadata.json"
            if metadata_path.exists():
                with open(metadata_path) as f:
                    meta = json.load(f)
                self.model_version = meta.get("version", "unknown")
                self.model_metrics = meta.get("metrics", {})

            self.loaded = True
            logger.info(f"Models loaded. Version: {self.model_version}")
            return True

        except Exception as e:
            logger.error(f"Failed to load models: {e}")
            self.loaded = False
            return False

    def _run_training(self):
        """Run training pipeline if models don't exist."""
        import subprocess
        result = subprocess.run(
            ["python", "/app/services/threat_detection/training.py"],
            capture_output=True, text=True, timeout=300
        )
        if result.returncode != 0:
            logger.error(f"Training failed: {result.stderr}")

    def _features_to_array(self, features: dict) -> np.ndarray:
        """Convert feature dict to numpy array."""
        return np.array([[features.get(f, 0) for f in FEATURE_COLUMNS]], dtype=np.float64)

    def predict(self, features: dict) -> dict:
        """Run full threat prediction."""
        if not self.loaded:
            self.load_models()
            if not self.loaded:
                return self._fallback_prediction(features)

        X = self._features_to_array(features)

        try:
            # Isolation Forest anomaly score (0-1)
            iso_score_raw = -self.iso_model.named_steps["model"].score_samples(
                self.iso_model.named_steps["scaler"].transform(X)
            )[0]
            # Normalize to 0-1 range (approximate)
            iso_score = float(np.clip(iso_score_raw / 0.8, 0, 1))

            # Random Forest probability
            rf_prob = float(self.rf_model.predict_proba(X)[0, 1])

            # Ensemble score
            ensemble_score = round(0.4 * iso_score + 0.6 * rf_prob, 4)

            # Attack type prediction
            attack_pred_enc = self.attack_clf.predict(X)[0]
            attack_proba = self.attack_clf.predict_proba(X)[0]

            if self.label_encoder is not None:
                attack_type = self.label_encoder.inverse_transform([attack_pred_enc])[0]
            else:
                attack_type = ATTACK_LABEL_MAP.get(int(attack_pred_enc), "unknown")

            # Risk level
            risk_level = "normal"
            for level in ["low", "medium", "high", "critical"]:
                if ensemble_score >= THREAT_THRESHOLDS[level]:
                    risk_level = level

            if attack_type == "normal" and ensemble_score < 0.3:
                risk_level = "normal"

            return {
                "threat_score": ensemble_score,
                "isolation_forest_score": round(iso_score, 4),
                "random_forest_score": round(rf_prob, 4),
                "attack_type": attack_type if ensemble_score > 0.3 else "normal",
                "risk_level": risk_level,
                "is_threat": ensemble_score >= THREAT_THRESHOLDS["low"],
                "model_version": self.model_version,
                "source_ip": features.get("source_ip", ""),
                "event_type": features.get("event_type", ""),
            }

        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return self._fallback_prediction(features)

    def _fallback_prediction(self, features: dict) -> dict:
        """Rule-based fallback when ML models unavailable."""
        score = 0.0
        attack_type = "normal"

        if features.get("failed_login_attempts_5m", 0) > 10:
            score = max(score, 0.85)
            attack_type = "brute_force"
        if features.get("unique_ports_accessed", 0) > 50:
            score = max(score, 0.80)
            attack_type = "port_scan"
        if features.get("bytes_sent", 0) > 1000000:
            score = max(score, 0.75)
            attack_type = "ddos"
        if features.get("failure_rate", 0) > 0.8:
            score = max(score, 0.65)
        if features.get("is_known_threat_ip", 0):
            score = max(score, 0.60)

        risk_level = "normal"
        if score >= 0.7:
            risk_level = "high"
        elif score >= 0.5:
            risk_level = "medium"
        elif score >= 0.3:
            risk_level = "low"

        return {
            "threat_score": round(score, 4),
            "isolation_forest_score": 0,
            "random_forest_score": 0,
            "attack_type": attack_type,
            "risk_level": risk_level,
            "is_threat": score >= 0.3,
            "model_version": "rule_based_fallback",
            "source_ip": features.get("source_ip", ""),
            "event_type": features.get("event_type", ""),
        }

    def get_model_info(self) -> dict:
        meta_path = MODEL_DIR / "latest_metadata.json"
        if meta_path.exists():
            with open(meta_path) as f:
                return json.load(f)
        return {"status": "no models trained", "version": "none"}


# Singleton
_detector: Optional[ThreatDetector] = None


def get_detector() -> ThreatDetector:
    global _detector
    if _detector is None:
        _detector = ThreatDetector()
    return _detector
