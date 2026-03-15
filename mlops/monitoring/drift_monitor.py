"""
Model Drift Monitor
Detects when model performance degrades and triggers retraining
"""
import os
import json
import logging
import time
import requests
from datetime import datetime, timezone, timedelta
from pathlib import Path
from collections import deque
import numpy as np

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

API_BASE = os.getenv("API_URL", "http://api:8000")
MODEL_DIR = Path(os.getenv("MODEL_DIR", "/app/mlops/model_registry"))
CHECK_INTERVAL = int(os.getenv("DRIFT_CHECK_INTERVAL", "300"))  # 5 min

# Sliding window of predictions for drift detection
predictions_window: deque = deque(maxlen=1000)
DRIFT_THRESHOLD = 0.2  # Alert if prediction distribution shifts > 20%
RETRAIN_THRESHOLD = 0.35  # Auto-retrain if shift > 35%


def fetch_recent_alerts(since_minutes: int = 30) -> list:
    try:
        r = requests.get(f"{API_BASE}/alerts?limit=200", timeout=10)
        return r.json().get("alerts", [])
    except Exception as e:
        logger.warning(f"Failed to fetch alerts: {e}")
        return []


def fetch_system_health() -> dict:
    try:
        r = requests.get(f"{API_BASE}/system-health", timeout=5)
        return r.json()
    except Exception as e:
        logger.warning(f"Health check failed: {e}")
        return {}


def compute_threat_rate(alerts: list) -> float:
    """Compute the threat detection rate from recent alerts."""
    if not alerts:
        return 0.0
    scores = [a.get("threat_score", 0) for a in alerts]
    return np.mean(scores)


def check_model_drift():
    """Compare current vs historical threat rates to detect drift."""
    alerts = fetch_recent_alerts(since_minutes=30)
    if not alerts:
        logger.info("No recent alerts for drift analysis")
        return False

    current_rate = compute_threat_rate(alerts)
    predictions_window.append(current_rate)

    if len(predictions_window) < 10:
        logger.info(f"Building baseline... ({len(predictions_window)} samples)")
        return False

    baseline = np.mean(list(predictions_window)[:-5])
    current = np.mean(list(predictions_window)[-5:])
    drift = abs(current - baseline)

    logger.info(f"Drift check: baseline={baseline:.3f}, current={current:.3f}, drift={drift:.3f}")

    if drift >= RETRAIN_THRESHOLD:
        logger.warning(f"SIGNIFICANT DRIFT DETECTED: {drift:.3f} >= {RETRAIN_THRESHOLD}")
        return True
    elif drift >= DRIFT_THRESHOLD:
        logger.warning(f"Mild drift detected: {drift:.3f}")

    return False


def trigger_retraining():
    """Trigger model retraining via API."""
    try:
        r = requests.post(
            f"{API_BASE}/train-model",
            json={"force": True},
            headers={"X-API-Key": os.getenv("API_KEY", "soc-dev-key-change-in-prod")},
            timeout=10,
        )
        logger.info(f"Retraining triggered: {r.json()}")
        return True
    except Exception as e:
        logger.error(f"Failed to trigger retraining: {e}")
        return False


def save_drift_report(drift_detected: bool, drift_value: float):
    """Save drift monitoring report."""
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "drift_detected": drift_detected,
        "drift_value": round(drift_value, 4),
        "window_size": len(predictions_window),
        "threshold": DRIFT_THRESHOLD,
        "retrain_threshold": RETRAIN_THRESHOLD,
    }
    report_path = MODEL_DIR / "drift_report.json"
    try:
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)
    except Exception as e:
        logger.warning(f"Failed to save drift report: {e}")


def run_monitor():
    """Main monitoring loop."""
    logger.info(f"Starting drift monitor. Check interval: {CHECK_INTERVAL}s")
    retrain_cooldown = 0  # Prevent too-frequent retraining

    while True:
        try:
            drift_detected = check_model_drift()

            if drift_detected and retrain_cooldown <= 0:
                logger.warning("Triggering automatic model retraining due to drift...")
                if trigger_retraining():
                    retrain_cooldown = 12  # ~1 hour cooldown (12 * 5min)
            elif retrain_cooldown > 0:
                retrain_cooldown -= 1

            # Health check logging
            health = fetch_system_health()
            if health:
                logger.info(f"System health: {health.get('status')} | logs={health.get('metrics', {}).get('logs_ingested', 0)}")

        except Exception as e:
            logger.error(f"Monitor loop error: {e}")

        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    run_monitor()
