"""
Feature Engineering Service - Log Parser & Feature Extractor
Consumes raw logs from Kafka, extracts ML features, publishes to detection topic
"""
import json
import logging
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from kafka import KafkaConsumer, KafkaProducer
from kafka.errors import KafkaError

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
TOPIC_RAW = os.getenv("KAFKA_TOPIC_RAW", "raw-logs")
TOPIC_FEATURES = os.getenv("KAFKA_TOPIC_FEATURES", "log-features")

# Sliding window state (in-memory, 5-minute windows)
WINDOW_SECS = 300
ip_events: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
ip_failures: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
ip_ports: dict[str, set] = defaultdict(set)
ip_bytes: dict[str, deque] = defaultdict(lambda: deque(maxlen=500))


def _now_ts() -> float:
    return datetime.now(timezone.utc).timestamp()


def _window_count(dq: deque, window: int = WINDOW_SECS) -> int:
    cutoff = _now_ts() - window
    return sum(1 for t in dq if t > cutoff)


def extract_features(log: dict) -> dict:
    """Extract ML-ready numerical features from a raw log event."""
    now = _now_ts()
    src_ip = log.get("source_ip", "0.0.0.0")
    event_type = log.get("event_type", "")
    status = log.get("status", "")
    port = int(log.get("port", 0))
    bytes_sent = int(log.get("bytes_sent", 0))
    duration = float(log.get("duration", 1.0))

    # Record event
    ip_events[src_ip].append(now)
    ip_ports[src_ip].add(port)
    ip_bytes[src_ip].append(bytes_sent)

    is_failure = status in {"Failed", "BLOCK", "401", "403", "404", "0"}
    if is_failure:
        ip_failures[src_ip].append(now)

    # Computed features
    event_count_5m = _window_count(ip_events[src_ip], 300)
    event_count_1m = _window_count(ip_events[src_ip], 60)
    failure_count_5m = _window_count(ip_failures[src_ip], 300)
    unique_ports = len(ip_ports[src_ip])

    recent_bytes = [b for b in list(ip_bytes[src_ip])[-50:]] if ip_bytes[src_ip] else [0]
    avg_bytes = sum(recent_bytes) / len(recent_bytes)

    failure_rate = failure_count_5m / max(event_count_5m, 1)
    request_rate = event_count_1m / 60.0  # events per second in last minute

    # Event type encoding
    event_type_map = {"ssh_auth": 0, "http_request": 1, "firewall": 2,
                      "network_flow": 3, "dns": 4, "process": 5, "file_access": 6}
    event_type_code = event_type_map.get(event_type, -1)

    # Port risk scoring
    high_risk_ports = {22, 23, 3389, 445, 135, 1433, 3306, 5432}
    is_high_risk_port = 1 if port in high_risk_ports else 0

    # Known threat IP
    attack_prefixes = ["185.220.", "45.33.", "198.199.", "77.88.", "103.22.", "91.108."]
    is_known_threat = 1 if any(src_ip.startswith(p) for p in attack_prefixes) else 0

    # Byte rate
    byte_rate = bytes_sent / max(duration, 0.001)

    features = {
        "log_id": log.get("log_id", ""),
        "source_ip": src_ip,
        "destination_ip": log.get("destination_ip", ""),
        "event_type": event_type,
        "timestamp": log.get("timestamp", ""),
        "raw_log": log.get("raw_log", ""),

        # Numerical features for ML
        "failed_login_attempts_5m": failure_count_5m,
        "event_count_5m": event_count_5m,
        "event_count_1m": event_count_1m,
        "unique_ports_accessed": unique_ports,
        "failure_rate": round(failure_rate, 4),
        "request_rate_per_sec": round(request_rate, 4),
        "avg_bytes_sent": round(avg_bytes, 2),
        "bytes_sent": bytes_sent,
        "byte_rate": round(byte_rate, 2),
        "duration": duration,
        "port": port,
        "event_type_code": event_type_code,
        "is_high_risk_port": is_high_risk_port,
        "is_failure": 1 if is_failure else 0,
        "is_known_threat_ip": is_known_threat,
        "scenario": log.get("scenario", "normal"),
    }

    return features


def parse_log_line(raw: dict) -> dict | None:
    """Additional parsing for specific log types."""
    event_type = raw.get("event_type", "")
    raw_log = raw.get("raw_log", "")

    if event_type == "ssh_auth":
        raw["status_code"] = 0 if "Accepted" in raw_log else 1
    elif event_type == "http_request":
        try:
            status_code = int(raw.get("status", "200"))
            raw["status_code"] = status_code
            raw["is_sensitive_path"] = 1 if any(
                p in raw.get("path", "") for p in [".env", "admin", "phpmyadmin", "wp-login"]
            ) else 0
        except ValueError:
            pass
    elif event_type == "firewall":
        raw["status_code"] = 0 if raw.get("status") == "ALLOW" else 1

    return raw


def run_feature_engineer():
    """Main consumer loop."""
    consumer = KafkaConsumer(
        TOPIC_RAW,
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_deserializer=lambda m: json.loads(m.decode("utf-8")),
        group_id="feature-engineering-group",
        auto_offset_reset="earliest",
        enable_auto_commit=True,
    )

    producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    )

    logger.info(f"Feature engineering service started. Listening to {TOPIC_RAW}")
    processed = 0

    for message in consumer:
        try:
            raw_log = message.value
            parsed = parse_log_line(raw_log)
            features = extract_features(parsed)

            producer.send(TOPIC_FEATURES, value=features)
            processed += 1

            if processed % 50 == 0:
                logger.info(f"Processed {processed} logs")

        except Exception as e:
            logger.error(f"Feature engineering error: {e}")
            continue


if __name__ == "__main__":
    logger.info("Starting feature engineering service...")
    while True:
        try:
            run_feature_engineer()
        except Exception as e:
            logger.error(f"Service crashed: {e}. Restarting in 5s...")
            time.sleep(5)
