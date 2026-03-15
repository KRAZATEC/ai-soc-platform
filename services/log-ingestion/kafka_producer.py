"""
Kafka Producer - Log Ingestion Service
Validates and publishes incoming logs to Kafka topics
"""
import json
import logging
from datetime import datetime, timezone
from typing import Optional
from kafka import KafkaProducer
from kafka.errors import KafkaError
import os

logger = logging.getLogger(__name__)

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
KAFKA_TOPIC_RAW = os.getenv("KAFKA_TOPIC_RAW", "raw-logs")
KAFKA_TOPIC_ALERTS = os.getenv("KAFKA_TOPIC_ALERTS", "security-alerts")

_producer: Optional[KafkaProducer] = None


def get_producer() -> KafkaProducer:
    global _producer
    if _producer is None:
        _producer = KafkaProducer(
            bootstrap_servers=KAFKA_BOOTSTRAP,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            key_serializer=lambda k: k.encode("utf-8") if k else None,
            acks="all",
            retries=3,
            max_in_flight_requests_per_connection=1,
        )
        logger.info(f"Kafka producer connected to {KAFKA_BOOTSTRAP}")
    return _producer


def publish_log(log: dict) -> bool:
    """Publish a validated log entry to Kafka raw-logs topic."""
    try:
        producer = get_producer()
        key = log.get("source_ip", "unknown")
        future = producer.send(KAFKA_TOPIC_RAW, key=key, value=log)
        record_metadata = future.get(timeout=10)
        logger.debug(f"Log sent to {record_metadata.topic}:{record_metadata.partition}:{record_metadata.offset}")
        return True
    except KafkaError as e:
        logger.error(f"Kafka publish error: {e}")
        return False
    except Exception as e:
        logger.error(f"Unexpected error publishing log: {e}")
        return False


def publish_alert(alert: dict) -> bool:
    """Publish a security alert to Kafka alerts topic."""
    try:
        producer = get_producer()
        key = alert.get("alert_id", "unknown")
        future = producer.send(KAFKA_TOPIC_ALERTS, key=key, value=alert)
        future.get(timeout=10)
        return True
    except KafkaError as e:
        logger.error(f"Kafka alert publish error: {e}")
        return False


def close_producer():
    global _producer
    if _producer:
        _producer.flush()
        _producer.close()
        _producer = None
        logger.info("Kafka producer closed")


REQUIRED_LOG_FIELDS = {"timestamp", "source_ip", "destination_ip", "event_type", "status", "raw_log"}
VALID_EVENT_TYPES = {"ssh_auth", "http_request", "firewall", "network_flow", "dns", "process", "file_access"}


def validate_log(log: dict) -> tuple[bool, str]:
    """Validate log schema. Returns (is_valid, error_message)."""
    missing = REQUIRED_LOG_FIELDS - set(log.keys())
    if missing:
        return False, f"Missing required fields: {missing}"

    if log["event_type"] not in VALID_EVENT_TYPES:
        return False, f"Unknown event_type: {log['event_type']}"

    try:
        datetime.fromisoformat(log["timestamp"].replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return False, f"Invalid timestamp format: {log.get('timestamp')}"

    ip_fields = ["source_ip", "destination_ip"]
    for field in ip_fields:
        ip = log.get(field, "")
        parts = ip.split(".")
        if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return False, f"Invalid IP in {field}: {ip}"

    return True, ""


def enrich_log(log: dict) -> dict:
    """Add enrichment fields before publishing."""
    log["ingested_at"] = datetime.now(timezone.utc).isoformat()
    log["log_id"] = f"log_{int(datetime.now().timestamp() * 1000)}_{hash(log['raw_log']) & 0xFFFF:04x}"

    # Tag known attack IP ranges
    attack_prefixes = ["185.220.", "45.33.", "198.199.", "77.88.", "103.22.", "91.108."]
    src = log.get("source_ip", "")
    log["is_known_threat_ip"] = any(src.startswith(p) for p in attack_prefixes)

    return log
