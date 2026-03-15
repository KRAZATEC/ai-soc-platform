"""
Alert Engine Service
Creates, stores, and dispatches security alerts when threat scores exceed thresholds
"""
import uuid
import json
import logging
import os
import smtplib
import requests
from datetime import datetime, timezone
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional

logger = logging.getLogger(__name__)

ALERT_THRESHOLD = float(os.getenv("ALERT_THRESHOLD", "0.5"))
WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")
ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "")

SEVERITY_MAP = {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 4,
    "normal": 5,
}

ATTACK_DESCRIPTIONS = {
    "brute_force": "Multiple failed authentication attempts detected from source IP, indicating a brute force login attack.",
    "port_scan": "Systematic connection attempts across multiple ports detected, indicating network reconnaissance/port scanning.",
    "web_attack": "Suspicious HTTP requests targeting sensitive paths detected, possibly web application attack.",
    "ddos": "Extremely high traffic volume detected from source IP, indicating Distributed Denial of Service attack.",
    "credential_stuffing": "High volume of login attempts with varying credentials detected, indicating credential stuffing attack.",
    "normal": "Anomalous behavior detected but no specific attack pattern identified.",
    "unknown": "Unclassified threat detected based on anomaly scoring.",
}


def create_alert(prediction: dict, features: dict, log_id: str | None = None) -> dict | None:
    """Create an alert if threat score exceeds threshold."""
    threat_score = prediction.get("threat_score", 0)

    if threat_score < ALERT_THRESHOLD:
        return None

    risk_level = prediction.get("risk_level", "low")
    attack_type = prediction.get("attack_type", "unknown")

    alert = {
        "alert_id": str(uuid.uuid4()),
        "log_id": log_id or features.get("log_id", ""),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": features.get("source_ip", "0.0.0.0"),
        "destination_ip": features.get("destination_ip", "0.0.0.0"),
        "event_type": features.get("event_type", "unknown"),
        "attack_type": attack_type,
        "severity": risk_level,
        "threat_score": threat_score,
        "description": ATTACK_DESCRIPTIONS.get(attack_type, "Threat detected"),
        "features": {
            "failed_logins": features.get("failed_login_attempts_5m", 0),
            "event_count_5m": features.get("event_count_5m", 0),
            "unique_ports": features.get("unique_ports_accessed", 0),
            "failure_rate": features.get("failure_rate", 0),
            "bytes_sent": features.get("bytes_sent", 0),
        },
        "model_version": prediction.get("model_version", "unknown"),
        "status": "open",
    }

    logger.warning(
        f"ALERT [{risk_level.upper()}] {attack_type} from {alert['source_ip']} "
        f"score={threat_score:.3f} alert_id={alert['alert_id']}"
    )

    # Dispatch notifications for high/critical
    if SEVERITY_MAP.get(risk_level, 5) <= 2:
        _send_webhook(alert)
        _send_email(alert)

    return alert


def _send_webhook(alert: dict):
    """Send alert to webhook (Slack, PagerDuty, etc.)"""
    if not WEBHOOK_URL:
        return
    try:
        payload = {
            "text": f"🚨 *SECURITY ALERT* [{alert['severity'].upper()}]",
            "attachments": [{
                "color": "danger" if alert["severity"] in ["critical", "high"] else "warning",
                "fields": [
                    {"title": "Attack Type", "value": alert["attack_type"], "short": True},
                    {"title": "Source IP", "value": alert["source_ip"], "short": True},
                    {"title": "Threat Score", "value": f"{alert['threat_score']:.3f}", "short": True},
                    {"title": "Description", "value": alert["description"], "short": False},
                ]
            }]
        }
        r = requests.post(WEBHOOK_URL, json=payload, timeout=5)
        logger.info(f"Webhook sent: {r.status_code}")
    except Exception as e:
        logger.error(f"Webhook error: {e}")


def _send_email(alert: dict):
    """Send email alert."""
    if not all([SMTP_HOST, SMTP_USER, SMTP_PASS, ALERT_EMAIL_TO]):
        return
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[SOC ALERT] {alert['severity'].upper()} - {alert['attack_type']} from {alert['source_ip']}"
        msg["From"] = SMTP_USER
        msg["To"] = ALERT_EMAIL_TO

        html = f"""
        <html><body>
        <h2 style="color:{'red' if alert['severity']=='critical' else 'orange'}">
            Security Alert: {alert['attack_type'].replace('_', ' ').title()}
        </h2>
        <table border="1" cellpadding="5">
            <tr><td><b>Alert ID</b></td><td>{alert['alert_id']}</td></tr>
            <tr><td><b>Timestamp</b></td><td>{alert['timestamp']}</td></tr>
            <tr><td><b>Severity</b></td><td>{alert['severity'].upper()}</td></tr>
            <tr><td><b>Source IP</b></td><td>{alert['source_ip']}</td></tr>
            <tr><td><b>Threat Score</b></td><td>{alert['threat_score']:.3f}</td></tr>
            <tr><td><b>Description</b></td><td>{alert['description']}</td></tr>
        </table>
        </body></html>
        """
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(SMTP_USER, ALERT_EMAIL_TO, msg.as_string())
        logger.info(f"Email alert sent to {ALERT_EMAIL_TO}")
    except Exception as e:
        logger.error(f"Email error: {e}")


def get_severity_color(severity: str) -> str:
    colors = {
        "critical": "#ff0000",
        "high": "#ff6600",
        "medium": "#ffcc00",
        "low": "#00aaff",
        "normal": "#00ff00",
    }
    return colors.get(severity, "#888888")
