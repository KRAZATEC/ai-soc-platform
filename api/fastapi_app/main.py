"""
AI SOC Platform - FastAPI Backend
Full REST API + WebSocket real-time updates
"""
import asyncio
import json
import logging
import os
import sys
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from typing import Any, Optional
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Depends, Security, Request, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.security.api_key import APIKeyHeader
from pydantic import BaseModel, Field, validator
import asyncpg
from elasticsearch import AsyncElasticsearch

# Add project root to path
sys.path.insert(0, "/app")
from services.log_ingestion.kafka_producer import validate_log, enrich_log, publish_log
from services.threat_detection.inference import get_detector
from services.alert_engine.alert_service import create_alert

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# Config
DB_URL = os.getenv("DATABASE_URL", "postgresql://soc:socpass@postgres:5432/socdb")
ES_URL = os.getenv("ELASTICSEARCH_URL", "http://elasticsearch:9200")
API_KEY = os.getenv("API_KEY", "soc-dev-key-change-in-prod")
ALERT_THRESHOLD = float(os.getenv("ALERT_THRESHOLD", "0.5"))

# In-memory state for demo / fallback
_logs_store: deque = deque(maxlen=10000)
_alerts_store: deque = deque(maxlen=1000)
_stats = {"logs_total": 0, "threats_detected": 0, "start_time": time.time()}
_ws_clients: list[WebSocket] = []

# Database connections (lazy)
_db_pool: Optional[asyncpg.Pool] = None
_es: Optional[AsyncElasticsearch] = None


async def get_db():
    global _db_pool
    if _db_pool is None:
        try:
            _db_pool = await asyncpg.create_pool(DB_URL, min_size=2, max_size=10, timeout=5)
        except Exception as e:
            logger.warning(f"DB unavailable (using in-memory): {e}")
    return _db_pool


async def get_es():
    global _es
    if _es is None:
        try:
            _es = AsyncElasticsearch([ES_URL])
        except Exception as e:
            logger.warning(f"Elasticsearch unavailable: {e}")
    return _es


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting AI SOC Platform API...")
    # Initialize DB tables
    try:
        pool = await get_db()
        if pool:
            async with pool.acquire() as conn:
                await conn.execute("""
                    CREATE TABLE IF NOT EXISTS logs (
                        id SERIAL PRIMARY KEY,
                        log_id TEXT UNIQUE,
                        timestamp TIMESTAMPTZ,
                        source_ip TEXT,
                        destination_ip TEXT,
                        event_type TEXT,
                        status TEXT,
                        raw_log TEXT,
                        threat_score FLOAT DEFAULT 0,
                        risk_level TEXT DEFAULT 'normal',
                        attack_type TEXT DEFAULT 'normal',
                        features JSONB,
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    );
                    CREATE TABLE IF NOT EXISTS alerts (
                        id SERIAL PRIMARY KEY,
                        alert_id TEXT UNIQUE,
                        log_id TEXT,
                        timestamp TIMESTAMPTZ,
                        source_ip TEXT,
                        destination_ip TEXT,
                        event_type TEXT,
                        attack_type TEXT,
                        severity TEXT,
                        threat_score FLOAT,
                        description TEXT,
                        features JSONB,
                        status TEXT DEFAULT 'open',
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    );
                    CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_logs_source_ip ON logs(source_ip);
                    CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                """)
            logger.info("Database tables initialized")
    except Exception as e:
        logger.warning(f"DB init failed: {e}")

    # Preload ML models
    try:
        detector = get_detector()
        if detector.loaded:
            logger.info(f"ML models loaded: version {detector.model_version}")
        else:
            logger.warning("ML models not loaded - will use fallback")
    except Exception as e:
        logger.warning(f"ML model preload error: {e}")

    yield

    # Cleanup
    if _db_pool:
        await _db_pool.close()
    if _es:
        await _es.close()
    logger.info("API shutdown complete")


app = FastAPI(
    title="AI SOC Platform",
    description="AI-Powered Security Threat Detection Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
app.add_middleware(GZipMiddleware, minimum_size=1000)

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def verify_api_key(api_key: str = Security(api_key_header)):
    if api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return api_key


# ─── Pydantic Models ─────────────────────────────────────────────────────────

class LogEntry(BaseModel):
    timestamp: str
    source_ip: str
    destination_ip: str
    event_type: str
    status: str
    raw_log: str
    username: Optional[str] = None
    port: Optional[int] = None
    bytes_sent: Optional[int] = 0
    duration: Optional[float] = 1.0
    method: Optional[str] = None
    path: Optional[str] = None
    scenario: Optional[str] = "normal"


class TrainRequest(BaseModel):
    dataset_path: Optional[str] = None
    force: bool = False


class AlertUpdate(BaseModel):
    status: str  # open, acknowledged, resolved


# ─── Helper ───────────────────────────────────────────────────────────────────

async def broadcast_ws(event_type: str, data: dict):
    """Broadcast to all WebSocket clients."""
    if not _ws_clients:
        return
    message = json.dumps({"type": event_type, "data": data, "ts": datetime.now().isoformat()})
    dead = []
    for ws in _ws_clients:
        try:
            await ws.send_text(message)
        except Exception:
            dead.append(ws)
    for ws in dead:
        _ws_clients.remove(ws)


async def store_log_to_db(log_record: dict, prediction: dict):
    pool = await get_db()
    if not pool:
        return
    try:
        async with pool.acquire() as conn:
            await conn.execute("""
                INSERT INTO logs (log_id, timestamp, source_ip, destination_ip, event_type,
                    status, raw_log, threat_score, risk_level, attack_type, features)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
                ON CONFLICT (log_id) DO NOTHING
            """,
                log_record.get("log_id"),
                datetime.fromisoformat(log_record["timestamp"].replace("Z", "+00:00")),
                log_record["source_ip"], log_record["destination_ip"],
                log_record["event_type"], log_record["status"], log_record["raw_log"],
                prediction.get("threat_score", 0),
                prediction.get("risk_level", "normal"),
                prediction.get("attack_type", "normal"),
                json.dumps({})
            )
    except Exception as e:
        logger.debug(f"DB store error: {e}")


async def store_alert_to_db(alert: dict):
    pool = await get_db()
    if not pool:
        return
    try:
        async with pool.acquire() as conn:
            await conn.execute("""
                INSERT INTO alerts (alert_id, log_id, timestamp, source_ip, destination_ip,
                    event_type, attack_type, severity, threat_score, description, features, status)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                ON CONFLICT (alert_id) DO NOTHING
            """,
                alert["alert_id"], alert.get("log_id"),
                datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00")),
                alert["source_ip"], alert.get("destination_ip", ""),
                alert.get("event_type", ""), alert["attack_type"],
                alert["severity"], alert["threat_score"],
                alert["description"], json.dumps(alert.get("features", {})),
                alert.get("status", "open")
            )
    except Exception as e:
        logger.debug(f"Alert DB store error: {e}")


# ─── Routes ──────────────────────────────────────────────────────────────────

@app.get("/", tags=["root"])
async def root():
    return {"service": "AI SOC Platform", "version": "1.0.0", "status": "operational"}


@app.post("/ingest-log", tags=["ingestion"])
async def ingest_log(log: LogEntry, background_tasks: BackgroundTasks):
    """Ingest a log entry, run threat detection, generate alerts."""
    log_dict = log.dict()

    # Validate
    valid, error = validate_log(log_dict)
    if not valid:
        raise HTTPException(status_code=422, detail=f"Invalid log: {error}")

    # Enrich
    log_dict = enrich_log(log_dict)

    # Extract features (simplified inline for API performance)
    from services.feature_engineering.log_parser import extract_features, parse_log_line
    parsed = parse_log_line(log_dict)
    features = extract_features(parsed)

    # ML prediction
    detector = get_detector()
    prediction = detector.predict(features)

    # Update stats
    _stats["logs_total"] += 1
    if prediction.get("is_threat"):
        _stats["threats_detected"] += 1

    # Store in memory
    log_record = {**log_dict, **prediction, "features": features}
    _logs_store.appendleft(log_record)

    # Background tasks
    background_tasks.add_task(store_log_to_db, log_dict, prediction)

    # Publish to Kafka
    try:
        publish_log(log_dict)
    except Exception:
        pass

    # Alert
    alert = None
    if prediction.get("threat_score", 0) >= ALERT_THRESHOLD:
        alert = create_alert(prediction, features, log_dict.get("log_id"))
        if alert:
            _alerts_store.appendleft(alert)
            background_tasks.add_task(store_alert_to_db, alert)
            background_tasks.add_task(broadcast_ws, "new_alert", alert)

    # Broadcast log stats
    background_tasks.add_task(broadcast_ws, "log_ingested", {
        "threat_score": prediction.get("threat_score", 0),
        "risk_level": prediction.get("risk_level", "normal"),
        "source_ip": log_dict["source_ip"],
        "event_type": log_dict["event_type"],
    })

    return {
        "status": "processed",
        "log_id": log_dict.get("log_id"),
        "prediction": prediction,
        "alert_created": alert is not None,
        "alert_id": alert["alert_id"] if alert else None,
    }


@app.get("/logs", tags=["logs"])
async def get_logs(
    limit: int = 100,
    offset: int = 0,
    source_ip: Optional[str] = None,
    event_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    since_minutes: Optional[int] = None,
):
    """Get processed logs with optional filters."""
    pool = await get_db()

    if pool:
        try:
            conditions = []
            params = []
            p = 1

            if source_ip:
                conditions.append(f"source_ip = ${p}"); params.append(source_ip); p += 1
            if event_type:
                conditions.append(f"event_type = ${p}"); params.append(event_type); p += 1
            if risk_level:
                conditions.append(f"risk_level = ${p}"); params.append(risk_level); p += 1
            if since_minutes:
                cutoff = datetime.now(timezone.utc) - timedelta(minutes=since_minutes)
                conditions.append(f"timestamp >= ${p}"); params.append(cutoff); p += 1

            where = "WHERE " + " AND ".join(conditions) if conditions else ""
            params += [limit, offset]

            async with pool.acquire() as conn:
                rows = await conn.fetch(f"""
                    SELECT * FROM logs {where}
                    ORDER BY timestamp DESC LIMIT ${p} OFFSET ${p+1}
                """, *params)
                total = await conn.fetchval(f"SELECT COUNT(*) FROM logs {where}", *params[:-2])

            return {
                "logs": [dict(r) for r in rows],
                "total": total,
                "limit": limit,
                "offset": offset
            }
        except Exception as e:
            logger.warning(f"DB query failed, using in-memory: {e}")

    # In-memory fallback
    logs = list(_logs_store)
    if source_ip:
        logs = [l for l in logs if l.get("source_ip") == source_ip]
    if event_type:
        logs = [l for l in logs if l.get("event_type") == event_type]
    if risk_level:
        logs = [l for l in logs if l.get("risk_level") == risk_level]

    return {
        "logs": logs[offset:offset + limit],
        "total": len(logs),
        "limit": limit,
        "offset": offset,
    }


@app.get("/alerts", tags=["alerts"])
async def get_alerts(
    limit: int = 50,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    attack_type: Optional[str] = None,
):
    """Get security alerts."""
    pool = await get_db()

    if pool:
        try:
            conditions = []
            params = []
            p = 1
            if severity:
                conditions.append(f"severity = ${p}"); params.append(severity); p += 1
            if status:
                conditions.append(f"status = ${p}"); params.append(status); p += 1
            if attack_type:
                conditions.append(f"attack_type = ${p}"); params.append(attack_type); p += 1

            where = "WHERE " + " AND ".join(conditions) if conditions else ""
            params.append(limit)

            async with pool.acquire() as conn:
                rows = await conn.fetch(
                    f"SELECT * FROM alerts {where} ORDER BY timestamp DESC LIMIT ${p}", *params
                )
            return {"alerts": [dict(r) for r in rows], "total": len(rows)}
        except Exception as e:
            logger.warning(f"DB alerts query failed: {e}")

    alerts = list(_alerts_store)
    if severity:
        alerts = [a for a in alerts if a.get("severity") == severity]
    if attack_type:
        alerts = [a for a in alerts if a.get("attack_type") == attack_type]

    return {"alerts": alerts[:limit], "total": len(alerts)}


@app.get("/threat-summary", tags=["analytics"])
async def get_threat_summary():
    """Aggregated threat analytics."""
    pool = await get_db()
    now = datetime.now(timezone.utc)

    summary = {
        "total_logs": _stats["logs_total"],
        "total_threats": _stats["threats_detected"],
        "uptime_seconds": int(time.time() - _stats["start_time"]),
        "alerts_by_severity": {},
        "attacks_by_type": {},
        "top_attacking_ips": [],
        "recent_threat_rate": 0,
        "timeline": [],
    }

    if pool:
        try:
            async with pool.acquire() as conn:
                # Counts
                summary["total_logs"] = await conn.fetchval("SELECT COUNT(*) FROM logs") or 0
                summary["total_threats"] = await conn.fetchval(
                    "SELECT COUNT(*) FROM logs WHERE risk_level != 'normal'"
                ) or 0

                # By severity
                rows = await conn.fetch(
                    "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity ORDER BY cnt DESC"
                )
                summary["alerts_by_severity"] = {r["severity"]: r["cnt"] for r in rows}

                # By attack type
                rows = await conn.fetch(
                    "SELECT attack_type, COUNT(*) as cnt FROM alerts GROUP BY attack_type ORDER BY cnt DESC LIMIT 10"
                )
                summary["attacks_by_type"] = {r["attack_type"]: r["cnt"] for r in rows}

                # Top IPs
                rows = await conn.fetch("""
                    SELECT source_ip, COUNT(*) as cnt, MAX(threat_score) as max_score
                    FROM logs WHERE risk_level != 'normal'
                    GROUP BY source_ip ORDER BY cnt DESC LIMIT 10
                """)
                summary["top_attacking_ips"] = [dict(r) for r in rows]

                # 24h timeline (hourly buckets)
                rows = await conn.fetch("""
                    SELECT DATE_TRUNC('hour', timestamp) as hour,
                           COUNT(*) as total,
                           SUM(CASE WHEN risk_level != 'normal' THEN 1 ELSE 0 END) as threats
                    FROM logs WHERE timestamp >= NOW() - INTERVAL '24 hours'
                    GROUP BY hour ORDER BY hour
                """)
                summary["timeline"] = [
                    {"hour": r["hour"].isoformat(), "total": r["total"], "threats": r["threats"]}
                    for r in rows
                ]
            return summary
        except Exception as e:
            logger.warning(f"DB summary failed: {e}")

    # In-memory fallback
    alerts = list(_alerts_store)
    logs = list(_logs_store)

    severity_counts: dict = {}
    attack_counts: dict = {}
    ip_counts: dict = {}

    for a in alerts:
        sev = a.get("severity", "unknown")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        atk = a.get("attack_type", "unknown")
        attack_counts[atk] = attack_counts.get(atk, 0) + 1

    for l in logs:
        if l.get("risk_level", "normal") != "normal":
            ip = l.get("source_ip", "")
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

    summary["alerts_by_severity"] = severity_counts
    summary["attacks_by_type"] = attack_counts
    summary["top_attacking_ips"] = [
        {"source_ip": ip, "cnt": cnt}
        for ip, cnt in sorted(ip_counts.items(), key=lambda x: -x[1])[:10]
    ]

    return summary


@app.post("/train-model", tags=["mlops"])
async def train_model(request: TrainRequest, background_tasks: BackgroundTasks):
    """Trigger model retraining."""
    async def _train():
        try:
            from services.threat_detection.training import train_models
            metadata = train_models(request.dataset_path)
            detector = get_detector()
            detector.load_models()
            await broadcast_ws("model_retrained", {"version": metadata.get("version"), "metrics": metadata.get("metrics")})
            logger.info(f"Model retrained: {metadata.get('version')}")
        except Exception as e:
            logger.error(f"Training failed: {e}")

    background_tasks.add_task(_train)
    return {"status": "training_started", "message": "Model training initiated in background"}


@app.get("/model-info", tags=["mlops"])
async def get_model_info():
    """Get current model metadata and metrics."""
    detector = get_detector()
    return detector.get_model_info()


@app.get("/system-health", tags=["monitoring"])
async def system_health():
    """System health check."""
    db_ok = False
    es_ok = False

    try:
        pool = await get_db()
        if pool:
            async with pool.acquire() as conn:
                await conn.fetchval("SELECT 1")
            db_ok = True
    except Exception:
        pass

    try:
        es = await get_es()
        if es:
            await es.ping()
            es_ok = True
    except Exception:
        pass

    detector = get_detector()

    return {
        "status": "operational",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "services": {
            "api": "healthy",
            "database": "healthy" if db_ok else "unavailable",
            "elasticsearch": "healthy" if es_ok else "unavailable",
            "ml_models": "loaded" if detector.loaded else "fallback",
        },
        "metrics": {
            "logs_ingested": _stats["logs_total"],
            "threats_detected": _stats["threats_detected"],
            "uptime_seconds": int(time.time() - _stats["start_time"]),
            "memory_logs": len(_logs_store),
            "memory_alerts": len(_alerts_store),
        },
        "model_version": detector.model_version,
    }


@app.patch("/alerts/{alert_id}", tags=["alerts"])
async def update_alert(alert_id: str, update: AlertUpdate):
    """Update alert status."""
    pool = await get_db()
    if pool:
        try:
            async with pool.acquire() as conn:
                await conn.execute(
                    "UPDATE alerts SET status = $1 WHERE alert_id = $2",
                    update.status, alert_id
                )
            return {"alert_id": alert_id, "status": update.status}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    for alert in _alerts_store:
        if alert.get("alert_id") == alert_id:
            alert["status"] = update.status
            return {"alert_id": alert_id, "status": update.status}

    raise HTTPException(status_code=404, detail="Alert not found")


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """Real-time WebSocket for live dashboard updates."""
    await websocket.accept()
    _ws_clients.append(websocket)
    logger.info(f"WS client connected. Total: {len(_ws_clients)}")

    try:
        # Send initial state
        await websocket.send_text(json.dumps({
            "type": "connected",
            "data": {"message": "Connected to SOC live feed"},
            "ts": datetime.now().isoformat()
        }))

        while True:
            # Keep alive ping
            await asyncio.sleep(30)
            await websocket.send_text(json.dumps({"type": "ping", "ts": datetime.now().isoformat()}))

    except WebSocketDisconnect:
        if websocket in _ws_clients:
            _ws_clients.remove(websocket)
        logger.info(f"WS client disconnected. Total: {len(_ws_clients)}")


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True, log_level="info")
