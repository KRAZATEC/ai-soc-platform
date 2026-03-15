# ⬡ AI SOC Platform — AI-Powered Security Threat Detection

A production-style miniature Security Operations Center (SOC) platform that ingests logs, detects cyber threats using machine learning, generates alerts, and visualizes security insights through a real-time monitoring dashboard.

---

## 🏗 System Architecture

```
Log Sources → Ingestion API → Kafka → Feature Engineering → ML Detection → Alert Engine → Storage → Dashboard
     ↓              ↓           ↓              ↓                  ↓              ↓            ↓         ↓
  Simulated      FastAPI    raw-logs      log-features     IsoForest+RF    Threshold    Postgres   React+WS
  (SSH,HTTP,     REST+WS     topic          topic            Ensemble       + Email     + Elastic  real-time
  Firewall,Net)                                                             + Webhook
```

## 📦 Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend API | FastAPI + WebSockets |
| Stream Processing | Apache Kafka |
| ML Detection | Isolation Forest + Random Forest (scikit-learn) |
| Feature Engineering | Custom Python pipeline |
| MLOps | MLflow experiment tracking |
| Databases | PostgreSQL (structured) + Elasticsearch (log search) |
| Frontend | React + Recharts |
| Monitoring | Grafana + Prometheus |
| Containerization | Docker + Docker Compose |
| Orchestration (optional) | Kubernetes |

---

## 🚀 Quick Start

### Prerequisites
- Docker Desktop (with 8GB+ memory allocated)
- Docker Compose v2.x
- Node.js 20+ (for local frontend dev)
- Python 3.11+ (for local backend dev)

### 1. Clone & Configure
```bash
git clone <repo-url>
cd ai-soc-platform
cp .env.example .env
# Edit .env if needed (defaults work out of box)
```

### 2. Start All Services
```bash
docker compose -f docker/docker-compose.yml up -d
```

Wait ~60s for all services to initialize, then:

| Service | URL |
|---------|-----|
| **SOC Dashboard** | http://localhost:3000 |
| **API Docs** | http://localhost:8000/docs |
| **Grafana** | http://localhost:3001 (admin/socadmin) |
| **Kafka UI** | http://localhost:8080 |
| **Prometheus** | http://localhost:9090 |

### 3. Train the ML Models
```bash
# Via API (triggers background training)
curl -X POST http://localhost:8000/train-model \
  -H "X-API-Key: soc-dev-key-change-in-prod" \
  -H "Content-Type: application/json" \
  -d '{"force": true}'

# Or directly
docker exec soc-api python /app/services/threat-detection/training.py
```

### 4. Start Log Generation
The log generator starts automatically in Docker. To run locally:
```bash
python services/log-ingestion/log_generator.py --interval 0.3
```

---

## 📂 Project Structure

```
ai-soc-platform/
│
├── services/
│   ├── log-ingestion/
│   │   ├── kafka_producer.py      # Kafka producer, log validation, enrichment
│   │   └── log_generator.py       # Simulated enterprise attack log generator
│   │
│   ├── feature-engineering/
│   │   └── log_parser.py          # Kafka consumer, feature extraction pipeline
│   │
│   ├── threat-detection/
│   │   ├── training.py            # Full ML training pipeline (IF + RF)
│   │   └── inference.py           # Real-time threat scoring (ensemble)
│   │
│   └── alert-engine/
│       └── alert_service.py       # Alert creation, webhook/email dispatch
│
├── api/
│   └── fastapi_app/
│       └── main.py                # FastAPI app: all endpoints + WebSocket
│
├── frontend/
│   └── react_dashboard/
│       └── src/
│           ├── App.jsx             # Root app, routing, WebSocket context
│           ├── pages/
│           │   ├── Overview.jsx    # Real-time threat overview
│           │   ├── Alerts.jsx      # Alert management table
│           │   ├── LogExplorer.jsx # Searchable log explorer
│           │   ├── ModelInsights.jsx # ML model performance
│           │   └── SystemHealth.jsx  # Service health dashboard
│           └── hooks/
│               └── useWebSocket.js # WS hook with auto-reconnect
│
├── mlops/
│   ├── pipelines/
│   │   └── training_pipeline.py   # MLflow-wrapped training pipeline
│   ├── model_registry/            # Trained model artifacts (auto-created)
│   └── monitoring/
│       └── drift_monitor.py       # Automated model drift detection
│
├── docker/
│   ├── docker-compose.yml         # Full stack orchestration
│   ├── Dockerfile.api             # Multi-stage Python service image
│   ├── Dockerfile.frontend        # React → nginx production image
│   ├── postgres/init.sql          # DB schema + indexes
│   ├── prometheus/prometheus.yml  # Scrape config
│   └── grafana/provisioning/      # Auto-provisioned datasources/dashboards
│
├── k8s/
│   └── deployment.yaml            # Production Kubernetes manifests
│
├── datasets/                      # Training datasets (auto-created synthetic)
├── requirements.txt               # Python dependencies
└── .env.example                   # Environment configuration template
```

---

## 🔌 API Reference

All endpoints require `X-API-Key` header for write operations.

### Log Ingestion
```
POST /ingest-log
Content-Type: application/json
X-API-Key: <your-key>

{
  "timestamp": "2024-01-15T10:30:00Z",
  "source_ip": "185.220.101.45",
  "destination_ip": "10.0.1.10",
  "event_type": "ssh_auth",
  "status": "Failed",
  "raw_log": "sshd[1234]: Failed password for root from 185.220.101.45 port 54321"
}

Response:
{
  "status": "processed",
  "log_id": "log_1705312200_a4f2",
  "prediction": {
    "threat_score": 0.87,
    "attack_type": "brute_force",
    "risk_level": "high",
    "is_threat": true
  },
  "alert_created": true,
  "alert_id": "uuid-..."
}
```

### Query Endpoints
```
GET /logs?limit=100&source_ip=185.220.101.45&risk_level=high&since_minutes=60
GET /alerts?severity=high&status=open&attack_type=brute_force
GET /threat-summary
GET /model-info
GET /system-health
```

### ML Operations
```
POST /train-model       # Trigger background retraining
PATCH /alerts/{id}      # Update alert status (open/acknowledged/resolved)
```

### WebSocket
```
ws://localhost:8000/ws

Events received:
  { "type": "new_alert", "data": {...alert} }
  { "type": "log_ingested", "data": { threat_score, risk_level, source_ip } }
  { "type": "model_retrained", "data": { version, metrics } }
  { "type": "ping" }
```

---

## 🤖 ML Models

### Ensemble Architecture

```
Raw Features → Isolation Forest → anomaly_score (0-1)
             →                  ↘
                                  Weighted Ensemble → Final Threat Score
             →                  ↗
             → Random Forest   → threat_probability (0-1)
             → Attack Classifier → attack_type label
```

**Ensemble weighting:** 40% Isolation Forest + 60% Random Forest

### Feature Engineering (15 features)

| Feature | Description |
|---------|-------------|
| `failed_login_attempts_5m` | SSH/login failures in 5-min window |
| `event_count_5m` | Total events from IP in 5 min |
| `event_count_1m` | Events in last 1 minute |
| `unique_ports_accessed` | Distinct ports contacted |
| `failure_rate` | Ratio of failed events |
| `request_rate_per_sec` | Events per second (1-min window) |
| `avg_bytes_sent` | Rolling average bytes |
| `bytes_sent` | Current event bytes |
| `byte_rate` | Bytes per second |
| `duration` | Connection duration |
| `port` | Target port number |
| `event_type_code` | Encoded event type |
| `is_high_risk_port` | Port in known-risk list |
| `is_failure` | Current event is failure |
| `is_known_threat_ip` | IP in threat intelligence list |

### Risk Levels

| Score | Risk Level | Action |
|-------|-----------|--------|
| < 0.30 | Normal | Log only |
| 0.30–0.50 | Low | Alert created |
| 0.50–0.70 | Medium | Alert + webhook |
| 0.70–0.90 | High | Alert + webhook + email |
| > 0.90 | Critical | Alert + all channels |

### Training Datasets

Use any of these public datasets (place in `datasets/`):

- **CICIDS2017**: https://www.unb.ca/cic/datasets/ids-2017.html
- **NSL-KDD**: https://www.unb.ca/cic/datasets/nsl.html
- **UNSW-NB15**: https://research.unsw.edu.au/projects/unsw-nb15-dataset
- **TON-IoT**: https://research.unsw.edu.au/projects/toniot-datasets

Or use the built-in synthetic dataset generator (default).

---

## 🐳 Docker Services

| Container | Purpose | Port |
|-----------|---------|------|
| `soc-api` | FastAPI backend | 8000 |
| `soc-frontend` | React dashboard (nginx) | 3000 |
| `soc-kafka` | Message streaming | 9092 |
| `soc-zookeeper` | Kafka coordinator | 2181 |
| `soc-postgres` | Application database | 5432 |
| `soc-elasticsearch` | Log search engine | 9200 |
| `soc-grafana` | Metrics dashboard | 3001 |
| `soc-prometheus` | Metrics collection | 9090 |
| `soc-kafka-ui` | Kafka topic browser | 8080 |
| `soc-feature-eng` | Feature extraction worker | — |
| `soc-log-generator` | Simulated attack logs | — |

---

## ☸️ Kubernetes Deployment

```bash
# Build and push images
docker build -f docker/Dockerfile.api -t your-registry/soc-api:latest .
docker build -f docker/Dockerfile.frontend ./frontend/react_dashboard -t your-registry/soc-frontend:latest
docker push your-registry/soc-api:latest
docker push your-registry/soc-frontend:latest

# Update image references in k8s/deployment.yaml, then:
kubectl apply -f k8s/deployment.yaml
kubectl get pods -n soc-platform
```

---

## 🔒 Security

- **API Key auth** on all write endpoints (`X-API-Key` header)
- **Input validation** via Pydantic with IP format checking
- **Rate limiting** configurable via nginx/ingress
- **CORS** configured (tighten `allow_origins` in production)
- **GZip** compression on API responses
- **SQL injection** protection via parameterized asyncpg queries

**Production checklist:**
- [ ] Change `API_KEY` from default value
- [ ] Change `POSTGRES_PASSWORD`
- [ ] Change Grafana `GF_SECURITY_ADMIN_PASSWORD`
- [ ] Enable TLS on ingress
- [ ] Set `ALERT_WEBHOOK_URL` for real-time notifications
- [ ] Configure SMTP for email alerts

---

## 📊 MLOps Pipeline

```bash
# Run full MLflow-tracked training pipeline
python mlops/pipelines/training_pipeline.py

# Start drift monitor (watches for model degradation)
python mlops/monitoring/drift_monitor.py

# Start MLflow UI (if running locally)
mlflow ui --port 5001
# Open http://localhost:5001
```

---

## 🛠 Local Development

```bash
# Backend
pip install -r requirements.txt
uvicorn api.fastapi_app.main:app --reload --port 8000

# Frontend
cd frontend/react_dashboard
npm install
npm start   # http://localhost:3000

# Log generator (dry-run mode)
python services/log-ingestion/log_generator.py --dry-run
```

---

## 📈 Simulated Attack Scenarios

The log generator automatically produces these attack scenarios:

| Scenario | Description | Indicator |
|----------|-------------|-----------|
| **Brute Force** | 10-100 SSH failures/burst | High `failed_login_attempts_5m` |
| **Port Scan** | 10-30 firewall blocks/burst | High `unique_ports_accessed` |
| **Web Attack** | Admin/sensitive path probing | High failure rate on HTTP |
| **DDoS** | 20-50 high-volume flows/burst | High `bytes_sent`, `request_rate` |
| **Credential Stuffing** | Mass web login attempts | High `failed_login_attempts_5m` + HTTP |

---

## License

MIT License — See LICENSE file for details.
