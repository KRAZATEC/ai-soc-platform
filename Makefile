.PHONY: up down build logs ps clean train test api-docs shell-api shell-db

# ─── Docker ──────────────────────────────────────────────────────────────────

up:
	docker compose -f docker/docker-compose.yml up -d
	@echo "✓ Services started"
	@echo "  Dashboard:   http://localhost:3000"
	@echo "  API Docs:    http://localhost:8000/docs"
	@echo "  Grafana:     http://localhost:3001"
	@echo "  Kafka UI:    http://localhost:8080"

down:
	docker compose -f docker/docker-compose.yml down

build:
	docker compose -f docker/docker-compose.yml build --no-cache

logs:
	docker compose -f docker/docker-compose.yml logs -f $(service)

ps:
	docker compose -f docker/docker-compose.yml ps

restart:
	docker compose -f docker/docker-compose.yml restart $(service)

clean:
	docker compose -f docker/docker-compose.yml down -v --remove-orphans
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	@echo "✓ Cleaned up"

# ─── Development ─────────────────────────────────────────────────────────────

install:
	pip install -r requirements.txt
	cd frontend/react_dashboard && npm install

dev-api:
	uvicorn api.fastapi_app.main:app --reload --port 8000 --log-level info

dev-frontend:
	cd frontend/react_dashboard && npm start

dev-generator:
	python services/log-ingestion/log_generator.py --interval 0.3

dev-features:
	python services/feature-engineering/log_parser.py

# ─── ML ──────────────────────────────────────────────────────────────────────

train:
	python services/threat-detection/training.py
	@echo "✓ Models trained"

train-mlflow:
	python mlops/pipelines/training_pipeline.py

drift-monitor:
	python mlops/monitoring/drift_monitor.py

train-api:
	curl -s -X POST http://localhost:8000/train-model \
		-H "X-API-Key: soc-dev-key-change-in-prod" \
		-H "Content-Type: application/json" \
		-d '{"force": true}' | python -m json.tool

# ─── Testing ─────────────────────────────────────────────────────────────────

test-ingest:
	curl -s -X POST http://localhost:8000/ingest-log \
		-H "Content-Type: application/json" \
		-H "X-API-Key: soc-dev-key-change-in-prod" \
		-d '{"timestamp":"$(shell date -u +%Y-%m-%dT%H:%M:%SZ)","source_ip":"185.220.101.45","destination_ip":"10.0.1.10","event_type":"ssh_auth","status":"Failed","raw_log":"sshd[1234]: Failed password for root from 185.220.101.45"}' \
		| python -m json.tool

test-health:
	curl -s http://localhost:8000/system-health | python -m json.tool

test-summary:
	curl -s http://localhost:8000/threat-summary | python -m json.tool

test-alerts:
	curl -s "http://localhost:8000/alerts?limit=5" | python -m json.tool

test-generator-dry:
	python services/log-ingestion/log_generator.py --dry-run

# ─── Database ────────────────────────────────────────────────────────────────

shell-db:
	docker exec -it soc-postgres psql -U soc -d socdb

db-logs:
	docker exec soc-postgres psql -U soc -d socdb -c "SELECT source_ip, event_type, risk_level, threat_score FROM logs ORDER BY created_at DESC LIMIT 20;"

db-alerts:
	docker exec soc-postgres psql -U soc -d socdb -c "SELECT source_ip, attack_type, severity, threat_score FROM alerts ORDER BY created_at DESC LIMIT 10;"

# ─── Utilities ───────────────────────────────────────────────────────────────

shell-api:
	docker exec -it soc-api bash

api-docs:
	open http://localhost:8000/docs

kafka-topics:
	docker exec soc-kafka kafka-topics --bootstrap-server localhost:9092 --list

kafka-consume:
	docker exec soc-kafka kafka-console-consumer --bootstrap-server localhost:9092 --topic raw-logs --from-beginning --max-messages 5

es-health:
	curl -s http://localhost:9200/_cluster/health | python -m json.tool

# ─── Production Kubernetes ───────────────────────────────────────────────────

k8s-deploy:
	kubectl apply -f k8s/deployment.yaml

k8s-status:
	kubectl get all -n soc-platform

k8s-logs:
	kubectl logs -n soc-platform -l app=soc-api -f

k8s-delete:
	kubectl delete -f k8s/deployment.yaml
