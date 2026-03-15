-- SOC Platform Database Initialization
-- Runs once when the postgres container first starts

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- Logs table
CREATE TABLE IF NOT EXISTS logs (
    id          BIGSERIAL PRIMARY KEY,
    log_id      TEXT UNIQUE NOT NULL,
    timestamp   TIMESTAMPTZ NOT NULL,
    source_ip   INET,
    destination_ip INET,
    event_type  TEXT NOT NULL,
    status      TEXT,
    raw_log     TEXT,
    threat_score DOUBLE PRECISION DEFAULT 0,
    risk_level  TEXT DEFAULT 'normal',
    attack_type TEXT DEFAULT 'normal',
    features    JSONB DEFAULT '{}',
    ingested_at TIMESTAMPTZ DEFAULT NOW(),
    created_at  TIMESTAMPTZ DEFAULT NOW()
);

-- Alerts table
CREATE TABLE IF NOT EXISTS alerts (
    id          BIGSERIAL PRIMARY KEY,
    alert_id    UUID UNIQUE DEFAULT uuid_generate_v4(),
    log_id      TEXT REFERENCES logs(log_id) ON DELETE SET NULL,
    timestamp   TIMESTAMPTZ NOT NULL,
    source_ip   INET,
    destination_ip INET,
    event_type  TEXT,
    attack_type TEXT NOT NULL,
    severity    TEXT NOT NULL,
    threat_score DOUBLE PRECISION,
    description TEXT,
    features    JSONB DEFAULT '{}',
    status      TEXT DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved','false_positive')),
    resolved_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ DEFAULT NOW()
);

-- Model registry table
CREATE TABLE IF NOT EXISTS model_versions (
    id           SERIAL PRIMARY KEY,
    version      TEXT UNIQUE NOT NULL,
    trained_at   TIMESTAMPTZ NOT NULL,
    metrics      JSONB DEFAULT '{}',
    features     JSONB DEFAULT '[]',
    is_active    BOOLEAN DEFAULT FALSE,
    model_path   TEXT,
    notes        TEXT,
    created_at   TIMESTAMPTZ DEFAULT NOW()
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_logs_timestamp     ON logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_logs_source_ip     ON logs(source_ip);
CREATE INDEX IF NOT EXISTS idx_logs_risk_level    ON logs(risk_level);
CREATE INDEX IF NOT EXISTS idx_logs_event_type    ON logs(event_type);
CREATE INDEX IF NOT EXISTS idx_logs_attack_type   ON logs(attack_type);
CREATE INDEX IF NOT EXISTS idx_logs_threat_score  ON logs(threat_score DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp   ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity    ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status      ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_attack_type ON alerts(attack_type);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip   ON alerts(source_ip);

-- Materialized view: hourly threat summary (refresh periodically)
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_hourly_threats AS
SELECT
    DATE_TRUNC('hour', timestamp) AS hour,
    COUNT(*) AS total_logs,
    SUM(CASE WHEN risk_level != 'normal' THEN 1 ELSE 0 END) AS threat_count,
    AVG(threat_score) AS avg_threat_score,
    COUNT(DISTINCT source_ip) AS unique_source_ips
FROM logs
WHERE timestamp >= NOW() - INTERVAL '7 days'
GROUP BY DATE_TRUNC('hour', timestamp)
ORDER BY hour DESC;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_hourly_threats_hour ON mv_hourly_threats(hour);

-- Function to refresh materialized view
CREATE OR REPLACE FUNCTION refresh_threat_summary()
RETURNS void AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY mv_hourly_threats;
END;
$$ LANGUAGE plpgsql;

-- Insert sample data for testing (optional)
INSERT INTO logs (log_id, timestamp, source_ip, destination_ip, event_type, status, raw_log, threat_score, risk_level, attack_type)
VALUES
  ('log_init_001', NOW() - INTERVAL '1 hour', '192.168.1.100'::INET, '10.0.1.1'::INET, 'ssh_auth', 'Accepted', 'sshd[1234]: Accepted password for user from 192.168.1.100', 0.05, 'normal', 'normal'),
  ('log_init_002', NOW() - INTERVAL '45 minutes', '185.220.101.45'::INET, '10.0.1.10'::INET, 'ssh_auth', 'Failed', 'sshd[2345]: Failed password for root from 185.220.101.45', 0.87, 'high', 'brute_force'),
  ('log_init_003', NOW() - INTERVAL '30 minutes', '45.33.32.156'::INET, '10.0.1.10'::INET, 'firewall', 'BLOCK', 'FIREWALL BLOCK TCP src=45.33.32.156 dport=22 sport=54321', 0.72, 'high', 'port_scan')
ON CONFLICT (log_id) DO NOTHING;

COMMENT ON TABLE logs IS 'Ingested and analyzed security log events';
COMMENT ON TABLE alerts IS 'Generated security alerts from threat detection';
COMMENT ON TABLE model_versions IS 'ML model version registry';

SELECT 'SOC Database initialized successfully' AS status;
