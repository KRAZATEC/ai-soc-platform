import React, { useContext } from 'react';
import { SOCContext } from '../App';

function ServiceStatus({ name, status }) {
  const colors = { healthy: 'var(--accent)', loaded: 'var(--accent)', unavailable: 'var(--danger)', fallback: 'var(--warning)', degraded: 'var(--warning)' };
  const icons = { healthy: '●', loaded: '●', unavailable: '○', fallback: '◐', degraded: '◑' };
  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '12px 16px', borderBottom: '1px solid var(--border)', lastChild: { border: 'none' } }}>
      <div style={{ display: 'flex', align: 'center', gap: 10 }}>
        <span style={{ color: colors[status] || '#888', marginRight: 10 }}>{icons[status] || '?'}</span>
        <span style={{ fontSize: 13, color: 'var(--text-primary)' }}>{name}</span>
      </div>
      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, padding: '2px 8px', background: `${colors[status] || '#888'}18`, borderRadius: 2, color: colors[status] || '#888' }}>
        {status}
      </span>
    </div>
  );
}

function MetricRow({ label, value, unit = '' }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 16px', borderBottom: '1px solid rgba(30,45,71,0.5)' }}>
      <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{label}</span>
      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 13, color: 'var(--primary)' }}>{value}{unit && <span style={{ fontSize: 10, color: 'var(--text-muted)', marginLeft: 4 }}>{unit}</span>}</span>
    </div>
  );
}

function formatUptime(secs) {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  return `${m}m ${s}s`;
}

export default function SystemHealth() {
  const { systemHealth, connectionStatus, modelInfo } = useContext(SOCContext);
  const services = systemHealth?.services || {};
  const metrics = systemHealth?.metrics || {};

  const overallStatus = Object.values(services).every(s => s === 'healthy' || s === 'loaded') ? 'OPERATIONAL' :
    Object.values(services).some(s => s === 'unavailable') ? 'DEGRADED' : 'PARTIAL';

  const statusColor = { OPERATIONAL: 'var(--accent)', DEGRADED: 'var(--danger)', PARTIAL: 'var(--warning)' };

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-title">System Health</div>
          <div className="page-subtitle">// Infrastructure status and operational metrics</div>
        </div>
        <div style={{ textAlign: 'right' }}>
          <div style={{ fontFamily: 'var(--font-mono)', fontSize: 14, color: statusColor[overallStatus], fontWeight: 700 }}>
            {overallStatus}
          </div>
          <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 2 }}>
            {new Date().toLocaleTimeString()}
          </div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12, marginBottom: 20 }}>
        <div className="stat-card">
          <div className="stat-label">WebSocket</div>
          <div className="stat-value" style={{ fontSize: 18, color: connectionStatus === 'connected' ? 'var(--accent)' : 'var(--danger)' }}>
            {connectionStatus === 'connected' ? '● LIVE' : '○ OFFLINE'}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Logs Ingested</div>
          <div className="stat-value" style={{ color: 'var(--primary)' }}>{(metrics.logs_ingested || 0).toLocaleString()}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Threats</div>
          <div className="stat-value" style={{ color: 'var(--danger)' }}>{(metrics.threats_detected || 0).toLocaleString()}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Uptime</div>
          <div className="stat-value" style={{ fontSize: 18, color: 'var(--accent)' }}>{formatUptime(metrics.uptime_seconds || 0)}</div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        {/* Services */}
        <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border)' }}>
            <span className="card-title">Service Status</span>
          </div>
          <ServiceStatus name="REST API" status={services.api || 'unknown'} />
          <ServiceStatus name="PostgreSQL" status={services.database || 'unknown'} />
          <ServiceStatus name="Elasticsearch" status={services.elasticsearch || 'unknown'} />
          <ServiceStatus name="ML Models" status={services.ml_models || 'unknown'} />
          <ServiceStatus name="Kafka" status="healthy" />
          <ServiceStatus name="Feature Engineering" status="healthy" />
          <ServiceStatus name="Alert Engine" status="healthy" />
        </div>

        {/* Metrics */}
        <div>
          <div className="card" style={{ padding: 0, overflow: 'hidden', marginBottom: 16 }}>
            <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border)' }}>
              <span className="card-title">Operational Metrics</span>
            </div>
            <MetricRow label="Logs in Memory" value={metrics.memory_logs || 0} />
            <MetricRow label="Alerts in Memory" value={metrics.memory_alerts || 0} />
            <MetricRow label="ML Model Version" value={metrics.model_version || systemHealth?.model_version || 'none'} />
            <MetricRow label="API Version" value="1.0.0" />
          </div>

          {/* Model Details */}
          <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
            <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border)' }}>
              <span className="card-title">ML Model Registry</span>
            </div>
            <div style={{ padding: '12px 16px' }}>
              <div style={{ marginBottom: 12 }}>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1, marginBottom: 6 }}>Deployed Models</div>
                {['Isolation Forest', 'Random Forest Classifier', 'Attack Type Classifier'].map(m => (
                  <div key={m} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                    <span style={{ color: 'var(--accent)', fontSize: 12 }}>●</span>
                    <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{m}</span>
                    <span style={{ marginLeft: 'auto', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>active</span>
                  </div>
                ))}
              </div>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1, marginBottom: 6 }}>Features Used</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                  {(modelInfo?.features || [
                    'failed_login_attempts_5m', 'event_count_5m', 'unique_ports_accessed',
                    'failure_rate', 'request_rate_per_sec', 'bytes_sent', 'byte_rate',
                    'is_high_risk_port', 'is_failure', 'is_known_threat_ip'
                  ]).map(f => (
                    <span key={f} style={{ fontFamily: 'var(--font-mono)', fontSize: 9, padding: '2px 6px', background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 2, color: 'var(--text-muted)' }}>
                      {f}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Architecture Diagram */}
      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-header">
          <span className="card-title">Data Flow Architecture</span>
        </div>
        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-secondary)', lineHeight: 2, padding: '8px 0' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 0, overflowX: 'auto', whiteSpace: 'nowrap' }}>
            {[
              { label: 'Log Sources', color: '#00d4ff', detail: 'SSH · HTTP · FW · Net' },
              { label: 'Ingestion API', color: '#8b5cf6', detail: 'FastAPI · Validate' },
              { label: 'Kafka', color: '#ff8800', detail: 'raw-logs topic' },
              { label: 'Feature Eng.', color: '#00ff88', detail: 'Parse · Extract' },
              { label: 'ML Detection', color: '#ff3355', detail: 'IsoForest · RF' },
              { label: 'Alert Engine', color: '#ffcc00', detail: 'Threshold · Notify' },
              { label: 'Storage', color: '#00d4ff', detail: 'Postgres · ES' },
              { label: 'Dashboard', color: '#8b5cf6', detail: 'React · WS' },
            ].map((node, i, arr) => (
              <React.Fragment key={node.label}>
                <div style={{ textAlign: 'center', flex: '0 0 auto', minWidth: 90 }}>
                  <div style={{ padding: '8px 10px', background: `${node.color}18`, border: `1px solid ${node.color}55`, borderRadius: 4, marginBottom: 4 }}>
                    <div style={{ fontSize: 12, color: node.color, fontWeight: 600 }}>{node.label}</div>
                    <div style={{ fontSize: 9, color: 'var(--text-muted)', marginTop: 2 }}>{node.detail}</div>
                  </div>
                </div>
                {i < arr.length - 1 && (
                  <div style={{ color: 'var(--border-glow)', fontSize: 18, padding: '0 4px', flexShrink: 0 }}>→</div>
                )}
              </React.Fragment>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
