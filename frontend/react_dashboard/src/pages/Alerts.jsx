import React, { useContext, useState, useMemo } from 'react';
import { SOCContext } from '../App';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, normal: 4 };

export default function Alerts() {
  const { alerts, setAlerts, apiBase } = useContext(SOCContext);
  const [filter, setFilter] = useState({ severity: '', attack_type: '', status: '' });
  const [sortBy, setSortBy] = useState('timestamp');
  const [selected, setSelected] = useState(null);

  const filtered = useMemo(() => {
    let arr = [...alerts];
    if (filter.severity) arr = arr.filter(a => a.severity === filter.severity);
    if (filter.attack_type) arr = arr.filter(a => a.attack_type === filter.attack_type);
    if (filter.status) arr = arr.filter(a => a.status === filter.status);
    arr.sort((a, b) => {
      if (sortBy === 'severity') return (SEVERITY_ORDER[a.severity] || 9) - (SEVERITY_ORDER[b.severity] || 9);
      if (sortBy === 'score') return (b.threat_score || 0) - (a.threat_score || 0);
      return new Date(b.timestamp) - new Date(a.timestamp);
    });
    return arr;
  }, [alerts, filter, sortBy]);

  const updateAlertStatus = async (alertId, status) => {
    try {
      await fetch(`${apiBase}/alerts/${alertId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': 'soc-dev-key-change-in-prod' },
        body: JSON.stringify({ status }),
      });
      setAlerts(prev => prev.map(a => a.alert_id === alertId ? { ...a, status } : a));
      if (selected?.alert_id === alertId) setSelected({ ...selected, status });
    } catch (e) {
      console.error('Failed to update alert:', e);
    }
  };

  const attackTypes = [...new Set(alerts.map(a => a.attack_type).filter(Boolean))];

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-title">Threat Alerts</div>
          <div className="page-subtitle">// {alerts.length} total alerts — {alerts.filter(a => a.status === 'open').length} open</div>
        </div>
      </div>

      {/* Filters */}
      <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap' }}>
        <select className="input" value={filter.severity} onChange={e => setFilter(f => ({ ...f, severity: e.target.value }))}>
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select className="input" value={filter.attack_type} onChange={e => setFilter(f => ({ ...f, attack_type: e.target.value }))}>
          <option value="">All Attack Types</option>
          {attackTypes.map(t => <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>)}
        </select>
        <select className="input" value={filter.status} onChange={e => setFilter(f => ({ ...f, status: e.target.value }))}>
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
        </select>
        <select className="input" value={sortBy} onChange={e => setSortBy(e.target.value)}>
          <option value="timestamp">Sort: Newest</option>
          <option value="severity">Sort: Severity</option>
          <option value="score">Sort: Score</option>
        </select>
        <span style={{ fontSize: 12, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', alignSelf: 'center', marginLeft: 'auto' }}>
          {filtered.length} results
        </span>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: selected ? '1fr 380px' : '1fr', gap: 16 }}>
        {/* Alerts Table */}
        <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
          <div style={{ overflowY: 'auto', maxHeight: 'calc(100vh - 240px)' }}>
            <table className="data-table">
              <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-card)', zIndex: 1 }}>
                <tr>
                  <th>Timestamp</th>
                  <th>Source IP</th>
                  <th>Attack Type</th>
                  <th>Severity</th>
                  <th>Score</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 ? (
                  <tr><td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 40 }}>No alerts match filters</td></tr>
                ) : filtered.map((alert, i) => (
                  <tr
                    key={alert.alert_id || i}
                    style={{ cursor: 'pointer', background: selected?.alert_id === alert.alert_id ? 'rgba(0,212,255,0.05)' : undefined }}
                    onClick={() => setSelected(selected?.alert_id === alert.alert_id ? null : alert)}
                  >
                    <td style={{ color: 'var(--text-muted)' }}>{new Date(alert.timestamp).toLocaleString()}</td>
                    <td style={{ color: 'var(--danger)' }}>{alert.source_ip}</td>
                    <td style={{ color: 'var(--text-primary)' }}>{(alert.attack_type || '').replace(/_/g, ' ')}</td>
                    <td><span className={`badge badge-${alert.severity}`}>{alert.severity}</span></td>
                    <td>
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: scoreColor(alert.threat_score) }}>
                        {((alert.threat_score || 0) * 100).toFixed(1)}%
                      </span>
                    </td>
                    <td>
                      <span style={{
                        fontFamily: 'var(--font-mono)', fontSize: 10, padding: '2px 6px', borderRadius: 2,
                        background: alert.status === 'open' ? 'rgba(255,51,85,0.1)' : alert.status === 'resolved' ? 'rgba(0,204,102,0.1)' : 'rgba(255,136,0,0.1)',
                        color: alert.status === 'open' ? 'var(--danger)' : alert.status === 'resolved' ? 'var(--accent)' : 'var(--warning)',
                      }}>{alert.status || 'open'}</span>
                    </td>
                    <td onClick={e => e.stopPropagation()}>
                      <div style={{ display: 'flex', gap: 4 }}>
                        {alert.status !== 'acknowledged' && (
                          <button className="btn btn-primary" style={{ padding: '3px 8px', fontSize: 10 }}
                            onClick={() => updateAlertStatus(alert.alert_id, 'acknowledged')}>ACK</button>
                        )}
                        {alert.status !== 'resolved' && (
                          <button className="btn" style={{ padding: '3px 8px', fontSize: 10, background: 'rgba(0,204,102,0.1)', color: 'var(--accent)', border: '1px solid rgba(0,204,102,0.2)' }}
                            onClick={() => updateAlertStatus(alert.alert_id, 'resolved')}>RESOLVE</button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Detail Panel */}
        {selected && (
          <div className="card" style={{ maxHeight: 'calc(100vh - 240px)', overflowY: 'auto' }}>
            <div className="card-header">
              <span className="card-title">Alert Detail</span>
              <button style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', fontSize: 16 }}
                onClick={() => setSelected(null)}>✕</button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 4, textTransform: 'uppercase', letterSpacing: 1 }}>Alert ID</div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-secondary)', wordBreak: 'break-all' }}>{selected.alert_id}</div>
              </div>

              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 4, textTransform: 'uppercase', letterSpacing: 1 }}>Attack Type</div>
                <div style={{ fontSize: 16, fontWeight: 600, color: 'var(--text-primary)' }}>
                  {(selected.attack_type || '').replace(/_/g, ' ').toUpperCase()}
                </div>
              </div>

              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 4, textTransform: 'uppercase', letterSpacing: 1 }}>Threat Score</div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <div style={{ flex: 1, height: 6, background: 'var(--bg-deep)', borderRadius: 3, overflow: 'hidden' }}>
                    <div style={{ height: '100%', width: `${(selected.threat_score || 0) * 100}%`, background: scoreColor(selected.threat_score), borderRadius: 3 }} />
                  </div>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 14, color: scoreColor(selected.threat_score), fontWeight: 700 }}>
                    {((selected.threat_score || 0) * 100).toFixed(1)}%
                  </span>
                </div>
              </div>

              <DetailRow label="Source IP" value={selected.source_ip} color="var(--danger)" />
              <DetailRow label="Destination IP" value={selected.destination_ip} />
              <DetailRow label="Event Type" value={selected.event_type} />
              <DetailRow label="Severity" value={<span className={`badge badge-${selected.severity}`}>{selected.severity}</span>} />
              <DetailRow label="Timestamp" value={new Date(selected.timestamp).toLocaleString()} />

              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 6, textTransform: 'uppercase', letterSpacing: 1 }}>Description</div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.6, background: 'var(--bg-surface)', padding: '10px 12px', borderRadius: 4, borderLeft: '2px solid var(--border-glow)' }}>
                  {selected.description}
                </div>
              </div>

              {selected.features && (
                <div>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 6, textTransform: 'uppercase', letterSpacing: 1 }}>Feature Context</div>
                  <div style={{ background: 'var(--bg-surface)', borderRadius: 4, padding: '10px 12px' }}>
                    {Object.entries(selected.features).map(([k, v]) => (
                      <div key={k} style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>{k.replace(/_/g, ' ')}</span>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-mono)' }}>{typeof v === 'number' ? v.toFixed(3) : v}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function DetailRow({ label, value, color }) {
  return (
    <div>
      <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 3, textTransform: 'uppercase', letterSpacing: 1 }}>{label}</div>
      <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: color || 'var(--text-secondary)' }}>{value}</div>
    </div>
  );
}

function scoreColor(score) {
  if (!score) return 'var(--accent)';
  if (score >= 0.7) return 'var(--danger)';
  if (score >= 0.5) return 'var(--warning)';
  if (score >= 0.3) return '#ffcc00';
  return 'var(--accent)';
}
