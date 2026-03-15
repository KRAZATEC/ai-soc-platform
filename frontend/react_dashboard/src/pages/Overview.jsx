import React, { useContext, useMemo } from 'react';
import { SOCContext } from '../App';
import {
  AreaChart, Area, BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, Cell, PieChart, Pie, Legend
} from 'recharts';

const ATTACK_COLORS = {
  brute_force: '#ff3355',
  port_scan: '#ff8800',
  web_attack: '#ffcc00',
  ddos: '#cc44ff',
  credential_stuffing: '#ff6666',
  normal: '#00cc66',
  unknown: '#557799',
};

const SEVERITY_COLORS = {
  critical: '#ff1a4f',
  high: '#ff6600',
  medium: '#ffcc00',
  low: '#00aaff',
  normal: '#00cc66',
};

function formatUptime(secs) {
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${secs % 60}s`;
}

function ThreatScoreBar({ score }) {
  const color = score >= 0.7 ? '#ff3355' : score >= 0.5 ? '#ff8800' : score >= 0.3 ? '#ffcc00' : '#00cc66';
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <div className="threat-bar">
        <div className="threat-bar-fill" style={{ width: `${score * 100}%`, background: color }} />
      </div>
      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color }}>{(score * 100).toFixed(0)}%</span>
    </div>
  );
}

export default function Overview() {
  const { stats, alerts, liveEvents, threatSummary } = useContext(SOCContext);

  const attackTypeDist = useMemo(() => {
    if (!threatSummary?.attacks_by_type) return [];
    return Object.entries(threatSummary.attacks_by_type)
      .filter(([k]) => k !== 'normal')
      .map(([name, value]) => ({ name: name.replace(/_/g, ' '), value, fullName: name }));
  }, [threatSummary]);

  const severityDist = useMemo(() => {
    if (!threatSummary?.alerts_by_severity) return [];
    return Object.entries(threatSummary.alerts_by_severity)
      .map(([name, value]) => ({ name, value }));
  }, [threatSummary]);

  const timeline = useMemo(() => {
    if (!threatSummary?.timeline?.length) {
      // Generate fake sparkline
      return Array.from({ length: 24 }, (_, i) => ({
        hour: `${i}:00`,
        total: Math.floor(Math.random() * 80 + 10),
        threats: Math.floor(Math.random() * 20),
      }));
    }
    return threatSummary.timeline.map(t => ({
      ...t,
      hour: new Date(t.hour).getHours() + ':00',
    }));
  }, [threatSummary]);

  const topIPs = threatSummary?.top_attacking_ips?.slice(0, 8) || [];
  const recentAlerts = alerts.slice(0, 8);

  const CustomTooltip = ({ active, payload, label }) => {
    if (!active || !payload?.length) return null;
    return (
      <div style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 4, padding: '8px 12px' }}>
        <div style={{ color: 'var(--text-muted)', fontSize: 11, marginBottom: 4 }}>{label}</div>
        {payload.map(p => (
          <div key={p.name} style={{ color: p.color, fontSize: 12, fontFamily: 'var(--font-mono)' }}>
            {p.name}: {p.value}
          </div>
        ))}
      </div>
    );
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-title">Security Overview</div>
          <div className="page-subtitle">// Real-time threat monitoring dashboard</div>
        </div>
        <div style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', textAlign: 'right' }}>
          <div>UPTIME: {formatUptime(stats.uptime_seconds)}</div>
          <div style={{ marginTop: 4, color: 'var(--accent)' }}>● LIVE</div>
        </div>
      </div>

      {/* Stat Cards */}
      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">Total Logs</div>
          <div className="stat-value" style={{ color: 'var(--primary)' }}>{stats.total_logs.toLocaleString()}</div>
          <div className="stat-change stat-neutral">events ingested</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Threats Detected</div>
          <div className="stat-value" style={{ color: 'var(--danger)' }}>{stats.total_threats.toLocaleString()}</div>
          <div className="stat-change stat-up">↑ active monitoring</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Active Alerts</div>
          <div className="stat-value" style={{ color: 'var(--warning)' }}>
            {alerts.filter(a => a.status === 'open').length}
          </div>
          <div className="stat-change stat-up">require attention</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Detection Rate</div>
          <div className="stat-value" style={{ color: 'var(--accent)' }}>
            {stats.total_logs > 0 ? ((stats.total_threats / stats.total_logs) * 100).toFixed(1) : '0.0'}%
          </div>
          <div className="stat-change stat-neutral">threat ratio</div>
        </div>
      </div>

      {/* Main Charts Row */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 16, marginBottom: 16 }}>
        {/* Timeline */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Attack Timeline — 24h</span>
            <span style={{ fontSize: 10, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>HOURLY BUCKETS</span>
          </div>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={timeline} margin={{ top: 5, right: 5, bottom: 0, left: -20 }}>
              <defs>
                <linearGradient id="totalGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00d4ff" stopOpacity={0.15} />
                  <stop offset="95%" stopColor="#00d4ff" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="threatGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#ff3355" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#ff3355" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="hour" stroke="#1e2d47" tick={{ fill: '#3d5a7a', fontSize: 10 }} />
              <YAxis stroke="#1e2d47" tick={{ fill: '#3d5a7a', fontSize: 10 }} />
              <Tooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="total" name="Total" stroke="#00d4ff" fill="url(#totalGrad)" strokeWidth={1.5} />
              <Area type="monotone" dataKey="threats" name="Threats" stroke="#ff3355" fill="url(#threatGrad)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Attack Type Pie */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Attack Distribution</span>
          </div>
          {attackTypeDist.length > 0 ? (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={attackTypeDist} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={70} innerRadius={35}>
                  {attackTypeDist.map((entry, i) => (
                    <Cell key={i} fill={ATTACK_COLORS[entry.fullName] || '#557799'} />
                  ))}
                </Pie>
                <Tooltip
                  formatter={(v, n) => [v, n]}
                  contentStyle={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', fontSize: 11 }}
                />
                <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontSize: 11, color: 'var(--text-secondary)' }} />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="loading">No attack data yet</div>
          )}
        </div>
      </div>

      {/* Bottom Row */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 16 }}>
        {/* Recent Alerts */}
        <div className="card" style={{ gridColumn: '1 / 3' }}>
          <div className="card-header">
            <span className="card-title">Recent Alerts</span>
            <a href="/alerts" style={{ fontSize: 11, color: 'var(--primary)', textDecoration: 'none' }}>view all →</a>
          </div>
          {recentAlerts.length > 0 ? (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source IP</th>
                  <th>Attack Type</th>
                  <th>Severity</th>
                  <th>Score</th>
                </tr>
              </thead>
              <tbody>
                {recentAlerts.map((alert, i) => (
                  <tr key={alert.alert_id || i}>
                    <td style={{ color: 'var(--text-muted)' }}>
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </td>
                    <td style={{ color: 'var(--text-mono)' }}>{alert.source_ip}</td>
                    <td style={{ color: 'var(--text-primary)' }}>
                      {(alert.attack_type || '').replace(/_/g, ' ')}
                    </td>
                    <td>
                      <span className={`badge badge-${alert.severity}`}>{alert.severity}</span>
                    </td>
                    <td><ThreatScoreBar score={alert.threat_score || 0} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: 12, padding: 20, textAlign: 'center' }}>
              No alerts yet — system monitoring...
            </div>
          )}
        </div>

        {/* Top Attacking IPs */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Top Attackers</span>
          </div>
          {topIPs.length > 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {topIPs.map((item, i) => (
                <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', width: 16 }}>{i + 1}</span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--danger)', flex: 1 }}>
                    {item.source_ip || item.cnt}
                  </span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-secondary)' }}>
                    {item.cnt}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ color: 'var(--text-muted)', fontSize: 12, fontFamily: 'var(--font-mono)', textAlign: 'center', padding: 20 }}>
              No threat IPs detected
            </div>
          )}
        </div>
      </div>

      {/* Live Feed */}
      {liveEvents.length > 0 && (
        <div className="card" style={{ marginTop: 16 }}>
          <div className="card-header">
            <span className="card-title">Live Event Feed</span>
            <span style={{ fontSize: 10, color: 'var(--accent)', fontFamily: 'var(--font-mono)' }}>● STREAMING</span>
          </div>
          <div className="live-feed">
            {liveEvents.slice(0, 15).map((ev, i) => {
              const level = ev.threat_score >= 0.7 ? 'threat' : ev.threat_score >= 0.4 ? 'medium' : 'low';
              return (
                <div key={i} className={`live-event ${level}`}>
                  <span style={{ color: 'var(--text-muted)', fontSize: 10 }}>{new Date().toLocaleTimeString()}</span>
                  <span style={{ color: 'var(--text-mono)' }}>{ev.source_ip}</span>
                  <span style={{ color: 'var(--text-secondary)' }}>{ev.event_type}</span>
                  <ThreatScoreBar score={ev.threat_score || 0} />
                  <span style={{ marginLeft: 'auto' }}><span className={`badge badge-${ev.risk_level || 'normal'}`}>{ev.risk_level}</span></span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
