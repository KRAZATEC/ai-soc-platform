import React, { useContext, useState, useEffect, useCallback } from 'react';
import { SOCContext } from '../App';

export default function LogExplorer() {
  const { apiBase } = useContext(SOCContext);
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(false);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const PAGE_SIZE = 50;
  const [filters, setFilters] = useState({
    source_ip: '', event_type: '', risk_level: '', since_minutes: ''
  });
  const [applied, setApplied] = useState({});

  const fetchLogs = useCallback(async (f = {}, offset = 0) => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        limit: PAGE_SIZE,
        offset,
        ...Object.fromEntries(Object.entries(f).filter(([, v]) => v !== '')),
      });
      const res = await fetch(`${apiBase}/logs?${params}`);
      if (!res.ok) throw new Error('Fetch failed');
      const data = await res.json();
      setLogs(data.logs || []);
      setTotal(data.total || 0);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, [apiBase]);

  useEffect(() => { fetchLogs(applied, 0); }, [applied, fetchLogs]);

  const applyFilters = () => { setPage(0); setApplied({ ...filters }); };
  const clearFilters = () => { setFilters({ source_ip: '', event_type: '', risk_level: '', since_minutes: '' }); setApplied({}); };

  const goPage = (p) => { setPage(p); fetchLogs(applied, p * PAGE_SIZE); };

  const riskColor = { critical: 'var(--severity-critical)', high: 'var(--severity-high)', medium: 'var(--severity-medium)', low: 'var(--severity-low)', normal: 'var(--text-muted)' };

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-title">Log Explorer</div>
          <div className="page-subtitle">// Search and filter ingested security logs</div>
        </div>
        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-secondary)', alignSelf: 'flex-end' }}>
          {total.toLocaleString()} logs
        </span>
      </div>

      {/* Filter Bar */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <label style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1 }}>Source IP</label>
            <input className="input" placeholder="e.g. 185.220.101.45" value={filters.source_ip}
              onChange={e => setFilters(f => ({ ...f, source_ip: e.target.value }))}
              onKeyDown={e => e.key === 'Enter' && applyFilters()}
              style={{ width: 180 }} />
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <label style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1 }}>Event Type</label>
            <select className="input" value={filters.event_type} onChange={e => setFilters(f => ({ ...f, event_type: e.target.value }))}>
              <option value="">All Types</option>
              <option value="ssh_auth">SSH Auth</option>
              <option value="http_request">HTTP Request</option>
              <option value="firewall">Firewall</option>
              <option value="network_flow">Network Flow</option>
            </select>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <label style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1 }}>Risk Level</label>
            <select className="input" value={filters.risk_level} onChange={e => setFilters(f => ({ ...f, risk_level: e.target.value }))}>
              <option value="">All Risks</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="normal">Normal</option>
            </select>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <label style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1 }}>Time Window</label>
            <select className="input" value={filters.since_minutes} onChange={e => setFilters(f => ({ ...f, since_minutes: e.target.value }))}>
              <option value="">All Time</option>
              <option value="5">Last 5 min</option>
              <option value="15">Last 15 min</option>
              <option value="60">Last 1 hour</option>
              <option value="1440">Last 24 hours</option>
            </select>
          </div>
          <button className="btn btn-primary" onClick={applyFilters}>Search</button>
          <button className="btn" style={{ background: 'none', border: '1px solid var(--border)', color: 'var(--text-secondary)' }} onClick={clearFilters}>Clear</button>
        </div>
      </div>

      {/* Log Table */}
      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        {loading ? (
          <div className="loading">Fetching logs...</div>
        ) : (
          <>
            <div style={{ overflowX: 'auto', overflowY: 'auto', maxHeight: 'calc(100vh - 340px)' }}>
              <table className="data-table" style={{ minWidth: 900 }}>
                <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-card)', zIndex: 1 }}>
                  <tr>
                    <th>Timestamp</th>
                    <th>Source IP</th>
                    <th>Dest IP</th>
                    <th>Event Type</th>
                    <th>Status</th>
                    <th>Risk</th>
                    <th>Score</th>
                    <th>Raw Log</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.length === 0 ? (
                    <tr><td colSpan={8} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 40 }}>
                      No logs found. Ingest logs via the API or run the log generator.
                    </td></tr>
                  ) : logs.map((log, i) => (
                    <tr key={log.log_id || i}>
                      <td style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                      <td style={{ color: log.risk_level !== 'normal' ? 'var(--danger)' : 'var(--text-mono)' }}>
                        {log.source_ip}
                      </td>
                      <td style={{ color: 'var(--text-muted)' }}>{log.destination_ip}</td>
                      <td>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: eventColor(log.event_type) }}>
                          {log.event_type}
                        </span>
                      </td>
                      <td style={{ color: 'var(--text-secondary)' }}>{log.status}</td>
                      <td>
                        <span style={{ color: riskColor[log.risk_level] || 'var(--text-muted)', fontSize: 11, fontFamily: 'var(--font-mono)' }}>
                          {log.risk_level || 'normal'}
                        </span>
                      </td>
                      <td style={{ color: 'var(--text-mono)', fontFamily: 'var(--font-mono)' }}>
                        {((log.threat_score || 0) * 100).toFixed(1)}%
                      </td>
                      <td style={{ maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--text-muted)', fontSize: 11 }} title={log.raw_log}>
                        {log.raw_log}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '10px 16px', borderTop: '1px solid var(--border)' }}>
              <button className="btn" style={{ padding: '4px 10px', fontSize: 11, background: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}
                disabled={page === 0} onClick={() => goPage(page - 1)}>← Prev</button>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>
                Page {page + 1} of {Math.max(1, Math.ceil(total / PAGE_SIZE))} ({total} records)
              </span>
              <button className="btn" style={{ padding: '4px 10px', fontSize: 11, background: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}
                disabled={(page + 1) * PAGE_SIZE >= total} onClick={() => goPage(page + 1)}>Next →</button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function eventColor(type) {
  const m = { ssh_auth: '#8b5cf6', http_request: '#00d4ff', firewall: '#ff8800', network_flow: '#00ff88' };
  return m[type] || 'var(--text-secondary)';
}
