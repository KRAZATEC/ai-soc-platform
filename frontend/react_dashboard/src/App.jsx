import React, { useState, useEffect, useCallback, useRef } from 'react';
import { BrowserRouter as Router, Routes, Route, NavLink } from 'react-router-dom';
import Overview from './pages/Overview';
import Alerts from './pages/Alerts';
import LogExplorer from './pages/LogExplorer';
import ModelInsights from './pages/ModelInsights';
import SystemHealth from './pages/SystemHealth';
import { useWebSocket } from './hooks/useWebSocket';
import './App.css';

export const SOCContext = React.createContext(null);

const API_BASE = process.env.REACT_APP_API_URL || 'http://localhost:8000';
const WS_URL = process.env.REACT_APP_WS_URL || 'ws://localhost:8000/ws';

export default function App() {
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState({ total_logs: 0, total_threats: 0, uptime_seconds: 0 });
  const [recentLogs, setRecentLogs] = useState([]);
  const [liveEvents, setLiveEvents] = useState([]);
  const [systemHealth, setSystemHealth] = useState(null);
  const [modelInfo, setModelInfo] = useState(null);
  const [threatSummary, setThreatSummary] = useState(null);
  const [connectionStatus, setConnectionStatus] = useState('connecting');

  const handleWsOpen = useCallback(() => setConnectionStatus('connected'), []);
  const handleWsClose = useCallback(() => setConnectionStatus('disconnected'), []);
  const handleWsError = useCallback(() => setConnectionStatus('error'), []);

  const { lastMessage, readyState } = useWebSocket(WS_URL, {
    onOpen: handleWsOpen,
    onClose: handleWsClose,
    onError: handleWsError,
  });

  // Handle WS messages
  useEffect(() => {
    if (!lastMessage) return;
    try {
      const msg = JSON.parse(lastMessage);
      if (msg.type === 'new_alert') {
        setAlerts(prev => [msg.data, ...prev].slice(0, 500));
        setStats(prev => ({ ...prev, total_threats: prev.total_threats + 1 }));
      } else if (msg.type === 'log_ingested') {
        setStats(prev => ({ ...prev, total_logs: prev.total_logs + 1 }));
        setLiveEvents(prev => [msg.data, ...prev].slice(0, 50));
      } else if (msg.type === 'model_retrained') {
        fetchModelInfo();
      }
    } catch (e) {}
  }, [lastMessage]);

  const fetchData = useCallback(async () => {
    try {
      const [alertsRes, summaryRes, healthRes, modelRes] = await Promise.allSettled([
        fetch(`${API_BASE}/alerts?limit=100`),
        fetch(`${API_BASE}/threat-summary`),
        fetch(`${API_BASE}/system-health`),
        fetch(`${API_BASE}/model-info`),
      ]);

      if (alertsRes.status === 'fulfilled' && alertsRes.value.ok) {
        const data = await alertsRes.value.json();
        setAlerts(data.alerts || []);
      }
      if (summaryRes.status === 'fulfilled' && summaryRes.value.ok) {
        const data = await summaryRes.value.json();
        setThreatSummary(data);
        setStats({
          total_logs: data.total_logs || 0,
          total_threats: data.total_threats || 0,
          uptime_seconds: data.uptime_seconds || 0,
        });
      }
      if (healthRes.status === 'fulfilled' && healthRes.value.ok) {
        setSystemHealth(await healthRes.value.json());
      }
      if (modelRes.status === 'fulfilled' && modelRes.value.ok) {
        setModelInfo(await modelRes.value.json());
      }
    } catch (e) {
      console.error('Failed to fetch data:', e);
    }
  }, []);

  const fetchModelInfo = async () => {
    try {
      const res = await fetch(`${API_BASE}/model-info`);
      if (res.ok) setModelInfo(await res.json());
    } catch (e) {}
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 15000);
    return () => clearInterval(interval);
  }, [fetchData]);

  const contextValue = {
    alerts, setAlerts,
    stats, setStats,
    recentLogs, setRecentLogs,
    liveEvents,
    systemHealth,
    modelInfo,
    threatSummary,
    connectionStatus,
    apiBase: API_BASE,
  };

  return (
    <SOCContext.Provider value={contextValue}>
      <Router>
        <div className="app">
          <Sidebar connectionStatus={connectionStatus} />
          <main className="main-content">
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/alerts" element={<Alerts />} />
              <Route path="/logs" element={<LogExplorer />} />
              <Route path="/models" element={<ModelInsights />} />
              <Route path="/health" element={<SystemHealth />} />
            </Routes>
          </main>
        </div>
      </Router>
    </SOCContext.Provider>
  );
}

function Sidebar({ connectionStatus }) {
  const statusColors = { connected: '#00ff88', disconnected: '#ff4444', error: '#ff8800', connecting: '#ffcc00' };

  return (
    <nav className="sidebar">
      <div className="sidebar-header">
        <div className="logo">
          <span className="logo-icon">⬡</span>
          <div>
            <div className="logo-title">SOC<span className="logo-accent">AI</span></div>
            <div className="logo-sub">Threat Platform</div>
          </div>
        </div>
        <div className="connection-badge">
          <span className="conn-dot" style={{ background: statusColors[connectionStatus] || '#888' }} />
          <span className="conn-text">{connectionStatus}</span>
        </div>
      </div>

      <div className="nav-section">
        <div className="nav-label">MONITORING</div>
        <NavLink to="/" end className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
          <span className="nav-icon">◈</span> Overview
        </NavLink>
        <NavLink to="/alerts" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
          <span className="nav-icon">⚠</span> Threat Alerts
        </NavLink>
        <NavLink to="/logs" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
          <span className="nav-icon">≡</span> Log Explorer
        </NavLink>
      </div>

      <div className="nav-section">
        <div className="nav-label">INTELLIGENCE</div>
        <NavLink to="/models" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
          <span className="nav-icon">◎</span> Model Insights
        </NavLink>
        <NavLink to="/health" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
          <span className="nav-icon">♦</span> System Health
        </NavLink>
      </div>

      <div className="sidebar-footer">
        <div className="footer-text">AI SOC Platform v1.0</div>
        <div className="footer-sub">© 2025 SecureOps</div>
      </div>
    </nav>
  );
}
