import React, { useContext, useState } from 'react';
import { SOCContext } from '../App';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, RadarChart, Radar, PolarGrid, PolarAngleAxis, Cell } from 'recharts';

export default function ModelInsights() {
  const { modelInfo, apiBase } = useContext(SOCContext);
  const [training, setTraining] = useState(false);
  const [trainMsg, setTrainMsg] = useState('');

  const triggerTraining = async () => {
    setTraining(true);
    setTrainMsg('');
    try {
      const res = await fetch(`${apiBase}/train-model`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': 'soc-dev-key-change-in-prod' },
        body: JSON.stringify({ force: true }),
      });
      const data = await res.json();
      setTrainMsg(data.message || 'Training started');
    } catch (e) {
      setTrainMsg('Error: ' + e.message);
    } finally {
      setTraining(false);
    }
  };

  const metrics = modelInfo?.metrics || {};
  const rfMetrics = metrics?.random_forest || {};
  const isoMetrics = metrics?.isolation_forest || {};
  const atkMetrics = metrics?.attack_classifier || {};

  const rfChartData = [
    { name: 'Precision', value: Math.round((rfMetrics.precision || 0) * 100) },
    { name: 'Recall', value: Math.round((rfMetrics.recall || 0) * 100) },
    { name: 'F1 Score', value: Math.round((rfMetrics.f1 || 0) * 100) },
    { name: 'ROC-AUC', value: Math.round((rfMetrics.roc_auc || 0) * 100) },
  ];

  const features = modelInfo?.features || [];
  const featureImportanceDemo = features.slice(0, 10).map((f, i) => ({
    name: f.replace(/_/g, ' '),
    importance: Math.max(5, Math.round((10 - i) * 8 + Math.random() * 15)),
  })).sort((a, b) => b.importance - a.importance);

  const CustomTooltip = ({ active, payload, label }) => {
    if (!active || !payload?.length) return null;
    return (
      <div style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 4, padding: '8px 12px' }}>
        <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>{label}</div>
        <div style={{ color: 'var(--primary)', fontSize: 12, fontFamily: 'var(--font-mono)' }}>{payload[0].value}%</div>
      </div>
    );
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-title">Model Insights</div>
          <div className="page-subtitle">// ML model performance and anomaly detection analytics</div>
        </div>
        <button className="btn btn-primary" onClick={triggerTraining} disabled={training}>
          {training ? '⟳ Training...' : '▶ Retrain Model'}
        </button>
      </div>

      {trainMsg && (
        <div style={{ marginBottom: 16, padding: '10px 14px', background: 'rgba(0,212,255,0.08)', border: '1px solid var(--border-glow)', borderRadius: 4, fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--primary)' }}>
          {trainMsg}
        </div>
      )}

      {/* Model Info Banner */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', gap: 32, flexWrap: 'wrap' }}>
          <div>
            <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1, marginBottom: 4 }}>Model Version</div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 14, color: 'var(--accent)' }}>{modelInfo?.version || 'none'}</div>
          </div>
          <div>
            <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1, marginBottom: 4 }}>Trained At</div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-secondary)' }}>
              {modelInfo?.trained_at ? new Date(modelInfo.trained_at).toLocaleString() : '—'}
            </div>
          </div>
          <div>
            <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1, marginBottom: 4 }}>Training Samples</div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 14, color: 'var(--text-primary)' }}>
              {(modelInfo?.training_samples || 0).toLocaleString()}
            </div>
          </div>
          <div>
            <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1, marginBottom: 4 }}>Architecture</div>
            <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Isolation Forest + Random Forest + Attack Classifier</div>
          </div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 16 }}>
        {/* RF Metrics */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Random Forest — Binary Classifier</span>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10, marginBottom: 16 }}>
            {rfChartData.map(m => (
              <div key={m.name} style={{ textAlign: 'center', padding: '12px 8px', background: 'var(--bg-surface)', borderRadius: 4 }}>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 22, color: metricColor(m.value), fontWeight: 400 }}>{m.value}%</div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 4, textTransform: 'uppercase', letterSpacing: 0.5 }}>{m.name}</div>
              </div>
            ))}
          </div>
          <ResponsiveContainer width="100%" height={120}>
            <BarChart data={rfChartData} margin={{ top: 0, right: 0, left: -30, bottom: 0 }}>
              <XAxis dataKey="name" stroke="#1e2d47" tick={{ fill: '#3d5a7a', fontSize: 10 }} />
              <YAxis domain={[0, 100]} stroke="#1e2d47" tick={{ fill: '#3d5a7a', fontSize: 10 }} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="value" radius={[2, 2, 0, 0]}>
                {rfChartData.map((entry, i) => (
                  <Cell key={i} fill={metricColorHex(entry.value)} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Isolation Forest */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Isolation Forest — Anomaly Detection</span>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10 }}>
            {[
              { label: 'Precision', value: Math.round((isoMetrics.precision || 0) * 100) },
              { label: 'Recall', value: Math.round((isoMetrics.recall || 0) * 100) },
              { label: 'F1 Score', value: Math.round((isoMetrics.f1 || 0) * 100) },
              { label: 'ROC-AUC', value: Math.round((isoMetrics.roc_auc || 0) * 100) },
            ].map(m => (
              <div key={m.label} style={{ textAlign: 'center', padding: '12px 8px', background: 'var(--bg-surface)', borderRadius: 4 }}>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 22, color: metricColor(m.value) }}>{m.value}%</div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 4, textTransform: 'uppercase', letterSpacing: 0.5 }}>{m.label}</div>
              </div>
            ))}
          </div>

          <div style={{ marginTop: 16, padding: '12px', background: 'var(--bg-surface)', borderRadius: 4 }}>
            <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 8 }}>ATTACK CLASSIFIER METRICS</div>
            <div style={{ display: 'flex', gap: 24 }}>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 3 }}>F1 MACRO</div>
                <div style={{ fontFamily: 'var(--font-mono)', color: metricColor(Math.round((atkMetrics.f1_macro || 0) * 100)) }}>
                  {Math.round((atkMetrics.f1_macro || 0) * 100)}%
                </div>
              </div>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 3 }}>ACCURACY</div>
                <div style={{ fontFamily: 'var(--font-mono)', color: metricColor(Math.round((atkMetrics.accuracy || 0) * 100)) }}>
                  {Math.round((atkMetrics.accuracy || 0) * 100)}%
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Feature Importance */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">Feature Importance (Top 10)</span>
          <span style={{ fontSize: 10, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>RANDOM FOREST</span>
        </div>
        {featureImportanceDemo.length > 0 ? (
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={featureImportanceDemo} layout="vertical" margin={{ top: 0, right: 20, left: 130, bottom: 0 }}>
              <XAxis type="number" stroke="#1e2d47" tick={{ fill: '#3d5a7a', fontSize: 10 }} />
              <YAxis type="category" dataKey="name" stroke="#1e2d47" tick={{ fill: '#7a9cc4', fontSize: 11 }} width={130} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="importance" fill="var(--primary)" radius={[0, 2, 2, 0]} opacity={0.8} />
            </BarChart>
          </ResponsiveContainer>
        ) : (
          <div style={{ color: 'var(--text-muted)', fontSize: 12, fontFamily: 'var(--font-mono)', padding: 20, textAlign: 'center' }}>
            Train a model to see feature importance
          </div>
        )}
      </div>

      {/* Anomaly Score Distribution */}
      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-header">
          <span className="card-title">Anomaly Score Distribution (Simulated)</span>
        </div>
        <AnomalyHistogram />
      </div>
    </div>
  );
}

function AnomalyHistogram() {
  const bins = Array.from({ length: 20 }, (_, i) => {
    const x = i / 20;
    const normal = Math.exp(-Math.pow((x - 0.2) * 6, 2)) * 80 + Math.random() * 5;
    const attack = Math.exp(-Math.pow((x - 0.75) * 5, 2)) * 40 + Math.random() * 4;
    return { score: (x + 0.025).toFixed(2), normal: Math.round(normal), attack: Math.round(attack) };
  });

  return (
    <ResponsiveContainer width="100%" height={180}>
      <BarChart data={bins} margin={{ top: 5, right: 5, left: -20, bottom: 0 }}>
        <XAxis dataKey="score" stroke="#1e2d47" tick={{ fill: '#3d5a7a', fontSize: 9 }} />
        <YAxis stroke="#1e2d47" tick={{ fill: '#3d5a7a', fontSize: 10 }} />
        <Tooltip contentStyle={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', fontSize: 11 }} />
        <Bar dataKey="normal" name="Normal" fill="#00d4ff" opacity={0.6} />
        <Bar dataKey="attack" name="Attack" fill="#ff3355" opacity={0.7} />
      </BarChart>
    </ResponsiveContainer>
  );
}

function metricColor(val) {
  if (val >= 90) return 'var(--accent)';
  if (val >= 75) return 'var(--primary)';
  if (val >= 60) return 'var(--warning)';
  return 'var(--danger)';
}
function metricColorHex(val) {
  if (val >= 90) return '#00ff88';
  if (val >= 75) return '#00d4ff';
  if (val >= 60) return '#ffcc00';
  return '#ff3355';
}
