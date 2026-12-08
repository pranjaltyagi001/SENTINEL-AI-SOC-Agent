import React, { Suspense, lazy, useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import axios from 'axios';
import {
  Activity, AlertTriangle, ArrowDown, ArrowUp, Bell, Bot, Check, ChevronDown, ChevronRight,
  CircleHelp, Copy, Crosshair, Database, Download, FileSearch, FileText, Gauge, LockKeyhole,
  LogOut, Menu, MessageSquare, Radio, Search, Settings, Shield, Sparkles, Terminal, Wifi,
  X,
} from 'lucide-react';
import './styles/main.css';

const ActivityChart = lazy(() => import('./charts.jsx').then((module) => ({ default: module.ActivityChart })));
const SeverityChart = lazy(() => import('./charts.jsx').then((module) => ({ default: module.SeverityChart })));

const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || 'http://localhost:8000/api',
});

const pages = [
  ['Command Center', Activity],
  ['Log Analyzer', FileSearch],
  ['Threat Detection', AlertTriangle],
  ['Live Monitoring', Radio],
  ['Threat Intelligence', Crosshair],
  ['SENTINEL Assistant', Bot],
  ['Incident Management', Shield],
  ['Response Center', Terminal],
  ['Reports', FileText],
  ['Notifications', Bell],
  ['Settings', Settings],
];

const recordKinds = ['events', 'alerts', 'incidents', 'uploads', 'notifications', 'actions', 'audit', 'chat'];
const defaults = { theme: 'green', sensitivity: 50, reduced_motion: false, notifications: true, interval: 3 };
const severityColors = { Critical: '#ff5d70', High: '#ffad66', Medium: '#f1d36b', Low: '#52e6a3' };

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
}

function formatCell(key, value) {
  if (value === undefined || value === null || value === '') return '—';
  if (key === 'timestamp' || key.endsWith('_at')) return formatDate(value);
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function Toast({ item, onClose }) {
  if (!item) return null;
  const Icon = item.type === 'success' ? Check : AlertTriangle;
  return (
    <div className={`toast toast-${item.type}`} role={item.type === 'error' ? 'alert' : 'status'}>
      <Icon size={18} aria-hidden="true" />
      <span>{item.message}</span>
      <button className="icon-button" onClick={onClose} aria-label="Dismiss notification"><X size={16} /></button>
    </div>
  );
}

function Skeleton({ rows = 4 }) {
  return (
    <div className="skeleton-stack" aria-label="Loading records" role="status">
      {Array.from({ length: rows }, (_, index) => <div className="skeleton-line" key={index} />)}
    </div>
  );
}

function EmptyState({ title = 'Nothing here yet', text = 'Records will appear here when the system receives data.' }) {
  return (
    <div className="empty-state">
      <Database size={25} aria-hidden="true" />
      <strong>{title}</strong>
      <span>{text}</span>
    </div>
  );
}

function Counter({ value, reducedMotion }) {
  const target = Number(value);
  const [shown, setShown] = useState(reducedMotion || !Number.isFinite(target) ? value : 0);

  useEffect(() => {
    if (!Number.isFinite(target) || reducedMotion) {
      setShown(value);
      return undefined;
    }
    let current = 0;
    const step = Math.max(1, Math.ceil(target / 24));
    const timer = window.setInterval(() => {
      current = Math.min(target, current + step);
      setShown(current);
      if (current >= target) window.clearInterval(timer);
    }, 28);
    return () => window.clearInterval(timer);
  }, [target, reducedMotion, value]);

  return <>{shown}</>;
}

function SeverityBadge({ value }) {
  const severity = String(value || 'Unknown');
  return <span className={`badge severity-${severity.toLowerCase()}`}>{severity}</span>;
}

function ScoreBar({ score }) {
  const value = Math.max(0, Math.min(100, Number(score) || 0));
  const color = value >= 85 ? severityColors.Critical : value >= 60 ? severityColors.High : value >= 35 ? severityColors.Medium : severityColors.Low;
  return (
    <span className="score-cell">
      <span className="score-track"><span className="score-fill" style={{ width: `${value}%`, background: color }} /></span>
      <b>{value}</b>
    </span>
  );
}

function AssistantText({ text }) {
  const parts = String(text || '').split(/(critical(?:\s+alerts?)?|risk\s+\d+\/100)/gi);
  return (
    <p>{parts.map((part, index) => (/^(critical(?:\s+alerts?)?|risk\s+\d+\/100)$/i.test(part)
      ? <strong className="critical-highlight" key={`${part}-${index}`}>{part}</strong>
      : part))}</p>
  );
}

function DataTable({ data = [], keys, filter = '', loading = false, emptyTitle, emptyText, expandable = false, animated = false }) {
  const [sort, setSort] = useState({ key: 'timestamp', direction: 'desc' });
  const [expanded, setExpanded] = useState(null);
  const rows = useMemo(() => {
    const normalized = filter.trim().toLowerCase();
    return [...data]
      .filter((row) => !normalized || JSON.stringify(row).toLowerCase().includes(normalized))
      .sort((a, b) => {
        const left = a[sort.key] ?? '';
        const right = b[sort.key] ?? '';
        const comparison = typeof left === 'number' && typeof right === 'number'
          ? left - right
          : String(left).localeCompare(String(right), undefined, { numeric: true, sensitivity: 'base' });
        return sort.direction === 'asc' ? comparison : -comparison;
      });
  }, [data, filter, sort]);

  if (loading) return <Skeleton />;
  if (!rows.length) return <EmptyState title={emptyTitle} text={emptyText} />;

  const sortBy = (key) => setSort((current) => ({
    key,
    direction: current.key === key && current.direction === 'desc' ? 'asc' : 'desc',
  }));
  const detailFor = (row) => ({
    ...(row.evidence ? { Evidence: row.evidence } : {}),
    ...(row.explanation ? { Explanation: row.explanation } : {}),
    ...(row.recommendation ? { Recommendation: row.recommendation } : {}),
    ...(row.anomaly_score !== undefined ? { 'Model anomaly score': row.anomaly_score } : {}),
  });

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {expandable && <th className="expand-col"><span className="sr-only">Details</span></th>}
            {keys.map((key) => (
              <th key={key}>
                <button className="sort-button" onClick={() => sortBy(key)} aria-label={`Sort by ${key}`}>
                  {key.replaceAll('_', ' ')}
                  {sort.key === key && (sort.direction === 'asc' ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const details = detailFor(row);
            const isExpanded = expanded === row.id;
            return (
              <React.Fragment key={row.id ?? JSON.stringify(row)}>
                <tr className={`data-row ${animated ? 'incoming-row' : ''}`}>
                  {expandable && (
                    <td className="expand-col">
                      {Object.keys(details).length > 0 && (
                        <button className="icon-button" onClick={() => setExpanded(isExpanded ? null : row.id)} aria-label={isExpanded ? 'Hide details' : 'Show evidence and recommendation'}>
                          {isExpanded ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                        </button>
                      )}
                    </td>
                  )}
                  {keys.map((key) => (
                    <td key={key} className={`cell-${key}`}>
                      {key === 'severity' || key === 'priority'
                        ? <SeverityBadge value={row[key]} />
                        : key === 'score'
                          ? <ScoreBar score={row[key]} />
                          : <span className="cell-content">{formatCell(key, row[key])}</span>}
                    </td>
                  ))}
                </tr>
                {isExpanded && (
                  <tr className="detail-row">
                    <td colSpan={keys.length + 1}>
                      {Object.entries(details).map(([label, value]) => (
                        <p key={label}><strong>{label}:</strong> {Array.isArray(value) ? value.join(' · ') : String(value)}</p>
                      ))}
                    </td>
                  </tr>
                )}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function SearchField({ value, onChange, placeholder = 'Search records...' }) {
  return (
    <label className="search-field">
      <Search size={16} aria-hidden="true" />
      <input value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} aria-label={placeholder} />
      {value && <button className="icon-button" onClick={() => onChange('')} aria-label="Clear search"><X size={14} /></button>}
    </label>
  );
}

function SecurityGauge({ value = 0 }) {
  const score = Math.max(0, Math.min(100, Number(value) || 0));
  const circumference = 2 * Math.PI * 48;
  return (
    <div className="gauge-wrap" aria-label={`Security health score ${score} out of 100`}>
      <svg viewBox="0 0 120 120" className="gauge">
        <circle className="gauge-track" cx="60" cy="60" r="48" />
        <circle className="gauge-value" cx="60" cy="60" r="48" strokeDasharray={circumference} strokeDashoffset={circumference * (1 - score / 100)} />
      </svg>
      <div className="gauge-copy"><strong>{score}</strong><span>HEALTH</span></div>
    </div>
  );
}

function App() {
  const [token, setToken] = useState('');
  const [page, setPage] = useState(pages[0][0]);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [register, setRegister] = useState(false);
  const [visible, setVisible] = useState(false);
  const [message, setMessage] = useState('');
  const [toast, setToast] = useState(null);
  const [dashboard, setDashboard] = useState({});
  const [records, setRecords] = useState({});
  const [filter, setFilter] = useState('');
  const [settings, setSettings] = useState(defaults);
  const [live, setLive] = useState([]);
  const [connected, setConnected] = useState(false);
  const [running, setRunning] = useState(false);
  const [paused, setPaused] = useState(false);
  const [question, setQuestion] = useState('');
  const [indicator, setIndicator] = useState('');
  const [intel, setIntel] = useState(null);
  const [action, setAction] = useState('blocklist');
  const [target, setTarget] = useState('');
  const [approved, setApproved] = useState(false);
  const [days, setDays] = useState(7);
  const [evaluation, setEvaluation] = useState(null);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [typing, setTyping] = useState(false);
  const [oldPassword, setOldPassword] = useState('');
  const [nextPassword, setNextPassword] = useState('');
  const [replay, setReplay] = useState(null);
  const [severityFilter, setSeverityFilter] = useState('All');

  const notify = (type, text) => {
    setToast({ type, message: text, id: Date.now() });
    if (type === 'error') setMessage(text);
  };

  useEffect(() => {
    if (!toast) return undefined;
    const timer = window.setTimeout(() => setToast(null), 4200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  async function call(fn) {
    setMessage('');
    setBusy(true);
    try {
      return await fn();
    } catch (error) {
      const detail = error.response?.data?.detail;
      notify('error', typeof detail === 'string' ? detail : error.message || 'Operation failed');
      return undefined;
    } finally {
      setBusy(false);
    }
  }

  async function refresh() {
    const [dashboardResponse, ...responses] = await Promise.all([
      api.get('/dashboard'),
      ...recordKinds.map((kind) => api.get(`/records/${kind}`)),
    ]);
    setDashboard(dashboardResponse.data);
    setRecords(Object.fromEntries(recordKinds.map((kind, index) => [kind, responses[index].data])));
  }

  useEffect(() => {
    if (!token) return undefined;
    api.defaults.headers.common.Authorization = `Bearer ${token}`;
    setLoading(true);
    call(async () => {
      const profile = await api.get('/me');
      setSettings({ ...defaults, ...profile.data.settings });
      await refresh();
    }).finally(() => setLoading(false));
    const interval = window.setInterval(() => {
      refresh().catch((error) => setMessage(error.message || 'Unable to refresh records'));
    }, 5000);
    return () => window.clearInterval(interval);
  }, [token]);

  useEffect(() => {
    if (!token) return undefined;
    const socket = new WebSocket((import.meta.env.VITE_API_URL || 'http://localhost:8000/api')
      .replace(/^http/, 'ws').replace(/\/api\/?$/, '/ws'));
    socket.onopen = () => {
      socket.send(token);
      setConnected(true);
    };
    socket.onmessage = (event) => {
      if (paused) return;
      try {
        setLive(JSON.parse(event.data));
      } catch {
        notify('error', 'Received an unreadable live event snapshot');
      }
    };
    socket.onclose = () => setConnected(false);
    socket.onerror = () => setConnected(false);
    return () => socket.close();
  }, [token, paused]);

  useEffect(() => {
    if (!running || !token) return undefined;
    let pending = false;
    const timer = window.setInterval(async () => {
      if (pending) return;
      pending = true;
      try {
        await api.post('/simulate');
        await refresh();
      } catch (error) {
        notify('error', error.response?.data?.detail || error.message || 'Simulation request failed');
        setRunning(false);
      } finally {
        pending = false;
      }
    }, settings.interval * 1000);
    return () => window.clearInterval(timer);
  }, [running, token, settings.interval]);

  async function submitLogin(event) {
    event.preventDefault();
    const result = await call(async () => {
      const response = await api.post(register ? '/register' : '/login', { email, password });
      setToken(response.data.token);
      setPassword('');
      return response.data;
    });
    if (result) notify('success', register ? 'Analyst account created' : 'Secure session established');
  }

  async function mutate(url, data, method = 'post', success = 'Operation completed') {
    const result = await call(async () => {
      const response = await api[method](url, data);
      await refresh();
      return response.data;
    });
    if (result !== undefined) notify('success', success);
    return result;
  }

  async function downloadReport(format, incidentId) {
    const result = await call(async () => {
      const response = await api.get(`/report/${format}`, {
        params: { days, incident: incidentId },
        responseType: 'blob',
      });
      const url = URL.createObjectURL(response.data);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `sentinel-report.${format}`;
      anchor.click();
      URL.revokeObjectURL(url);
      return true;
    });
    if (result) notify('success', `${format.toUpperCase()} report downloaded`);
  }

  async function submitQuestion(event) {
    event.preventDefault();
    if (!question.trim()) return;
    setTyping(true);
    try {
      const result = await mutate('/chat', { question }, 'post', 'Assistant response received');
      if (result) setQuestion('');
    } finally {
      setTyping(false);
    }
  }

  function disconnect() {
    setRunning(false);
    setToken('');
    setConnected(false);
    delete api.defaults.headers.common.Authorization;
    setRecords({});
    setDashboard({});
    setLive([]);
    setIntel(null);
    setReplay(null);
    notify('success', 'Session disconnected');
  }

  const filteredAlerts = useMemo(() => (records.alerts || []).filter((item) => severityFilter === 'All' || item.severity === severityFilter), [records.alerts, severityFilter]);
  const events = records.events || [];
  const recentEvents = dashboard.recent || [];
  const criticalAlerts = (records.alerts || []).filter((item) => item.severity === 'Critical');

  if (!token) {
    return (
      <div className="auth-screen">
        <div className="auth-grid" />
        <div className="auth-scanline" />
        <div className="boot-intro" aria-hidden="true"><span>BOOT SEQUENCE <b>READY</b></span><i /></div>
        <Toast item={toast} onClose={() => setToast(null)} />
        <main className="auth-layout">
          <section className="auth-story">
            <div className="brand-mark"><Shield size={23} /><span>SENTINEL<span className="brand-accent">_AI</span></span></div>
            <span className="eyebrow"><span className="status-dot" /> DEFENSIVE SECURITY OPERATIONS</span>
            <h1>Clarity in the<br /><em>signal.</em></h1>
            <p>A local-first security operations workspace for investigating events, reviewing suspected threats, and coordinating response.</p>
            <div className="auth-readout"><span>LOCAL ANALYSIS</span><span>·</span><span>ANALYST CONTROLLED</span><span>·</span><span>DEMO ENVIRONMENT</span></div>
          </section>
          <form className="auth-card" onSubmit={submitLogin}>
            <div className="card-kicker"><LockKeyhole size={15} /> AUTHENTICATED ACCESS</div>
            <h2>{register ? 'Create analyst account' : 'Welcome back'}</h2>
            <p className="muted">{register ? 'Create a local analyst identity to continue.' : 'Sign in to your local security workspace.'}</p>
            <label className="form-field">Analyst email
              <input type="email" autoComplete="email" required value={email} onChange={(event) => setEmail(event.target.value)} placeholder="analyst@organization.test" />
            </label>
            <label className="form-field">Password
              <span className="password-wrap">
                <input type={visible ? 'text' : 'password'} autoComplete={register ? 'new-password' : 'current-password'} minLength={8} required value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 8 characters" />
                <button type="button" className="password-toggle" onClick={() => setVisible(!visible)}>{visible ? 'Hide' : 'Show'}</button>
              </span>
            </label>
            <button className="button-primary auth-submit" disabled={busy}>{busy ? 'Establishing session…' : register ? 'Create account' : 'Authenticate'} <ChevronRight size={16} /></button>
            <button className="button-quiet auth-switch" type="button" onClick={() => { setRegister(!register); setMessage(''); }}>
              {register ? 'Return to sign in' : 'Register analyst'}
            </button>
            {message && <p className="auth-error" role="alert">{message}</p>}
            <div className="auth-foot"><span>SESSION TOKEN HELD IN MEMORY</span><span>LOCAL API CONNECTION</span></div>
          </form>
        </main>
        <footer className="auth-footer"><span>SENTINEL AI // SECURITY OPERATIONS CENTER</span><span>ALL INDICATORS ARE UNVERIFIED UNTIL INVESTIGATED</span></footer>
      </div>
    );
  }

  return (
    <div className={`app-shell theme-${settings.theme} ${settings.reduced_motion ? 'reduced-motion' : ''}`}>
      <div className="ambient-grid" aria-hidden="true" />
      <aside className={`sidebar ${sidebarOpen ? '' : 'sidebar-compact'}`}>
        <div className="sidebar-brand">
          <span className="brand-shield"><Shield size={19} /></span>
          {sidebarOpen && <span className="brand-name">SENTINEL<span>_AI</span></span>}
        </div>
        {sidebarOpen && <div className="workspace-label">SOC OPERATIONS <span>LOCAL INSTANCE</span></div>}
        <nav className="main-nav" aria-label="Main navigation">
          {pages.map(([name, Icon], index) => (
            <button
              className={`nav-item ${page === name ? 'active' : ''} ${index === 6 ? 'nav-break' : ''}`}
              key={name}
              onClick={() => { setPage(name); setFilter(''); setMessage(''); }}
              title={sidebarOpen ? undefined : name}
              aria-label={name}
              aria-current={page === name ? 'page' : undefined}
            >
              <Icon size={18} strokeWidth={1.8} /><span className="nav-label">{name}</span>
              {name === 'Threat Detection' && criticalAlerts.length > 0 && <span className="nav-count">{criticalAlerts.length}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          {sidebarOpen && <div className="analyst-chip"><span className="analyst-avatar">{email.slice(0, 1).toUpperCase() || 'A'}</span><span><b>Analyst session</b><small>{email}</small></span></div>}
          <button className="nav-item disconnect-button" onClick={disconnect} title={sidebarOpen ? undefined : 'Disconnect'}><LogOut size={18} /><span className="nav-label">Disconnect</span></button>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <button className="icon-button sidebar-toggle" onClick={() => setSidebarOpen(!sidebarOpen)} aria-label="Toggle sidebar"><Menu size={19} /></button>
          <div className="breadcrumb"><span>SECURE WORKSPACE</span><ChevronRight size={13} /><b>{page.toUpperCase()}</b></div>
          <div className={`connection-pill ${connected ? 'online' : ''}`}><span className="connection-indicator" />{connected ? 'LIVE LINK' : 'LINK OFFLINE'}</div>
          <span className="topbar-divider" />
          <span className="topbar-user">{email}</span>
        </header>

        <div className="page-content">
          <div className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS <span className="eyebrow-slash">/</span> {page.toUpperCase()}</div>
              <h1>{page}</h1>
              <p>{page === 'Command Center' ? 'A live overview of observed events and analyst workload.' : 'Investigate observed data and manage defensive operations.'}</p>
            </div>
            <div className="environment-tag"><span className="status-dot" /> SYNTHETIC DEMO ENVIRONMENT</div>
          </div>

          {message && <div className="inline-alert" role="alert"><AlertTriangle size={16} />{message}<button className="icon-button" onClick={() => setMessage('')} aria-label="Dismiss error"><X size={15} /></button></div>}
          {loading && <div className="loading-banner"><span className="loading-pulse" /> Syncing authenticated workspace…</div>}

          <section key={page} className="page-view">
            {page === 'Command Center' && (
              <>
                <section className="metric-grid" aria-label="Security metrics">
                  {[
                    ['Events observed', dashboard.events, Database, 'metric-cyan'],
                    ['Suspected alerts', dashboard.alerts, AlertTriangle, 'metric-amber'],
                    ['Critical', dashboard.critical, Shield, 'metric-red'],
                    ['Active incidents', dashboard.active, Activity, 'metric-violet'],
                    ['Resolved', dashboard.resolved, Check, 'metric-green'],
                    ['Unique alert sources', dashboard.ips, Crosshair, 'metric-cyan'],
                  ].map(([label, value, Icon, color]) => (
                    <article className={`metric-card ${color}`} key={label}>
                      <div className="metric-top"><span>{label}</span><Icon size={17} /></div>
                      <strong><Counter value={value ?? 0} reducedMotion={settings.reduced_motion} /></strong>
                      <small>OWNER-SCOPED RECORDS</small>
                    </article>
                  ))}
                </section>
                <section className="dashboard-grid">
                  <article className="panel chart-panel">
                    <div className="panel-heading"><div><span className="panel-kicker">TELEMETRY</span><h2>Event activity</h2></div><span className="panel-meta">RECENT 8 HOURS</span></div>
                    <Suspense fallback={<Skeleton rows={3} />}><ActivityChart events={events} /></Suspense>
                  </article>
                  <article className="panel health-panel">
                    <div className="panel-heading"><div><span className="panel-kicker">POSTURE INDICATOR</span><h2>Security health</h2></div><Gauge size={17} /></div>
                    <SecurityGauge value={dashboard.score} />
                    <p className="health-note">Heuristic indicator based on active incident priority. Not a measurement of actual system security.</p>
                  </article>
                  <article className="panel severity-panel">
                    <div className="panel-heading"><div><span className="panel-kicker">CLASSIFICATION</span><h2>Severity distribution</h2></div><span className="panel-meta">{dashboard.alerts || 0} TOTAL</span></div>
                    <Suspense fallback={<Skeleton rows={4} />}><SeverityChart data={dashboard.severity || []} onSelect={(severity) => { setPage('Threat Detection'); setSeverityFilter(severity); }} /></Suspense>
                  </article>
                  <article className="panel radar-panel">
                    <div className="panel-heading"><div><span className="panel-kicker">OBSERVED INDICATORS</span><h2>Signal scope</h2></div><span className="panel-meta">VISUAL SIMULATION</span></div>
                    <div className="radar">
                      <span className="radar-sweep" />
                      {(records.alerts || []).slice(0, 5).map((alert) => (
                        <span className={`radar-contact severity-${String(alert.severity).toLowerCase()}`} key={alert.id} style={{ left: `${18 + ((alert.id * 31) % 66)}%`, top: `${18 + ((alert.id * 47) % 64)}%` }} title={`${alert.severity} suspected alert #${alert.id}`} />
                      ))}
                    </div>
                    <div className="radar-legend"><span><i className="legend-dot green-dot" /> monitored scope</span><span><i className="legend-dot red-dot" /> observed alert</span></div>
                  </article>
                </section>
                <article className="panel">
                  <div className="panel-heading"><div><span className="panel-kicker">LATEST OBSERVATIONS</span><h2>Recent event timeline</h2></div><button className="button-quiet" onClick={() => setPage('Live Monitoring')}>Open live monitor <ChevronRight size={14} /></button></div>
                  <DataTable data={recentEvents} keys={['timestamp', 'ip', 'type', 'failures', 'requests']} loading={loading} emptyTitle="No events observed" emptyText="Upload a log file or start the clearly labelled synthetic stream to begin." />
                  <div className="panel-footnote"><CircleHelp size={13} /> Events and detections are observations; an alert is not proof of malicious activity.</div>
                </article>
                <div className="page-actions"><button className="button-primary" onClick={() => mutate('/simulate', {}, 'post', 'Synthetic demo event generated')}>Generate synthetic demo event <Sparkles size={15} /></button></div>
              </>
            )}

            {page === 'Log Analyzer' && (
              <>
                <article className="panel upload-panel">
                  <div className="upload-icon"><FileSearch size={21} /></div>
                  <div className="upload-copy"><span className="panel-kicker">LOG INGESTION</span><h2>Bring your event data into focus</h2><p>Ingest CSV, JSON, or newline-delimited JSON. Maximum 2 MB / 5,000 records. Supported fields include IP, account, type, bytes, requests, failures, file_count, and URL.</p></div>
                  <label className="button-primary file-button">Select log file<input type="file" accept=".csv,.json,.txt" disabled={busy} onChange={(event) => { const file = event.target.files?.[0]; if (file) { const form = new FormData(); form.append('file', file); mutate('/upload', form, 'post', 'Log file analyzed successfully'); } event.target.value = ''; }} /></label>
                </article>
                <article className="panel">
                  <div className="panel-heading"><div><span className="panel-kicker">EVENT RECORDS</span><h2>Analyzed events</h2></div><button className="button-quiet" onClick={() => downloadReport('csv')}><Download size={14} /> Export alert analysis</button></div>
                  <SearchField value={filter} onChange={setFilter} placeholder="Search events by IP, type, account..." />
                  <DataTable data={events} keys={['timestamp', 'ip', 'account', 'type', 'bytes', 'requests', 'failures', 'file_count']} filter={filter} loading={loading} emptyTitle="No event records" emptyText="Upload a supported log file to populate this view." />
                </article>
                <article className="panel">
                  <div className="panel-heading"><div><span className="panel-kicker">INGEST HISTORY</span><h2>Recent uploads</h2></div></div>
                  <DataTable data={records.uploads || []} keys={['timestamp', 'name', 'count']} loading={loading} emptyTitle="No uploads yet" />
                </article>
              </>
            )}

            {page === 'Threat Detection' && (
              <>
                <div className="context-banner"><AlertTriangle size={16} /><span><b>Suspected activity only.</b> Review evidence and validate alerts against your environment before taking action.</span></div>
                <article className="panel">
                  <div className="panel-heading"><div><span className="panel-kicker">DETECTION QUEUE</span><h2>Suspected alerts</h2></div><span className="result-count">{filteredAlerts.length} RECORDS</span></div>
                  <div className="table-tools">
                    <SearchField value={filter} onChange={setFilter} placeholder="Search source, evidence, recommendation..." />
                    <label className="select-field">Severity
                      <select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}>
                        {['All', 'Critical', 'High', 'Medium', 'Low'].map((severity) => <option key={severity}>{severity}</option>)}
                      </select>
                    </label>
                  </div>
                  <DataTable data={filteredAlerts} keys={['timestamp', 'source', 'category', 'severity', 'score', 'status']} filter={filter} loading={loading} expandable emptyTitle="No suspected alerts" emptyText="The alert queue will show detections as logs are analyzed." />
                </article>
                <article className="panel evaluation-panel">
                  <div className="panel-heading"><div><span className="panel-kicker">MODEL VALIDATION</span><h2>Synthetic evaluation</h2></div><span className="badge badge-neutral">NOT REAL-WORLD PERFORMANCE</span></div>
                  <p>Run the backend's synthetic test-set evaluation. Results are limited to the generated test data and should not be interpreted as expected accuracy on real logs.</p>
                  <button className="button-secondary" disabled={busy} onClick={async () => { const result = await call(async () => (await api.get('/evaluation')).data); if (result) { setEvaluation(result); notify('success', 'Synthetic ML evaluation completed'); } }}>Run evaluation <Activity size={15} /></button>
                  {evaluation && <pre className="json-panel">{JSON.stringify(evaluation, null, 2)}</pre>}
                </article>
              </>
            )}

            {page === 'Live Monitoring' && (
              <>
                <article className="panel live-control-panel">
                  <div className="live-status"><span className={`live-orb ${connected ? 'is-live' : ''}`} /><div><strong>{connected ? 'WebSocket connected' : 'Waiting for WebSocket'}</strong><small>{connected ? 'Authenticated event snapshots are arriving from the API.' : 'Connection state is shown here; existing records remain available.'}</small></div></div>
                  <div className="live-controls">
                    <button className={running ? 'button-danger' : 'button-primary'} onClick={() => setRunning(!running)}>{running ? 'Stop simulation' : 'Start synthetic stream'} <Radio size={15} /></button>
                    <button className="button-secondary" onClick={() => setPaused(!paused)}>{paused ? 'Resume display' : 'Pause display'} <Activity size={15} /></button>
                  </div>
                  <p className="simulation-note">Simulation generates labelled synthetic events in the local database. No packets are sent and no external action is executed.</p>
                </article>
                <div className="dashboard-grid live-grid">
                  <article className="panel chart-panel"><div className="panel-heading"><div><span className="panel-kicker">EVENT VOLUME</span><h2>Recent event activity</h2></div><span className="panel-meta">FROM STORED EVENTS</span></div><Suspense fallback={<Skeleton rows={3} />}><ActivityChart events={events} /></Suspense></article>
                  <article className="panel live-count-panel"><span className="panel-kicker">STREAM SNAPSHOT</span><strong>{live.length}</strong><span>events in latest authenticated snapshot</span><div className="live-separator" /><span className="muted">{paused ? 'Display paused' : connected ? 'Receiving snapshots' : 'Not connected'}</span></article>
                </div>
                <article className="panel">
                  <div className="panel-heading"><div><span className="panel-kicker">REAL-TIME SNAPSHOT</span><h2>Incoming event stream</h2></div><span className={`connection-pill ${connected ? 'online' : ''}`}><span className="connection-indicator" />{connected ? 'LIVE' : 'OFFLINE'}</span></div>
                  <SearchField value={filter} onChange={setFilter} placeholder="Filter incoming event stream..." />
                  <DataTable data={live} keys={['timestamp', 'ip', 'type', 'requests', 'failures']} filter={filter} loading={false} emptyTitle="No live snapshot yet" emptyText="The authenticated WebSocket sends recent stored events when connected." animated />
                </article>
                <article className="panel"><div className="panel-heading"><div><span className="panel-kicker">ALERT ACTIVITY</span><h2>Recent alert notifications</h2></div></div><DataTable data={(records.alerts || []).slice(0, 10)} keys={['timestamp', 'severity', 'category', 'source', 'score']} expandable emptyTitle="No recent alerts" animated /></article>
              </>
            )}

            {page === 'Threat Intelligence' && (
              <>
                <div className="context-banner"><Crosshair size={16} /><span>Indicator lookup uses embedded synthetic local samples only; no external reputation service is queried.</span></div>
                <article className="panel intel-panel">
                  <div className="panel-heading"><div><span className="panel-kicker">LOCAL INDICATOR LOOKUP</span><h2>Inspect an indicator</h2></div><span className="badge badge-neutral">OFFLINE DATA</span></div>
                  <form className="intel-form" onSubmit={async (event) => { event.preventDefault(); const result = await call(async () => (await api.post('/intel', { question: indicator })).data); if (result) { setIntel(result); notify('success', 'Local indicator analysis complete'); } }}>
                    <label className="form-field">IP address, domain, or SHA-256
                      <input value={indicator} onChange={(event) => setIndicator(event.target.value)} placeholder="Enter an indicator to inspect" required />
                    </label>
                    <button className="button-primary" disabled={busy}>Analyze locally <Crosshair size={15} /></button>
                  </form>
                  <p className="field-note">Known synthetic examples: <code>192.0.2.66</code> and <code>malicious.example.invalid</code>. These are reserved documentation indicators.</p>
                  {intel && <div className="intel-result"><div className="intel-result-heading"><span className="status-dot" /> LOOKUP COMPLETE</div><dl>{Object.entries(intel).map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{String(value)}</dd></div>)}</dl></div>}
                </article>
              </>
            )}

            {page === 'SENTINEL Assistant' && (
              <article className="panel assistant-panel">
                <div className="assistant-intro"><span className="assistant-avatar"><Bot size={21} /></span><div><span className="panel-kicker">LOCAL DETERMINISTIC ASSISTANT</span><h2>Ask about your records</h2><p>Answers are based on stored local data and predefined logic, not a generative AI model.</p></div></div>
                <div className="chat-thread">
                  {!(records.chat || []).length && <EmptyState title="Start a security conversation" text="Choose a prompt or ask a question about your stored alerts and incidents." />}
                  {[...(records.chat || [])].reverse().map((item) => (
                    <div className="chat-exchange" key={item.id}>
                      <div className="chat-bubble user-bubble"><span className="bubble-label">YOU <time>{formatDate(item.timestamp)}</time></span><p>{item.question}</p></div>
                      <div className="chat-bubble assistant-bubble"><span className="bubble-label"><Bot size={14} /> SENTINEL <button className="copy-button" onClick={async () => { try { await navigator.clipboard.writeText(item.answer); notify('success', 'Assistant response copied'); } catch { notify('error', 'Clipboard access is unavailable in this browser context'); } }} aria-label="Copy response"><Copy size={13} /></button></span><AssistantText text={item.answer} /></div>
                    </div>
                  ))}
                  {typing && <div className="chat-bubble assistant-bubble typing-bubble" role="status"><span className="bubble-label"><Bot size={14} /> SENTINEL</span><span className="typing-indicator"><i /><i /><i /></span></div>}
                </div>
                <div className="suggested-prompts"><span>TRY ASKING</span>{['What threats were detected today?', 'Summarize critical alerts', 'Which incident should I investigate first?', 'How can I secure my system?'].map((prompt) => <button className="prompt-chip" key={prompt} onClick={() => setQuestion(prompt)}>{prompt}</button>)}</div>
                <form className="chat-composer" onSubmit={submitQuestion}>
                  <MessageSquare size={17} />
                  <input value={question} onChange={(event) => setQuestion(event.target.value)} placeholder="Ask SENTINEL about your logs..." required />
                  <button className="button-primary" disabled={busy}>Send <ChevronRight size={15} /></button>
                </form>
                <p className="field-note">Validate assistant summaries against the underlying evidence before taking action.</p>
              </article>
            )}

            {page === 'Incident Management' && (
              <>
                <article className="panel incident-summary">
                  <div><span className="panel-kicker">INVESTIGATION QUEUE</span><h2>Manage suspected incidents</h2><p>Incident records are created from higher-scoring alerts. Review supporting evidence before changing status.</p></div>
                  <div className="incident-total"><strong>{(records.incidents || []).length}</strong><span>TRACKED</span></div>
                </article>
                <SearchField value={filter} onChange={setFilter} placeholder="Search incident title, status, assignee..." />
                <div className="incident-list">
                  {(records.incidents || []).filter((incident) => !filter || JSON.stringify(incident).toLowerCase().includes(filter.toLowerCase())).map((incident) => (
                    <article className="panel incident-card" key={incident.id}>
                      <div className="incident-card-top">
                        <div className="incident-title"><span className="incident-id">INC-{String(incident.id).padStart(4, '0')}</span><h2>{incident.title}</h2><SeverityBadge value={incident.priority} /></div>
                        <span className={`status-tag status-${String(incident.status).toLowerCase().replaceAll(' ', '-')}`}>{incident.status}</span>
                      </div>
                      <div className="incident-meta"><span><Activity size={14} /> Opened {formatDate(incident.timestamp)}</span><span><Shield size={14} /> Alert #{incident.alert_id ?? '—'}</span><span><span className="analyst-avatar small">{incident.assignee ? incident.assignee.slice(0, 1).toUpperCase() : '—'}</span> {incident.assignee || 'Unassigned'}</span></div>
                      <details className="incident-details">
                        <summary>Investigation details <ChevronDown size={15} /></summary>
                        <div className="incident-tools">
                          <label className="select-field">Status<select value={incident.status} onChange={(event) => mutate(`/incidents/${incident.id}`, { status: event.target.value }, 'patch', 'Incident status updated')}>{['New', 'Investigating', 'Contained', 'Resolved', 'False Positive'].map((status) => <option key={status}>{status}</option>)}</select></label>
                          <label className="select-field">Priority<select value={incident.priority} onChange={(event) => mutate(`/incidents/${incident.id}`, { priority: event.target.value }, 'patch', 'Incident priority updated')}>{['Low', 'Medium', 'High', 'Critical'].map((priority) => <option key={priority}>{priority}</option>)}</select></label>
                          <form onSubmit={(event) => { event.preventDefault(); const assignee = new FormData(event.currentTarget).get('assignee'); mutate(`/incidents/${incident.id}`, { assignee }, 'patch', 'Analyst assignment updated'); }} className="inline-form">
                            <label className="select-field">Analyst assignment<input name="assignee" defaultValue={incident.assignee} placeholder="Analyst name" maxLength={100} /></label><button className="button-secondary">Assign</button>
                          </form>
                          <form onSubmit={(event) => { event.preventDefault(); const form = event.currentTarget; const note = new FormData(form).get('note'); mutate(`/incidents/${incident.id}`, { note }, 'patch', 'Investigation note added'); form.reset(); }} className="inline-form note-form">
                            <label className="select-field">Investigation note<input name="note" required maxLength={2000} placeholder="Add a concise analyst note..." /></label><button className="button-secondary">Add note</button>
                          </form>
                          <div className="investigation-timeline"><span className="timeline-line" /><div className="timeline-entry"><i /><div><b>Incident recorded</b><time>{formatDate(incident.timestamp)}</time><p>Created from suspected alert #{incident.alert_id ?? '—'}.</p></div></div>
                            {(incident.notes || []).map((note, index) => <div className="timeline-entry" key={`${note.timestamp}-${index}`}><i /><div><b>{note.author || 'Analyst note'}</b><time>{formatDate(note.timestamp)}</time><p>{note.text}</p></div></div>)}
                          </div>
                          <div className="incident-actions"><button className="button-quiet" onClick={() => downloadReport('pdf', incident.id)}><Download size={14} /> Incident PDF</button><button className="button-quiet" onClick={() => { setReplay(events.find((item) => item.id === incident.event_id)); }}>{replay?.id === incident.event_id ? 'Source loaded' : 'View source event'} <ChevronRight size={14} /></button></div>
                        </div>
                      </details>
                    </article>
                  ))}
                  {!loading && !(records.incidents || []).filter((incident) => !filter || JSON.stringify(incident).toLowerCase().includes(filter.toLowerCase())).length && <EmptyState title="No incidents to investigate" text="Incidents created from higher-scoring detections will appear here." />}
                  {loading && <Skeleton rows={3} />}
                </div>
                {replay && <article className="panel"><div className="panel-heading"><div><span className="panel-kicker">SOURCE EVENT</span><h2>Incident evidence</h2></div><button className="icon-button" onClick={() => setReplay(null)} aria-label="Close source event"><X size={16} /></button></div><pre className="json-panel">{JSON.stringify(replay, null, 2)}</pre></article>}
              </>
            )}

            {page === 'Response Center' && (
              <>
                <div className="context-banner"><Shield size={16} /><span><b>Simulation only.</b> These actions are recorded for demonstration; they do not modify a firewall, endpoint, or external system.</span></div>
                <article className="panel response-panel">
                  <div className="panel-heading"><div><span className="panel-kicker">ANALYST-CONTROLLED WORKFLOW</span><h2>Prepare a simulated response</h2></div><span className="badge badge-neutral">EXPLICIT APPROVAL REQUIRED</span></div>
                  <div className="response-form">
                    <label className="select-field">Action type<select value={action} onChange={(event) => setAction(event.target.value)}>{['blocklist', 'flag', 'task', 'notify'].map((value) => <option key={value}>{value}</option>)}</select></label>
                    <label className="select-field">Target or task details<input value={target} onChange={(event) => setTarget(event.target.value)} maxLength={250} placeholder="Describe the indicator or analyst task" /></label>
                    <label className="approval-check"><input type="checkbox" checked={approved} onChange={(event) => setApproved(event.target.checked)} /><span>I approve recording this simulated action</span></label>
                    <button className="button-primary" disabled={!approved || !target || busy} onClick={async () => { const result = await mutate('/actions', { type: action, target, approved }, 'post', 'Simulated response recorded'); if (result) { setApproved(false); setTarget(''); } }}>Record simulation <Terminal size={15} /></button>
                  </div>
                </article>
                <article className="panel"><div className="panel-heading"><div><span className="panel-kicker">RESPONSE RECORDS</span><h2>Recorded actions</h2></div></div><DataTable data={records.actions || []} keys={['timestamp', 'type', 'target', 'status']} loading={loading} emptyTitle="No response actions recorded" /></article>
                <article className="panel"><div className="panel-heading"><div><span className="panel-kicker">AUDIT LOG</span><h2>Analyst activity</h2></div></div><DataTable data={records.audit || []} keys={['timestamp', 'message']} loading={loading} expandable emptyTitle="No audit entries" /></article>
              </>
            )}

            {page === 'Reports' && (
              <>
                <article className="panel report-summary">
                  <div className="report-icon"><FileText size={23} /></div>
                  <div><span className="panel-kicker">SECURITY BRIEFING</span><h2>Evidence-led reporting</h2><p>{dashboard.alerts || 0} suspected alerts recorded, {dashboard.critical || 0} critical, and {dashboard.resolved || 0} incidents resolved. Treat detections as investigative leads, not confirmed attacks.</p></div>
                </article>
                <article className="panel report-controls">
                  <div><span className="panel-kicker">EXPORT SCOPE</span><h2>Build a local report</h2><p>Reports include stored alert records from the selected period, or a single selected incident.</p></div>
                  <label className="select-field">Time window<select value={days} onChange={(event) => setDays(Number(event.target.value))}><option value={1}>Past 24 hours</option><option value={7}>Past 7 days</option><option value={30}>Past 30 days</option><option value={90}>Past 90 days</option></select></label>
                  <div className="report-buttons"><button className="button-primary" onClick={() => downloadReport('pdf')}>Download PDF <Download size={15} /></button><button className="button-secondary" onClick={() => downloadReport('csv')}>Download CSV <Download size={15} /></button></div>
                </article>
                <article className="panel"><div className="panel-heading"><div><span className="panel-kicker">ALERT DATA</span><h2>Report preview</h2></div><span className="result-count">{(records.alerts || []).length} STORED</span></div><DataTable data={records.alerts || []} keys={['timestamp', 'severity', 'category', 'source', 'score', 'status']} expandable loading={loading} emptyTitle="No alert data available" /></article>
              </>
            )}

            {page === 'Notifications' && (
              <article className="panel">
                <div className="panel-heading"><div><span className="panel-kicker">OWNER-SCOPED ALERTS</span><h2>Notifications</h2></div><span className="result-count">{(records.notifications || []).length} TOTAL</span></div>
                <DataTable data={records.notifications || []} keys={['timestamp', 'message', 'alert_id']} loading={loading} emptyTitle="You're all caught up" emptyText="Notifications are generated by locally recorded detections and simulated responses." />
              </article>
            )}

            {page === 'Settings' && (
              <>
                <article className="panel settings-profile">
                  <span className="profile-avatar"><Shield size={21} /></span>
                  <div><span className="panel-kicker">ACTIVE ANALYST</span><h2>{email}</h2><p>Role: analyst · Session credentials remain in browser memory.</p></div>
                  <span className="badge badge-neutral">LOCAL ACCOUNT</span>
                </article>
                <article className="panel settings-panel">
                  <div className="panel-heading"><div><span className="panel-kicker">WORKSPACE PREFERENCES</span><h2>Interface and detection</h2></div></div>
                  <label className="setting-row"><span><b>Color theme</b><small>Choose the accent palette for your workspace.</small></span><select value={settings.theme} onChange={(event) => setSettings({ ...settings, theme: event.target.value })}><option value="green">Emerald CRT</option><option value="amber">Amber terminal</option></select></label>
                  <label className="setting-row"><span><b>Detection sensitivity</b><small>Adjust the configured detection threshold.</small></span><span className="range-wrap"><input type="range" min="0" max="100" value={settings.sensitivity} onChange={(event) => setSettings({ ...settings, sensitivity: Number(event.target.value) })} /><output>{settings.sensitivity}</output></span></label>
                  <label className="setting-row"><span><b>Synthetic stream interval</b><small>Interval in seconds when the demo stream runs.</small></span><input type="number" min="1" max="60" value={settings.interval} onChange={(event) => setSettings({ ...settings, interval: Math.max(1, Math.min(60, Number(event.target.value))) })} /></label>
                  <label className="setting-row"><span><b>Reduced motion</b><small>Disable non-essential interface animation.</small></span><input type="checkbox" checked={settings.reduced_motion} onChange={(event) => setSettings({ ...settings, reduced_motion: event.target.checked })} /></label>
                  <label className="setting-row"><span><b>Notifications enabled</b><small>Preference is stored with your analyst settings.</small></span><input type="checkbox" checked={settings.notifications} onChange={(event) => setSettings({ ...settings, notifications: event.target.checked })} /></label>
                  <button className="button-primary" onClick={() => call(async () => { await api.put('/settings', settings); notify('success', 'Workspace settings saved'); })}>Save preferences <Check size={15} /></button>
                </article>
                <article className="panel settings-panel">
                  <div className="panel-heading"><div><span className="panel-kicker">ACCOUNT SECURITY</span><h2>Change password</h2></div></div>
                  <div className="password-form">
                    <label className="select-field">Current password<input type="password" autoComplete="current-password" value={oldPassword} onChange={(event) => setOldPassword(event.target.value)} /></label>
                    <label className="select-field">New password<input type="password" autoComplete="new-password" minLength={8} value={nextPassword} onChange={(event) => setNextPassword(event.target.value)} /></label>
                    <button className="button-secondary" disabled={busy || !oldPassword || nextPassword.length < 8} onClick={async () => { const result = await mutate('/password', { email: oldPassword, password: nextPassword }, 'post', 'Password changed successfully'); if (result) { setOldPassword(''); setNextPassword(''); } }}>Update password <LockKeyhole size={15} /></button>
                  </div>
                </article>
                <article className="panel danger-zone">
                  <div><span className="panel-kicker">DESTRUCTIVE ACTION</span><h2>Reset local records</h2><p>Deletes records associated with this analyst account. This cannot be undone.</p></div>
                  <button className="button-danger" onClick={() => { if (window.prompt('Type RESET to erase your records') === 'RESET') call(async () => { await api.delete('/reset?confirm=RESET'); await refresh(); notify('success', 'Your local records were reset'); }); }}>Reset my data</button>
                </article>
              </>
            )}
          </section>

          <footer className="workspace-footer"><span>SENTINEL AI <i>·</i> DEFENSIVE OPERATIONS WORKSPACE</span><span><Wifi size={13} /> {connected ? 'API STREAM CONNECTED' : 'API STREAM DISCONNECTED'} <i>·</i> VERIFY ALERTS BEFORE RESPONSE</span></footer>
        </div>
      </main>
      <Toast item={toast} onClose={() => setToast(null)} />
    </div>
  );
}

createRoot(document.getElementById('root')).render(<App />);
