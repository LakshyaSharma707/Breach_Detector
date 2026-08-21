import { useEffect, useMemo, useState } from "react";
import { useThreatFeed } from "./hooks/useThreatFeed";
import SweepDial from "./components/SweepDial.jsx";
import StatsBar from "./components/StatsBar.jsx";
import EventFeed from "./components/EventFeed.jsx";
import ThreatPanel from "./components/ThreatPanel.jsx";
import AttackInjector from "./components/AttackInjector.jsx";

function pad(v) { return String(v).padStart(2, "0"); }
function clockOf(date) { return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`; }

const NAV = [
  ["◈", "Dashboard"],
  ["⌁", "Analytics"],
  ["◉", "Systems"],
  ["⌁", "Network"],
  ["⚙", "Config"],
];

function StatusPill({ label, value, tone = "good" }) {
  return <div className="status-pill"><span className={`status-dot ${tone}`} /><div><b>{label}</b><small>{value}</small></div></div>;
}

function Sparkline({ values, tone = "purple" }) {
  const max = Math.max(...values, 1);
  const points = values.map((v, i) => `${(i / (values.length - 1)) * 100},${100 - (v / max) * 82 - 8}`).join(" ");
  return <svg className={`sparkline ${tone}`} viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
    <polyline points={points} fill="none" vectorEffect="non-scaling-stroke" />
  </svg>;
}

function NetworkCanvas({ threats, events }) {
  const nodes = [
    [16, 32, "us", "medium"], [31, 20, "eu", "low"], [46, 34, "core", "high"],
    [61, 19, "edge", "medium"], [78, 31, "ap", "high"], [86, 52, "db", "critical"],
    [67, 65, "auth", "low"], [49, 76, "ops", "medium"], [28, 64, "vpn", "high"], [12, 54, "gw", "low"],
  ];
  const links = [[0,1],[1,2],[2,3],[3,4],[4,5],[5,6],[6,7],[7,8],[8,9],[9,0],[2,7],[3,6],[1,8],[4,6]];
  const signal = Math.min(100, 18 + threats.length * 4 + events.length);
  return <div className="network-visual">
    <div className="network-glow" />
    <div className="network-grid" />
    <div className="network-label label-a">GLOBAL NETWORK / LIVE</div>
    <div className="network-label label-b">NODES 10,984 · LATENCY 14ms</div>
    <svg viewBox="0 0 100 100" className="network-svg" aria-label="Animated network threat map">
      <defs>
        <linearGradient id="linkGrad" x1="0" x2="1"><stop offset="0" stopColor="#8b5cf6" stopOpacity=".15"/><stop offset=".5" stopColor="#22d3ee" stopOpacity=".8"/><stop offset="1" stopColor="#d946ef" stopOpacity=".2"/></linearGradient>
        <filter id="nodeGlow"><feGaussianBlur stdDeviation="1.2" result="blur"/><feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
      </defs>
      {links.map(([a,b], i) => {
        const [x1,y1] = nodes[a]; const [x2,y2] = nodes[b];
        return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} className="network-link" style={{ animationDelay: `${i * .17}s` }} />;
      })}
      {nodes.map(([x,y,id,severity], i) => <g key={id} className={`network-node ${severity}`} style={{ animationDelay: `${i * .12}s` }}>
        <circle cx={x} cy={y} r={2.2} className="node-core" filter="url(#nodeGlow)" />
        <circle cx={x} cy={y} r={4.5} className="node-ring" />
        <text x={x + 3.5} y={y - 3} className="node-text">{id.toUpperCase()}</text>
      </g>)}
      <path d="M16 32 C 32 5, 54 58, 86 52" className="attack-route" />
      <path d="M12 54 C 31 75, 62 20, 78 31" className="attack-route secondary" />
    </svg>
    <div className="network-core">
      <div className="core-ring ring-one" /><div className="core-ring ring-two" /><div className="core-ring ring-three" />
      <span className="core-value">{signal}%</span><span className="core-caption">THREAT LOAD</span>
      <span className="core-live"><i /> REAL-TIME</span>
    </div>
    <div className="network-footer">
      <div><span>CONNECTIONS</span><b>98,642</b><em>+8.3%</em></div>
      <div><span>DATA TRANSFER</span><b>2.47 TB/s</b><em>+15.7%</em></div>
      <div><span>THREATS BLOCKED</span><b>{Math.max(1247, threats.length * 42)}</b><em>+23.1%</em></div>
    </div>
  </div>;
}

function SecurityGauge({ value }) {
  const circumference = 2 * Math.PI * 68;
  const offset = circumference - (Math.min(100, value) / 100) * circumference;
  return <div className="security-gauge">
    <svg viewBox="0 0 160 160"><circle cx="80" cy="80" r="68" className="gauge-track"/><circle cx="80" cy="80" r="68" className="gauge-value" style={{ strokeDasharray: circumference, strokeDashoffset: offset }} /></svg>
    <div className="gauge-center"><span>SECURITY LEVEL</span><b>MAXIMUM</b><small>SYSTEM FULLY PROTECTED</small></div>
  </div>;
}

export default function App() {
  const { connected, events, threats, injectAttack, remediateThreat } = useThreatFeed();
  const [clock, setClock] = useState(new Date());
  const [uptime, setUptime] = useState(0);
  useEffect(() => { const id = setInterval(() => { setClock(new Date()); setUptime(v => v + 1); }, 1000); return () => clearInterval(id); }, []);

  const stats = useMemo(() => {
    const counts = { critical:0, high:0, medium:0, low:0 };
    threats.forEach(t => { if (counts[t.severity] !== undefined) counts[t.severity]++; });
    const threatRate = events.length ? Math.round(threats.length / events.length * 100) : 0;
    const immediate = threats.filter(t => t.requires_immediate_attention && !t.remediated).length;
    return { totalEvents: events.length, totalThreats: threats.length, threatRate, immediate, ...counts };
  }, [events, threats]);

  const posture = stats.critical || stats.immediate ? "CRITICAL" : stats.high > 2 ? "ELEVATED" : "GUARDED";
  const postureClass = posture.toLowerCase();
  const health = Math.max(84, 100 - stats.critical * 8 - stats.high * 2);
  const spark = useMemo(() => [26,34,28,46,39,58,51,72,61,77,70,88].map((v,i) => Math.min(100, v + ((events.length + i * 5) % 11) - 5)), [events.length]);
  const activeThreats = [...threats].sort((a,b) => new Date(b.timestamp) - new Date(a.timestamp)).slice(0, 5);
  const windowRemaining = 60 - (uptime % 60 || 0);

  return <div className="app-shell">
    <div className="ambient ambient-one" /><div className="ambient ambient-two" /><div className="ambient ambient-three" />
    <div className="noise" />

    <aside className="side-rail">
      <div className="rail-brand"><div className="brand-glyph"><span /><span /><span /></div><b>BREACH<span>//</span>60</b></div>
      <div className="rail-nav">{NAV.map(([icon,label],i) => <button key={label} className={i === 0 ? "active" : ""} title={label}><span>{icon}</span><small>{label}</small></button>)}</div>
      <div className="rail-bottom"><button title="Settings">⚙</button><div className="avatar">LS</div></div>
    </aside>

    <div className="workspace">
      <header className="topbar">
        <div className="top-context"><span className="live-pulse" /> LIVE SIMULATION <i>/</i> ROLLING WINDOW <b>60s</b> <i>/</i> UPTIME <b>{Math.floor(uptime/60)}:{pad(uptime%60)}</b></div>
        <div className="top-actions"><button>⌕</button><button>♧</button><span className="top-clock">{clockOf(clock)}</span><span className={`ws-state ${connected ? "online" : "offline"}`}><i /> {connected ? "WS CONNECTED" : "RECONNECTING"}</span></div>
      </header>

      <main className="app">
        <section className="hero">
          <div><div className="eyebrow"><span /> AUTONOMOUS THREAT RESPONSE GRID</div><h1>Command your <strong>60-second</strong> breach window.</h1><p>Observe the network. Understand the signal. Remediate the threat before the clock closes.</p><div className="hero-meta"><span className="window-chip"><i /> WINDOW <b>00:{pad(windowRemaining)}</b></span><span>ZERO-TRUST TELEMETRY</span><span>BEHAVIORAL BASELINE</span><span>LIVE REMEDIATION</span></div></div>
          <div className={`posture-orb ${postureClass}`}><div className="posture-orb-ring" /><span>THREAT POSTURE</span><b>{posture}</b><small>{stats.immediate ? `${stats.immediate} immediate incidents` : "No immediate incidents"}</small></div>
        </section>

        <section className="quick-strip">
          <div className="quick-command"><span>COMMAND</span><b>01</b></div>
          <StatusPill label="API GATEWAY" value="OPERATIONAL" />
          <StatusPill label="WEBSOCKET" value={connected ? "LIVE STREAM" : "RECONNECTING"} tone={connected ? "good" : "warn"} />
          <StatusPill label="DETECTION ENGINE" value="SCORING" />
          <StatusPill label="SIMULATOR" value="GENERATING" />
          <div className="quick-number"><small>DETECTION RATE</small><b>{stats.threatRate}%</b></div>
        </section>

        <section className="dashboard-grid">
          <section className="glass-card overview-card">
            <div className="card-head"><div><span className="section-kicker">01 / SYSTEM OVERVIEW</span><h2>Real-time diagnostics</h2></div><button className="ghost-button">•••</button></div>
            <div className="health-orbit"><div className="health-ring ring-a" /><div className="health-ring ring-b" /><div className="health-ring ring-c" /><div className="health-value"><span>SYSTEM HEALTH</span><b>{health}%</b><em>OPTIMAL</em></div></div>
            <div className="resource-grid"><div><span>CPU</span><b>23%</b><i style={{width:"23%"}} /></div><div><span>MEMORY</span><b>45%</b><i style={{width:"45%"}} /></div><div><span>GPU</span><b>67%</b><i style={{width:"67%"}} /></div><div><span>NET</span><b>32%</b><i style={{width:"32%"}} /></div></div>
            <div className="process-list"><div className="subhead"><span>ACTIVE PROCESSES</span><a>VIEW ALL</a></div>{["Core System","Neural Network","Detection Engine","Security Protocol","Data Synapse"].map((name,i)=><div className="process" key={name}><span className="process-icon">{i === 0 ? "◈" : i === 1 ? "⌁" : i === 2 ? "◉" : "◇"}</span><div><b>{name}</b><small>ID: {['CS-7821','NN-5093','DE-1147','SP-3008','DS-8812'][i]}</small></div><div className="process-bar"><i style={{width:[12,28,73,9,41][i] + "%"}} /></div><em>{[12,28,73,9,41][i]}%</em></div>)}</div>
          </section>

          <section className="glass-card network-card">
            <div className="card-head"><div><span className="section-kicker">02 / GLOBAL NETWORK</span><h2>Threat visualization</h2></div><div className="card-controls"><button>WORLD VIEW⌄</button><button>•••</button></div></div>
            <NetworkCanvas threats={threats} events={events} />
            <div className="network-metrics"><div><span>NODES</span><b>12,984</b><em>+12.5%</em></div><div><span>CONNECTIONS</span><b>98,642</b><em>+8.3%</em></div><div><span>DATA TRANSFER</span><b>2.47 TB/s</b><em>+15.7%</em></div><div><span>THREATS BLOCKED</span><b>1,247</b><em>+23.1%</em></div></div>
            <div className="activity-chart"><div className="chart-title"><span>NETWORK ACTIVITY</span><b>24 HOURS⌄</b></div><div className="chart-lines"><i/><i/><i/></div><Sparkline values={spark} tone="purple" /></div>
          </section>

          <section className="glass-card security-card">
            <div className="card-head"><div><span className="section-kicker">03 / SECURITY STATUS</span><h2>Threat defense</h2></div><button className="ghost-button">•••</button></div>
            <SecurityGauge value={health} />
            <div className="security-summary"><div><span>DETECTION</span><b>{stats.totalThreats}</b></div><div><span>BLOCKED</span><b>{Math.max(0, stats.totalThreats - stats.immediate)}</b></div><div><span>ACTIVE</span><b>{stats.immediate}</b></div></div>
            <div className="incident-list"><div className="subhead"><span>THREAT DETECTION</span><a>VIEW ALL</a></div>{activeThreats.length ? activeThreats.map(t => <div className="incident" key={t.id}><span className={`incident-icon ${t.severity}`}>⌁</span><div><b>{t.category}</b><small>{t.reason}</small></div><em className={t.remediated ? "safe" : "watch"}>{t.remediated ? "BLOCKED" : "MONITORING"}</em></div>) : <div className="empty-state">Awaiting live signals…</div>}</div>
          </section>
        </section>

        <section className="metric-ribbon glass-card"><div className="ribbon-label"><span>04 / EXECUTIVE TELEMETRY</span><b>LIVE</b></div><StatsBar stats={stats} /><div className="ribbon-spark"><span>THREAT SIGNAL VELOCITY</span><Sparkline values={spark} /></div></section>

        <AttackInjector onInject={injectAttack} />

        <section className="main-grid">
          <EventFeed events={events} />
          <ThreatPanel threats={threats.slice(0, 40)} onRemediate={remediateThreat} />
        </section>

        <footer className="app-footer"><span>BREACH//60</span><span>DETECTION ENGINE ONLINE</span><span>ALL SIGNALS SCORABLE</span><span>{events.length} EVENTS IN BUFFER</span><span>BUILD / PEAK 02</span></footer>
      </main>
    </div>
  </div>;
}
