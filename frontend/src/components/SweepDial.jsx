import { useEffect, useState } from "react";
const SEVERITY_COLOR = { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)" };
export default function SweepDial({ threats }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 200); return () => clearInterval(id); }, []);
  const recent = threats.map((t) => ({ ...t, ageSec: (now - new Date(t.timestamp).getTime()) / 1000 })).filter((t) => t.ageSec >= 0 && t.ageSec <= 60);
  const size = 330, center = size / 2, radius = 132;
  return <div className="sweep-dial">
    <div className="radar-orbit orbit-a" /><div className="radar-orbit orbit-b" /><div className="radar-orbit orbit-c" />
    <svg className="radar-svg" width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
      <defs><linearGradient id="sweepGlow" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stopColor="var(--accent)" stopOpacity="0"/><stop offset="1" stopColor="var(--accent)" stopOpacity=".75"/></linearGradient></defs>
      <circle cx={center} cy={center} r={radius} className="sweep-ring sweep-ring-outer"/><circle cx={center} cy={center} r={radius*.66} className="sweep-ring"/><circle cx={center} cy={center} r={radius*.33} className="sweep-ring"/>
      <g className="sweep-arm" style={{ transformOrigin: `${center}px ${center}px` }}><line x1={center} y1={center} x2={center} y2={center-radius} className="sweep-line"/><path d={`M ${center} ${center} L ${center} ${center-radius} A ${radius} ${radius} 0 0 1 ${center+radius*.5} ${center-radius*.866} Z`} fill="url(#sweepGlow)" opacity=".08"/></g>
      {recent.map((t) => { const r=radius*(1-t.ageSec/60); const angle=(hashToAngle(t.id)*Math.PI)/180; const x=center+r*Math.cos(angle), y=center+r*Math.sin(angle); return <g key={t.id}><circle cx={x} cy={y} r={t.severity==="critical"?9:6} fill={SEVERITY_COLOR[t.severity]||"var(--sev-info)"} className="sweep-blip"/><circle cx={x} cy={y} r={t.severity==="critical"?15:10} fill="none" stroke={SEVERITY_COLOR[t.severity]||"var(--sev-info)"} opacity=".18" className="blip-ring"/></g>; })}
      <circle cx={center} cy={center} r={6} fill="var(--accent)" className="core-dot"/>
    </svg>
    <div className="radar-center"><span>{recent.length}</span><small>THREATS / 60 SEC</small><b>ACTIVE WINDOW</b></div>
  </div>;
}
function hashToAngle(id) { let h=0; for(let i=0;i<id.length;i++) h=(h*31+id.charCodeAt(i))%360; return h; }
