function timeOf(ts) { return new Date(ts).toLocaleTimeString("en-IN", { hour12: false }); }
export default function EventFeed({ events }) {
  return <div className="panel panel-glass event-panel">
    <div className="panel-header"><div><span className="section-kicker">03 / LIVE TELEMETRY</span><h2>Event stream</h2><span className="panel-sub">simulated network &amp; system activity</span></div><span className="stream-live"><i /> STREAMING</span></div>
    <div className="event-feed">
      {events.length===0 && <div className="empty-state">Waiting for telemetry…</div>}
      {events.map((e,index)=><div className="event-row" key={e.id}>
        <span className="event-index">{String(index+1).padStart(2,"0")}</span><span className="event-time">{timeOf(e.timestamp)}</span><span className={`event-type type-${e.event_type}`}>{e.event_type}</span>
        <span className="event-detail"><b>{e.host}</b><span>{e.source_ip}{e.user?` · ${e.user}`:""}</span><em>{e.detail}</em></span><span className="event-arrow">›</span>
      </div>)}
    </div>
  </div>;
}
