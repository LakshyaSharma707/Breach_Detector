export default function StatsBar({ stats }) {
  const items = [
    { label: "EVENTS PROCESSED", value: stats.totalEvents, tone: "info", mark: "01" },
    { label: "THREATS FLAGGED", value: stats.totalThreats, tone: "info", mark: "02" },
    { label: "CRITICAL", value: stats.critical, tone: "critical", mark: "03" },
    { label: "HIGH", value: stats.high, tone: "high", mark: "04" },
    { label: "MEDIUM", value: stats.medium, tone: "medium", mark: "05" },
    { label: "LOW", value: stats.low, tone: "low", mark: "06" },
  ];
  return <div className="stats-bar">{items.map((item) => (
    <div className={`stat-tile stat-${item.tone}`} key={item.label}>
      <div className="stat-top"><span>{item.mark}</span><i /></div>
      <span className={`stat-value tone-${item.tone}`}>{item.value}</span>
      <span className="stat-label">{item.label}</span>
    </div>
  ))}</div>;
}
