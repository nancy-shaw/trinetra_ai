import { Bell, Loader2, MonitorSmartphone, RefreshCw, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge, PageHeader, Panel, Severity, SimulatedTag, formatTime } from "../components/ui.jsx";
import useApi from "../hooks/useApi.js";

const HOUR = 3600000;
const LEVELS = ["critical", "high", "medium", "low"];
const axis = { axisLine: false, tickLine: false, tick: { fill: "#8b9bb0", fontSize: 11 } };
const field = "bg-base border border-line px-2 py-1.5 text-xs capitalize";

function Tip({ active, payload, label, total }) {
  if (!active || !payload?.length) return null;
  const value = payload[0].value;
  return (
    <div className="bg-base border border-line rounded-md px-3 py-2 text-xs shadow-lg">
      <p className="font-medium">{label}</p>
      <p className="text-muted">{value} {value === 1 ? "alert" : "alerts"}{total ? `, ${Math.round((value / total) * 100)}% of active` : ""}</p>
    </div>
  );
}

// 24 hourly buckets ending at the latest detection; quiet hours are real zeros
function hourly(alerts) {
  if (!alerts.length) return [];
  const times = alerts.map((a) => new Date(a.detected_at).getTime());
  const end = Math.floor(Math.max(...times) / HOUR);
  return Array.from({ length: 24 }, (_, i) => {
    const hour = end - 23 + i;
    return {
      name: formatTime(hour * HOUR),
      alerts: times.filter((t) => Math.floor(t / HOUR) === hour).length,
    };
  });
}

const Empty = ({ children }) => <p className="h-40 grid place-items-center text-muted">{children}</p>;

export default function Overview() {
  const stats = useApi("/dashboard/stats");
  const alerts = useApi("/alerts");
  const devices = useApi("/devices");
  const incidents = useApi("/incidents");
  const sources = [stats, alerts, devices, incidents];
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const error = sources.find((x) => x.error)?.error;
  const s = stats.data;

  async function refresh() {
    setBusy(true);
    await Promise.all(sources.map((x) => x.reload()));
    setBusy(false);
  }

  const all = alerts.data || [];
  const active = all.filter((a) => a.status !== "resolved");
  const level = LEVELS.find((l) => active.some((a) => a.severity === l));
  const types = Object.entries(s?.threat_distribution || {}).map(([name, n]) => ({ name, alerts: n })).sort((a, b) => b.alerts - a.alerts);
  const leaders = types.filter((t) => t.alerts === types[0]?.alerts);
  const risky = (devices.data || []).filter((d) => d.risk_level === "high_risk");
  const lastDay = all.filter((a) => Date.now() - new Date(a.detected_at) < 24 * HOUR).length;
  const events = all.filter((a) => (!severity || a.severity === severity) && (!status || a.status === status)).slice(0, 8);
  const share = (n) => (s.total_devices ? `${Math.round((n / s.total_devices) * 100)}% of devices` : "No devices yet");

  const cards = s && [
    ["Total devices", s.total_devices, `${s.blocked_devices} blocked (simulated)`, MonitorSmartphone, "text-info border-t-info"],
    ["Safe", s.safe_devices, share(s.safe_devices), ShieldCheck, "text-safe border-t-safe"],
    ["Suspicious", s.suspicious_devices, share(s.suspicious_devices), TriangleAlert, "text-warn border-t-warn"],
    ["High risk", s.high_risk_devices, share(s.high_risk_devices), ShieldAlert, "text-danger border-t-danger"],
    ["Active alerts", s.active_alerts, `${active.filter((a) => a.severity === "critical").length} critical`, Bell, "text-cyan border-t-cyan"],
  ];
  const intel = s && [
    ["Highest active severity", level ? <Severity level={level} /> : "None", `${active.length} unresolved`],
    ["Most frequent threat", !types.length ? "None" : leaders.length > 1 ? "No dominant threat" : types[0].name,
      types.length ? leaders.length > 1 ? `${leaders.length} types tied, ${types[0].alerts} active each` : `${types[0].alerts} active` : "No active alerts"],
    ["High-risk devices", risky.length, risky.map((d) => d.hostname).join(", ") || "None"],
    ["Detections, last 24 hours", lastDay, all[0] ? `Latest ${formatTime(all[0].detected_at)}` : "None recorded"],
  ];

  return (
    <div className="space-y-3 max-w-7xl mx-auto">
      <PageHeader title="Security Overview" description="Device risk, active threats and recent incidents">
        {all.some((a) => a.data_source === "simulated") && <SimulatedTag />}
        {stats.updated && <span className="text-muted text-xs">Updated <span className="font-mono">{stats.updated.toLocaleTimeString("en-IN")}</span></span>}
        <button onClick={refresh} disabled={busy} className="flex items-center gap-2 bg-info hover:bg-info/80 px-3 py-2 font-medium disabled:opacity-60">
          <RefreshCw size={14} className={busy ? "animate-spin" : ""} /> {busy ? "Refreshing" : "Refresh"}
        </button>
      </PageHeader>

      {error && <p role="alert" className="border border-danger rounded-lg p-3">Could not load data: {error}. Check that the backend is running.</p>}

      {!s || !alerts.data ? (!error && <p className="flex items-center gap-2 text-muted"><Loader2 size={16} className="animate-spin" /> Loading security data</p>) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
            {cards.map(([label, value, note, Icon, tone]) => (
              <div key={label} className={`bg-panel border border-line border-t-2 rounded-lg px-4 py-3 ${tone}`}>
                <p className="flex items-center justify-between gap-2 text-xs font-medium"><span className="text-muted">{label}</span><Icon size={16} /></p>
                <p className="text-3xl font-semibold text-ink leading-tight mt-1">{value}</p>
                <p className="text-xs text-muted truncate">{note}</p>
              </div>
            ))}
          </div>

          <section aria-label="Threat summary" className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-line border border-line rounded-lg overflow-hidden">
            {intel.map(([label, value, note]) => (
              <div key={label} className="bg-panel px-4 py-3 min-w-0">
                <p className="text-xs text-muted">{label}</p>
                <div className="font-semibold mt-1">{value}</div>
                <p className="text-xs text-muted truncate" title={note}>{note}</p>
              </div>
            ))}
          </section>

          <div className="grid lg:grid-cols-5 gap-3">
            <Panel title="Alert activity, 24 hours to latest detection" className="lg:col-span-3">
              {all.length ? (
                <ResponsiveContainer width="100%" height={160}>
                  <AreaChart data={hourly(all)} margin={{ top: 5, right: 10, bottom: 0, left: -25 }}>
                    <CartesianGrid stroke="#243146" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="name" {...axis} minTickGap={40} tickFormatter={(v) => v.split(", ")[1]} />
                    <YAxis allowDecimals={false} {...axis} />
                    <Tooltip content={<Tip />} />
                    <Area dataKey="alerts" type="linear" stroke="#3b82f6" strokeWidth={2} fill="#3b82f6" fillOpacity={0.15} isAnimationActive={false} />
                  </AreaChart>
                </ResponsiveContainer>
              ) : <Empty>No alerts recorded yet.</Empty>}
            </Panel>
            <Panel title="Active threats by type" className="lg:col-span-2">
              {types.length ? (
                <ResponsiveContainer width="100%" height={160}>
                  <BarChart data={types} layout="vertical" margin={{ top: 0, right: 10, bottom: 0, left: 0 }}>
                    <XAxis type="number" allowDecimals={false} {...axis} />
                    <YAxis type="category" dataKey="name" width={115} interval={0} {...axis} />
                    <Tooltip content={<Tip total={s.active_alerts} />} cursor={{ fill: "#ffffff0d" }} />
                    <Bar dataKey="alerts" fill="#3b82f6" barSize={14} radius={3} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              ) : <Empty>No active threats.</Empty>}
            </Panel>
          </div>

          <Panel title="Recent security events">
            <div className="flex flex-wrap items-center gap-2 mb-2">
              {[["severity", severity, setSeverity, LEVELS], ["status", status, setStatus, ["new", "reviewed", "resolved"]]].map(([name, value, set, options]) => (
                <select key={name} aria-label={`Filter events by ${name}`} className={field} value={value} onChange={(e) => set(e.target.value)}>
                  <option value="">Any {name}</option>
                  {options.map((o) => <option key={o} value={o}>{o}</option>)}
                </select>
              ))}
              <a href="#alerts" className="ml-auto text-info hover:underline">View all alerts</a>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead><tr>{["Time", "Device", "Activity", "Severity", "Status"].map((h) => <th key={h}>{h}</th>)}</tr></thead>
                <tbody>
                  {events.map((a) => (
                    <tr key={a.id}>
                      <td className="font-mono text-xs whitespace-nowrap">{formatTime(a.detected_at)}</td>
                      <td>{a.device_name}<div className="font-mono text-xs text-muted">{a.device_ip}</div></td>
                      <td>{a.category}<div className="text-xs text-muted">{a.detection_source}</div></td>
                      <td><Severity level={a.severity} /></td>
                      <td><Badge value={a.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!events.length && <p className="p-3 text-muted">No events match these filters.</p>}
          </Panel>

          <Panel title="Recent incidents">
            {incidents.data?.length ? (
              <ul className="divide-y divide-line">
                {incidents.data.slice(0, 5).map((i) => (
                  <li key={i.id}>
                    <a href={`#incidents/${i.id}`} className="flex flex-wrap items-center gap-3 py-2 hover:bg-white/5">
                      <span className="font-mono">{i.code}</span><span>{i.detected_activity} on {i.device_name}</span>
                      <Severity level={i.severity} /><Badge value={i.response_status} />
                    </a>
                  </li>
                ))}
              </ul>
            ) : <p className="text-muted">No incident reports yet. Open an alert to create one.</p>}
          </Panel>
        </>
      )}
    </div>
  );
}
