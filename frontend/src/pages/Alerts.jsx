import { useState } from "react";
import { Badge, PageHeader, Panel, Severity, formatTime } from "../components/ui.jsx";
import useApi from "../hooks/useApi.js";
import { request } from "../services/api.js";

const field = "bg-panel border border-line rounded p-2";
const button = "border border-line rounded px-3 py-1.5 hover:bg-line disabled:opacity-50";

export default function Alerts() {
  const [filters, setFilters] = useState({ search: "", severity: "", status: "" });
  const [selected, setSelected] = useState(null);
  const [problem, setProblem] = useState("");
  const [sort, setSort] = useState("newest");
  const [busy, setBusy] = useState(false);
  const query = new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString();
  const list = useApi(`/alerts${query ? `?${query}` : ""}`);
  const set = (key) => (e) => setFilters({ ...filters, [key]: e.target.value });

  const rank = { critical: 4, high: 3, medium: 2, low: 1 };
  const rows = [...(list.data || [])];
  if (sort === "severity") rows.sort((a, b) => rank[b.severity] - rank[a.severity]);

  async function run(action) {
    setBusy(true);
    setProblem("");
    try {
      await action();
    } catch (e) {
      setProblem(e.message);
    } finally {
      setBusy(false);
    }
  }

  const open = (id) => run(async () => {
    setSelected(await request(`/alerts/${id}`));
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
  const review = () => run(async () => {
    setSelected(await request(`/alerts/${selected.id}/review`, { method: "PATCH" }));
    list.reload();
  });
  const report = () => run(async () => {
    const incident = await request(`/alerts/${selected.id}/incident`, { method: "POST" });
    window.location.hash = `incidents/${incident.id}`;
  });

  return (
    <div className="space-y-4 max-w-7xl mx-auto">
      <PageHeader title="Threat Alerts" description="Triage detections and create incident reports. Refreshes every 15 seconds." />
      <div className="flex flex-wrap gap-2">
        <input className={`${field} grow`} aria-label="Search alerts" placeholder="Search device, IP, activity or MITRE ID"
          value={filters.search} onChange={set("search")} />
        {[["severity", ["critical", "high", "medium", "low"]], ["status", ["new", "reviewed", "resolved"]]].map(([key, options]) => (
          <select key={key} className={field} aria-label={`Filter by ${key}`} value={filters[key]} onChange={set(key)}>
            <option value="">Any {key}</option>
            {options.map((o) => <option key={o} value={o}>{o}</option>)}
          </select>
        ))}
        <select className={field} aria-label="Sort alerts" value={sort} onChange={(e) => setSort(e.target.value)}>
          <option value="newest">Newest first</option>
          <option value="severity">Highest severity</option>
        </select>
      </div>
      {(problem || list.error) && <p role="alert" className="border border-danger rounded p-3">{problem || list.error}</p>}

      {selected && (
        <Panel title={`Alert ${selected.id}: ${selected.category}`}>
          <p>{selected.device_name} ({selected.device_ip}), reported by {selected.detection_source} on {formatTime(selected.detected_at)}.</p>
          <p className="text-muted mt-1">
            MITRE ATT&CK: {selected.mitre_technique || "Not provided"}. Threat score: {selected.threat_score ?? "Not provided"}.
            Data: {selected.data_source}. Status: {selected.status}.
          </p>
          <div className="flex flex-wrap gap-2 mt-3">
            {selected.status === "new" && <button className={button} disabled={busy} onClick={review}>Mark reviewed</button>}
            <button className={button} disabled={busy} onClick={report}>
              {selected.incident_id ? "View incident report" : "Create incident report"}
            </button>
            <button className={button} onClick={() => setSelected(null)}>Close</button>
          </div>
        </Panel>
      )}

      <div className="overflow-x-auto bg-panel border border-line rounded-md">
        <table className="w-full text-left whitespace-nowrap">
          <thead>
            <tr>{["ID", "Device", "Attack category", "Severity", "Source", "Time", "Status", ""].map((h, i) => <th key={i} >{h}</th>)}</tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} className={a.severity === "critical" ? "border-l-2 border-l-danger" : ""}>
                <td>{a.id}</td>
                <td>{a.device_name}<div className="text-muted font-mono text-xs">{a.device_ip}</div></td>
                <td>{a.category}{a.data_source === "simulated" && <span className="text-warn"> (simulated)</span>}<div className="text-muted font-mono text-xs">{a.mitre_technique || "No MITRE ID"}</div></td>
                <td><Severity level={a.severity} /></td>
                <td>{a.detection_source}</td>
                <td>{formatTime(a.detected_at)}</td>
                <td><Badge value={a.status} /></td>
                <td><button className={button} onClick={() => open(a.id)}>View</button></td>
              </tr>
            ))}
          </tbody>
        </table>
        {!list.data && !list.error && <p className="p-3 text-muted">Loading alerts</p>}
        {list.data?.length === 0 && <p className="p-3 text-muted">No alerts match these filters.</p>}
      </div>
    </div>
  );
}
