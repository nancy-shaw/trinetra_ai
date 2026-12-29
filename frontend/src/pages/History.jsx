import { Badge, PageHeader, formatTime } from "../components/ui.jsx";
import useApi from "../hooks/useApi.js";

export default function History() {
  const actions = useApi("/response-actions");
  const incidents = useApi("/incidents");
  const error = actions.error || incidents.error;
  const byId = new Map((incidents.data || []).map((i) => [i.id, i]));

  return (
    <div className="space-y-4 max-w-7xl mx-auto">
      <PageHeader title="Response Log" description="Audit trail of handler decisions. All blocking is simulated." />
      {error && <p role="alert" className="border border-danger rounded p-3">{error}</p>}
      <div className="overflow-x-auto bg-panel border border-line rounded-md">
        <table className="w-full text-left">
          <thead>
            <tr>{["Time", "Incident", "Device", "Threat", "Decision", "Status change", "Reason"].map((h) => <th key={h} >{h}</th>)}</tr>
          </thead>
          <tbody>
            {(actions.data || []).map((a) => (
              <tr key={a.id}>
                <td>{formatTime(a.decided_at)}</td>
                <td><a className="text-info underline" href={`#incidents/${a.incident_id}`}>{byId.get(a.incident_id)?.code || a.incident_id}</a></td>
                <td>{byId.get(a.incident_id)?.device_name || `Device ${a.device_id}`}</td>
                <td>{byId.get(a.incident_id)?.detected_activity}</td>
                <td><Badge value={a.decision} /></td>
                <td>{a.previous_status.replace("_", " ")} to {a.new_status.replace("_", " ")}</td>
                <td>{a.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!actions.data && !error && <p className="p-3 text-muted">Loading history</p>}
        {actions.data?.length === 0 && <p className="p-3 text-muted">No decisions recorded yet.</p>}
      </div>
    </div>
  );
}
